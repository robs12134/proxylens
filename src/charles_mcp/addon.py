"""mitmproxy addon implementing the full Charles Proxy & Proxyman runtime pipeline."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import mimetypes
import random
import re
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from mitmproxy import connection, dns, http, tcp, tls, udp
from mitmproxy.proxy import server_hooks

from .ca import CAManager, MAGIC_HOSTS
from .protocols import (
    decode_tcp_payload,
    decode_udp_payload,
    decode_websocket_payload,
    rewrite_mqtt_publish_bytes,
)
from .rules import BreakpointCoordinator, RuleManager
from .storage import SessionStore


class CharlesAddon:
    """Core mitmproxy addon enforcing selective SSL, mocking, rewrites, throttling, breakpoints & disk capture."""

    def __init__(
        self,
        *,
        rules: RuleManager,
        store: SessionStore,
        ca_manager: CAManager,
        breakpoints: BreakpointCoordinator,
        proxy_host: str = "127.0.0.1",
        proxy_port: int = 8888,
        control_port: int = 8889,
    ) -> None:
        self.rules = rules
        self.store = store
        self.ca = ca_manager
        self.breakpoints = breakpoints
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.control_port = control_port
        # Track active SSL-passthrough client connections: client_id -> (host, port)
        self.passthrough_clients: dict[str, tuple[str, int]] = {}

    def _is_control_plane(self, host: str, port: int) -> bool:
        return host.lower() in ("127.0.0.1", "localhost", "::1") and int(port) == int(self.control_port)

    # ---------- ACL ----------
    def client_connected(self, client: connection.Client) -> None:
        peer = client.peername[0] if client.peername else "127.0.0.1"
        if not self.rules.is_client_allowed(peer):
            client.error = f"Client IP {peer} denied by charles-proxy-mcp ACL"

    def client_disconnected(self, client: connection.Client) -> None:
        self.passthrough_clients.pop(getattr(client, "id", ""), None)

    # ---------- Selective SSL Proxying (Charles SSL Proxying Settings) ----------
    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        sni = data.client_hello.sni or ""
        addr = data.context.server.address
        host = sni or (addr[0] if addr else "")
        port = addr[1] if addr and len(addr) > 1 else 443

        if host.lower() in MAGIC_HOSTS:
            return

        intercept, reason = self.rules.should_intercept_ssl(host, port)
        if not intercept:
            data.ignore_connection = True
            cid = getattr(data.context.client, "id", "")
            if cid:
                self.passthrough_clients[cid] = (host, port)
            if self.rules.should_record(host, port):
                client_peer = (
                    f"{data.context.client.peername[0]}:{data.context.client.peername[1]}"
                    if data.context.client.peername
                    else ""
                )
                self.store.record_connect_passthrough(
                    host=host,
                    port=port,
                    client_addr=client_peer,
                    sni=sni or None,
                    reason=reason,
                )

    # ---------- DNS Spoofing ----------
    def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        if not data.server.address:
            return
        orig_host, orig_port = data.server.address[0], data.server.address[1]
        spoof = self.rules.resolve_dns_spoof(orig_host, orig_port)
        if spoof:
            target_ip, target_port, _rule_id = spoof
            if not data.server.sni:
                data.server.sni = orig_host
            data.server.address = (target_ip, int(target_port or orig_port))

    # ---------- Magic Onboarding Portal (http://chls.pro/ssl, http://proxy.man/ssl) ----------
    def _handle_magic_host(self, flow: http.HTTPFlow) -> bool:
        host = (flow.request.host or "").lower()
        if host not in MAGIC_HOSTS:
            return False

        self.ca.ensure_ca()
        path = (flow.request.path or "/").split("?", 1)[0].rstrip("/") or "/"
        if path in ("/ssl/charles-proxy-mcp-ca.pem", "/pem", "/cert.pem"):
            flow.response = http.Response.make(
                200,
                self.ca.ca_cert_pem.read_bytes(),
                {
                    "Content-Type": "application/x-pem-file",
                    "Content-Disposition": 'attachment; filename="charles-proxy-mcp-ca.pem"',
                },
            )
            return True
        if path in ("/ssl/charles-proxy-mcp-ca.crt", "/crt", "/android"):
            flow.response = http.Response.make(
                200,
                self.ca.ca_cert_crt.read_bytes(),
                {
                    "Content-Type": "application/x-x509-ca-cert",
                    "Content-Disposition": 'attachment; filename="charles-proxy-mcp-ca.crt"',
                },
            )
            return True
        if path in ("/ssl/charles-proxy-mcp-ca.cer", "/cer", "/der"):
            flow.response = http.Response.make(
                200,
                self.ca.ca_cert_cer.read_bytes(),
                {
                    "Content-Type": "application/pkix-cert",
                    "Content-Disposition": 'attachment; filename="charles-proxy-mcp-ca.cer"',
                },
            )
            return True
        if path in ("/ssl/ios.mobileconfig", "/ios", "/mobileconfig"):
            mc = self.ca.generate_ios_mobileconfig(self.proxy_host, self.proxy_port, include_wifi_proxy=True)
            flow.response = http.Response.make(
                200,
                mc.read_bytes(),
                {
                    "Content-Type": "application/x-apple-aspen-config",
                    "Content-Disposition": 'attachment; filename="charles-proxy-mcp.mobileconfig"',
                },
            )
            return True
        if path == "/status":
            flow.response = http.Response.make(
                200,
                json.dumps(
                    {
                        "ok": True,
                        "proxy": f"{self.proxy_host}:{self.proxy_port}",
                        "ca": self.ca.status(),
                        "ssl_proxying": self.rules.snapshot()["ssl_proxying"],
                    },
                    indent=2,
                ).encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            return True

        html = self.ca.render_portal_html(self.proxy_host, self.proxy_port)
        flow.response = http.Response.make(
            200,
            html.encode("utf-8"),
            {"Content-Type": "text/html; charset=utf-8"},
        )
        return True

    # ---------- Rewrite Helpers ----------
    @staticmethod
    def _apply_rewrite_actions(flow: http.HTTPFlow, actions: list[dict[str, Any]], phase: str) -> bool:
        changed = False
        msg = flow.request if phase == "request" else flow.response
        if msg is None:
            return False

        for act in actions:
            target_phase = act.get("phase", phase)
            if target_phase not in (phase, "both"):
                continue
            atype = act.get("type", "")

            if atype == "add_header":
                msg.headers.add(act["name"], str(act.get("value", "")))
                changed = True
            elif atype == "modify_header":
                name = act["name"]
                if "match_value" in act and act["match_value"]:
                    cur = msg.headers.get(name, "")
                    if act.get("regex"):
                        new_val = re.sub(act["match_value"], str(act.get("value", "")), cur)
                    else:
                        new_val = cur.replace(act["match_value"], str(act.get("value", "")))
                    msg.headers[name] = new_val
                else:
                    msg.headers[name] = str(act.get("value", ""))
                changed = True
            elif atype == "remove_header":
                if act["name"] in msg.headers:
                    del msg.headers[act["name"]]
                    changed = True
            elif atype == "modify_status" and phase == "response" and flow.response:
                flow.response.status_code = int(act["status_code"])
                if "reason" in act:
                    flow.response.reason = str(act["reason"])
                changed = True
            elif atype in ("add_query_param", "modify_query_param", "remove_query_param") and phase == "request":
                parts = urlsplit(flow.request.pretty_url)
                params = parse_qsl(parts.query, keep_blank_values=True)
                pname = act["name"]
                if atype == "remove_query_param":
                    params = [(k, v) for k, v in params if k != pname]
                elif atype == "modify_query_param":
                    found = False
                    new_params = []
                    for k, v in params:
                        if k == pname:
                            new_params.append((k, str(act.get("value", ""))))
                            found = True
                        else:
                            new_params.append((k, v))
                    if not found:
                        new_params.append((pname, str(act.get("value", ""))))
                    params = new_params
                else:
                    params.append((pname, str(act.get("value", ""))))
                flow.request.url = urlunsplit(
                    (parts.scheme, parts.netloc, parts.path, urlencode(params), parts.fragment)
                )
                changed = True
            elif atype == "modify_url" and phase == "request":
                cur_url = flow.request.pretty_url
                if act.get("regex"):
                    flow.request.url = re.sub(act["match"], str(act.get("replace", "")), cur_url)
                else:
                    flow.request.url = cur_url.replace(act["match"], str(act.get("replace", "")))
                changed = True
            elif atype == "replace_body":
                raw = msg.get_content(strict=False) or b""
                text = raw.decode("utf-8", errors="replace")
                if act.get("regex"):
                    new_text = re.sub(act["match"], str(act.get("replace", "")), text)
                else:
                    new_text = text.replace(act["match"], str(act.get("replace", "")))
                if new_text != text:
                    if "Content-Encoding" in msg.headers:
                        del msg.headers["Content-Encoding"]
                    msg.set_content(new_text.encode("utf-8"))
                    changed = True
        return changed

    # ---------- Map Local Helper ----------
    def _resolve_map_local(self, flow: http.HTTPFlow, rule: dict[str, Any]) -> http.Response | None:
        status = int(rule.get("status_code", 200))
        headers: dict[str, str] = dict(rule.get("headers") or {})
        if rule.get("cors", True):
            headers.setdefault("Access-Control-Allow-Origin", "*")
            headers.setdefault("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
            headers.setdefault("Access-Control-Allow-Headers", "*")
        headers.setdefault("X-Charles-MCP-Mock", rule["id"])

        body_bytes: bytes | None = None
        guessed_ct: str | None = None

        if rule.get("local_file"):
            p = Path(rule["local_file"]).expanduser().resolve()
            if not p.is_file():
                body_bytes = json.dumps({"error": f"Map Local file not found: {p}"}).encode("utf-8")
                status = 500
                guessed_ct = "application/json"
            else:
                body_bytes = p.read_bytes()
                guessed_ct = mimetypes.guess_type(str(p))[0]
        elif rule.get("local_dir"):
            base_dir = Path(rule["local_dir"]).expanduser().resolve()
            req_path = urlsplit(flow.request.pretty_url).path.lstrip("/")
            strip_prefix = (rule.get("strip_path_prefix") or "").strip("/")
            if strip_prefix and req_path.startswith(strip_prefix):
                req_path = req_path[len(strip_prefix) :].lstrip("/")
            candidate = (base_dir / req_path).resolve()
            if candidate.is_dir():
                candidate = candidate / "index.html"
            if not str(candidate).startswith(str(base_dir)) or not candidate.is_file():
                return None  # Fallback to upstream when directory mapping has no file
            body_bytes = candidate.read_bytes()
            guessed_ct = mimetypes.guess_type(str(candidate))[0]
        elif "inline_body" in rule and rule["inline_body"] is not None:
            ib = rule["inline_body"]
            if isinstance(ib, (dict, list)):
                body_bytes = json.dumps(ib, indent=2, ensure_ascii=False).encode("utf-8")
                guessed_ct = "application/json; charset=utf-8"
            else:
                body_bytes = str(ib).encode("utf-8")
                guessed_ct = "text/plain; charset=utf-8"

        if body_bytes is None:
            return None

        if not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = rule.get("content_type") or guessed_ct or "application/octet-stream"

        return http.Response.make(status, body_bytes, headers)

    # ---------- Script Hook Helper ----------
    @staticmethod
    def _run_script_hook(flow: http.HTTPFlow, hook: dict[str, Any], phase: str) -> bool:
        code = hook.get("code")
        if not code and hook.get("script_path"):
            code = Path(hook["script_path"]).expanduser().read_text(encoding="utf-8")
        if not code:
            return False

        ns: dict[str, Any] = {"json": json, "re": re, "http": http}
        exec(compile(code, f"<script_hook:{hook['id']}>", "exec"), ns, ns)
        fn_name = "on_request" if phase == "request" else "on_response"
        fn = ns.get(fn_name)
        if callable(fn):
            fn(flow)
            return True
        return False

    # ---------- Throttling Helper ----------
    @staticmethod
    async def _apply_throttle(throttle_cfg: dict[str, Any], byte_count: int, direction: str) -> None:
        latency_ms = float(throttle_cfg.get("latency_ms", 0))
        jitter_ms = float(throttle_cfg.get("jitter_ms", 0))
        kbps = float(
            throttle_cfg.get("upload_kbps" if direction == "upload" else "download_kbps", 0)
        )

        delay_s = 0.0
        if direction == "upload" and latency_ms > 0:
            jitter = random.uniform(-jitter_ms, jitter_ms) if jitter_ms > 0 else 0.0
            delay_s += max(0.0, (latency_ms + jitter) / 1000.0)
        if kbps > 0 and byte_count > 0:
            delay_s += (byte_count * 8.0) / (kbps * 1000.0)

        if delay_s > 0:
            await asyncio.sleep(min(delay_s, 60.0))

    # ---------- Request Lifecycle ----------
    async def request(self, flow: http.HTTPFlow) -> None:
        flow.metadata["charles_start_ts"] = time.perf_counter()
        flow.metadata["charles_rules"] = []
        flow.metadata["charles_flow_id"] = f"live_{uuid.uuid4().hex[:10]}"
        if flow.request.scheme == "https":
            flow.metadata["ssl_intercepted"] = True

        # 1. Magic chls.pro/ssl & proxy.man/ssl onboarding portal
        if self._handle_magic_host(flow):
            flow.metadata["charles_rules"].append("magic_portal")
            return

        host = flow.request.host or ""
        port = flow.request.port or (443 if flow.request.scheme == "https" else 80)
        url = flow.request.pretty_url
        method = flow.request.method

        # 2. Block List & Allow List
        blocked = self.rules.check_block_or_allow(method=method, url=url, host=host, port=port)
        if blocked:
            flow.metadata["charles_rules"].append(f"block:{blocked['id']}")
            act = blocked.get("action", "403")
            if act == "drop":
                flow.kill()
                return
            status_code = 404 if act == "404" else 403
            flow.response = http.Response.make(
                status_code,
                json.dumps({"blocked_by": "charles-proxy-mcp", "rule_id": blocked["id"]}).encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            return

        # 3. No Caching & Block Cookies (request side)
        if self.rules.should_no_cache(host, port):
            for h in ("If-Modified-Since", "If-None-Match", "If-Match", "If-Unmodified-Since"):
                if h in flow.request.headers:
                    del flow.request.headers[h]
            flow.request.headers["Cache-Control"] = "no-cache"
            flow.metadata["charles_rules"].append("no_caching")

        bc = self.rules.get_block_cookies(host, port)
        if bc and bc.get("block_request_cookies", True) and "Cookie" in flow.request.headers:
            del flow.request.headers["Cookie"]
            flow.metadata["charles_rules"].append("block_cookies:request")

        # 4. Request Rewrite Rules
        for rw in self.rules.match_all("rewrite_rules", method=method, url=url):
            if self._apply_rewrite_actions(flow, rw.get("actions", []), "request"):
                flow.metadata["charles_rules"].append(f"rewrite:{rw['id']}")

        # 5. Request Script Hooks
        for hook in self.rules.match_all("script_hooks", method=method, url=flow.request.pretty_url):
            try:
                if self._run_script_hook(flow, hook, "request"):
                    flow.metadata["charles_rules"].append(f"script:{hook['id']}")
            except Exception as exc:
                flow.metadata["charles_rules"].append(f"script_error:{hook['id']}:{exc}")

        # 6. Request Breakpoints (live async pause for agent editing)
        bp_rule = self.rules.match_first("breakpoints", method=flow.request.method, url=flow.request.pretty_url)
        if bp_rule and bp_rule.get("phase", "both") in ("request", "both"):
            flow.metadata["charles_rules"].append(f"breakpoint:request:{bp_rule['id']}")
            snap = {
                "method": flow.request.method,
                "url": flow.request.pretty_url,
                "headers": dict(flow.request.headers.items()),
                "body_preview": (flow.request.get_content(strict=False) or b"").decode("utf-8", errors="replace")[:4000],
            }
            res = await self.breakpoints.pause_and_wait(
                flow_id=flow.metadata["charles_flow_id"],
                rule_id=bp_rule["id"],
                phase="request",
                snapshot=snap,
                timeout_seconds=bp_rule.get("timeout_seconds", 30.0),
                timeout_action=bp_rule.get("timeout_action", "resume"),
            )
            action = res.get("action", "resume")
            if action == "abort":
                flow.kill()
                return
            if action == "respond":
                st = int(res.get("status_code", 200))
                hdrs = res.get("headers") or {"Content-Type": "application/json"}
                body = res.get("body", "")
                if isinstance(body, (dict, list)):
                    body = json.dumps(body)
                flow.response = http.Response.make(st, str(body).encode("utf-8"), hdrs)
                return
            if res.get("modified_method"):
                flow.request.method = str(res["modified_method"]).upper()
            if res.get("modified_url"):
                flow.request.url = str(res["modified_url"])
            if isinstance(res.get("modified_headers"), dict):
                for hk, hv in res["modified_headers"].items():
                    if hv is None:
                        flow.request.headers.pop(hk, None)
                    else:
                        flow.request.headers[hk] = str(hv)
            if "modified_body" in res and res["modified_body"] is not None:
                mb = res["modified_body"]
                if isinstance(mb, (dict, list)):
                    mb = json.dumps(mb)
                flow.request.set_content(str(mb).encode("utf-8"))

        # 7. Network Throttling (upload + latency + fault injection)
        throttle = self.rules.get_throttle_for_host(flow.request.host or host, flow.request.port or port)
        if throttle:
            flow.metadata["charles_rules"].append(f"throttle:{throttle.get('preset') or 'custom'}")
            err_rate = float(throttle.get("error_rate_percent", 0.0))
            if err_rate >= 100.0 or (err_rate > 0 and random.random() * 100.0 < err_rate):
                flow.metadata["charles_rules"].append("throttle_fault_injected")
                flow.kill()
                return
            await self._apply_throttle(throttle, len(flow.request.raw_content or b""), "upload")

        # 8. Map Local (short-circuits upstream!)
        ml_rule = self.rules.match_first("map_local", method=flow.request.method, url=flow.request.pretty_url)
        if ml_rule:
            if ml_rule.get("delay_ms"):
                await asyncio.sleep(float(ml_rule["delay_ms"]) / 1000.0)
            mock_resp = self._resolve_map_local(flow, ml_rule)
            if mock_resp is not None:
                flow.response = mock_resp
                flow.metadata["charles_rules"].append(f"map_local:{ml_rule['id']}")
                return

        # 9. Map Remote
        mr_rule = self.rules.match_first("map_remote", method=flow.request.method, url=flow.request.pretty_url)
        if mr_rule:
            target = mr_rule.get("target", {})
            if target.get("scheme"):
                flow.request.scheme = str(target["scheme"])
            if target.get("host"):
                flow.request.host = str(target["host"])
                if target.get("rewrite_host_header", True):
                    port_suffix = f":{target['port']}" if target.get("port") and int(target["port"]) not in (80, 443) else ""
                    flow.request.headers["Host"] = f"{target['host']}{port_suffix}"
            if target.get("port"):
                flow.request.port = int(target["port"])
            if target.get("path_prefix_replace") and target.get("path_prefix_match"):
                p = flow.request.path
                if p.startswith(target["path_prefix_match"]):
                    flow.request.path = target["path_prefix_replace"] + p[len(target["path_prefix_match"]) :]
            elif target.get("path"):
                flow.request.path = str(target["path"])
            flow.metadata["charles_rules"].append(f"map_remote:{mr_rule['id']}")

    # ---------- Response Lifecycle ----------
    async def response(self, flow: http.HTTPFlow) -> None:
        if flow.response is None:
            return
        host = flow.request.host or ""
        port = flow.request.port or (443 if flow.request.scheme == "https" else 80)
        url = flow.request.pretty_url
        method = flow.request.method
        rules_applied: list[str] = flow.metadata.setdefault("charles_rules", [])

        # 1. Response Rewrite Rules
        for rw in self.rules.match_all("rewrite_rules", method=method, url=url):
            if self._apply_rewrite_actions(flow, rw.get("actions", []), "response"):
                rules_applied.append(f"rewrite:{rw['id']}")

        # 2. Response Script Hooks
        for hook in self.rules.match_all("script_hooks", method=method, url=url):
            try:
                if self._run_script_hook(flow, hook, "response"):
                    rules_applied.append(f"script:{hook['id']}")
            except Exception as exc:
                rules_applied.append(f"script_error:{hook['id']}:{exc}")

        # 3. No Caching & Block Cookies (response side)
        if self.rules.should_no_cache(host, port):
            flow.response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
            flow.response.headers["Pragma"] = "no-cache"
            flow.response.headers["Expires"] = "0"
            for h in ("ETag", "Last-Modified"):
                flow.response.headers.pop(h, None)

        bc = self.rules.get_block_cookies(host, port)
        if bc and bc.get("block_response_set_cookie", True) and "Set-Cookie" in flow.response.headers:
            del flow.response.headers["Set-Cookie"]
            rules_applied.append("block_cookies:response")

        # 4. Response Breakpoints
        bp_rule = self.rules.match_first("breakpoints", method=method, url=url)
        if bp_rule and bp_rule.get("phase", "both") in ("response", "both"):
            rules_applied.append(f"breakpoint:response:{bp_rule['id']}")
            resp_body = flow.response.get_content(strict=False) or b""
            snap = {
                "method": method,
                "url": url,
                "status_code": flow.response.status_code,
                "headers": dict(flow.response.headers.items()),
                "body_preview": resp_body.decode("utf-8", errors="replace")[:4000],
            }
            res = await self.breakpoints.pause_and_wait(
                flow_id=flow.metadata.get("charles_flow_id", f"bp_{uuid.uuid4().hex[:8]}"),
                rule_id=bp_rule["id"],
                phase="response",
                snapshot=snap,
                timeout_seconds=bp_rule.get("timeout_seconds", 30.0),
                timeout_action=bp_rule.get("timeout_action", "resume"),
            )
            if res.get("action") == "abort":
                flow.kill()
                return
            if res.get("modified_status") is not None:
                flow.response.status_code = int(res["modified_status"])
            if isinstance(res.get("modified_headers"), dict):
                for hk, hv in res["modified_headers"].items():
                    if hv is None:
                        flow.response.headers.pop(hk, None)
                    else:
                        flow.response.headers[hk] = str(hv)
            if "modified_body" in res and res["modified_body"] is not None:
                mb = res["modified_body"]
                if isinstance(mb, (dict, list)):
                    mb = json.dumps(mb)
                flow.response.headers.pop("Content-Encoding", None)
                flow.response.set_content(str(mb).encode("utf-8"))

        # 5. Mirror Tool
        mirror_cfg = self.rules.should_mirror(host, port)
        resp_decoded = flow.response.get_content(strict=False) or b""
        if mirror_cfg and host.lower() not in MAGIC_HOSTS:
            try:
                base_mirror = Path(mirror_cfg["save_dir"]).expanduser().resolve() if mirror_cfg.get("save_dir") else self.store.mirror_dir
                rel_path = urlsplit(url).path.lstrip("/") or "index.html"
                if rel_path.endswith("/"):
                    rel_path += "index.html"
                out_file = base_mirror / host / rel_path
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_bytes(resp_decoded)
                rules_applied.append("mirror")
            except Exception:
                pass

        # 6. Network Throttling (download side)
        throttle = self.rules.get_throttle_for_host(host, port)
        if throttle:
            await self._apply_throttle(throttle, len(resp_decoded), "download")

        # 7. Persist to Filesystem Session Directory
        if host.lower() in MAGIC_HOSTS or self._is_control_plane(host, port) or not self.rules.should_record(host, port):
            return

        start_ts = flow.metadata.get("charles_start_ts")
        duration_ms = (time.perf_counter() - start_ts) * 1000.0 if start_ts else 0.0
        req_decoded = flow.request.get_content(strict=False) or b""

        timings = {}
        if flow.request.timestamp_start and flow.response.timestamp_end:
            timings["total_ms"] = round((flow.response.timestamp_end - flow.request.timestamp_start) * 1000.0, 2)
        if flow.request.timestamp_end and flow.response.timestamp_start:
            timings["ttfb_ms"] = round((flow.response.timestamp_start - flow.request.timestamp_end) * 1000.0, 2)

        tls_info = {}
        if flow.server_conn and flow.server_conn.tls_established:
            tls_info = {
                "tls_version": flow.server_conn.tls_version,
                "alpn": flow.server_conn.alpn.decode("utf-8", errors="replace") if flow.server_conn.alpn else None,
                "cipher": flow.server_conn.cipher,
                "sni": flow.server_conn.sni,
            }

        client_addr = f"{flow.client_conn.peername[0]}:{flow.client_conn.peername[1]}" if flow.client_conn and flow.client_conn.peername else ""
        server_addr = f"{flow.server_conn.address[0]}:{flow.server_conn.address[1]}" if flow.server_conn and flow.server_conn.address else ""

        row = self.store.record_http_flow(
            method=method,
            url=url,
            http_version=flow.request.http_version,
            request_headers=list(flow.request.headers.items(multi=True)),
            request_body=req_decoded,
            status_code=flow.response.status_code,
            reason=flow.response.reason or "",
            response_headers=list(flow.response.headers.items(multi=True)),
            response_body=resp_decoded,
            duration_ms=duration_ms,
            timings=timings,
            ssl_intercepted=bool(flow.metadata.get("ssl_intercepted")),
            tls_info=tls_info,
            client_addr=client_addr,
            server_addr=server_addr,
            rules_applied=rules_applied,
            max_body_bytes=int(self.rules.state.get("max_body_bytes", 25 * 1024 * 1024)),
            redaction_config=self.rules.get_redaction_config(),
        )
        flow.metadata["charles_saved_flow_dir"] = row["flow_dir"]
        flow.metadata["charles_saved_flow_id"] = row["flow_id"]

    # ---------- Protocol Mutation Helper (MQTT / WS / Socket.IO / TCP / UDP) ----------
    async def _apply_protocol_rules(
        self,
        *,
        protocol: str,
        direction: str,
        content: bytes,
        is_text: bool = False,
    ) -> tuple[bytes, bool, list[str]]:
        """Evaluate live protocol_rules: supports MQTT topic rewrite/drop, WS/Socket.IO/TCP/UDP rewrite/drop/delay."""
        rules_hit: list[str] = []
        cur = content
        dropped = False
        matching = self.rules.get_matching_protocol_rules(protocol, direction)
        for rule in matching:
            act = (rule.get("action") or "rewrite").lower()
            rid = rule.get("id", "pr")
            delay_ms = float(rule.get("delay_ms") or 0)

            # MQTT topic-aware rule
            if protocol in ("mqtt", "mqtts", "mqtt-ws"):
                new_b, changed, topics = rewrite_mqtt_publish_bytes(
                    cur,
                    topic_filter=rule.get("topic") or "#",
                    match_text=rule.get("match_text"),
                    replace_text=rule.get("replace_text"),
                    replace_payload=rule.get("replace_payload"),
                    regex=bool(rule.get("regex")),
                    drop=(act == "drop"),
                )
                if topics:
                    if delay_ms > 0:
                        await asyncio.sleep(min(delay_ms / 1000.0, 30.0))
                        rules_hit.append(f"proto_delay:{rid}")
                    if act == "drop" and changed:
                        rules_hit.append(f"proto_drop:{rid}")
                        if not new_b:
                            return b"", True, rules_hit
                        cur = new_b
                    elif changed:
                        cur = new_b
                        rules_hit.append(f"proto_rewrite:{rid}")
                continue

            # Textual / generic frame matching (Socket.IO event, regex/substring match)
            text = cur.decode("utf-8", errors="replace")
            ev_filter = rule.get("event")
            if ev_filter:
                dec = decode_websocket_payload(cur, is_text) if is_text else None
                ev_name = (dec or {}).get("event") or (dec or {}).get("message_type") or (dec or {}).get("command")
                if ev_name != ev_filter:
                    continue

            match_text = rule.get("match_text")
            matched = True
            if match_text is not None:
                if rule.get("regex"):
                    matched = bool(re.search(match_text, text))
                else:
                    matched = match_text in text
            if not matched:
                continue

            if delay_ms > 0:
                await asyncio.sleep(min(delay_ms / 1000.0, 30.0))
                rules_hit.append(f"proto_delay:{rid}")

            if act == "drop":
                rules_hit.append(f"proto_drop:{rid}")
                return b"", True, rules_hit

            if act == "rewrite":
                if rule.get("replace_payload") is not None:
                    rp = rule["replace_payload"]
                    cur = (json.dumps(rp, ensure_ascii=False) if isinstance(rp, (dict, list)) else str(rp)).encode("utf-8")
                    rules_hit.append(f"proto_rewrite:{rid}")
                elif match_text is not None:
                    if rule.get("regex"):
                        new_txt = re.sub(match_text, str(rule.get("replace_text") or ""), text)
                    else:
                        new_txt = text.replace(match_text, str(rule.get("replace_text") or ""))
                    if new_txt != text:
                        cur = new_txt.encode("utf-8")
                        rules_hit.append(f"proto_rewrite:{rid}")

        return cur, dropped, rules_hit

    # ---------- WebSocket Message Capture (+ Subprotocol Decoding & Live Rules) ----------
    async def websocket_message(self, flow: http.HTTPFlow) -> None:
        if not flow.websocket or not flow.websocket.messages:
            return
        msg = flow.websocket.messages[-1]
        direction = "client->server" if msg.from_client else "server->client"

        dec = decode_websocket_payload(msg.content, msg.is_text)
        proto_name = (dec or {}).get("subprotocol") or "ws"
        # Evaluate protocol rules for both specific subprotocol (e.g. socket.io, mqtt-ws) and generic 'ws'
        new_bytes, dropped, rules_hit = await self._apply_protocol_rules(
            protocol=proto_name, direction=direction, content=msg.content, is_text=msg.is_text
        )
        if not dropped and proto_name != "ws":
            new_bytes, dropped, extra_hits = await self._apply_protocol_rules(
                protocol="ws", direction=direction, content=new_bytes, is_text=msg.is_text
            )
            rules_hit.extend(extra_hits)

        if dropped:
            msg.drop()
        elif new_bytes != msg.content:
            msg.content = new_bytes

        flow_dir = flow.metadata.get("charles_saved_flow_dir")
        if not flow_dir:
            row = self.store.record_http_flow(
                method=flow.request.method,
                url=flow.request.pretty_url,
                http_version=flow.request.http_version,
                request_headers=list(flow.request.headers.items(multi=True)),
                request_body=b"",
                status_code=flow.response.status_code if flow.response else 101,
                reason="Switching Protocols",
                response_headers=list(flow.response.headers.items(multi=True)) if flow.response else [],
                response_body=b"",
                ssl_intercepted=bool(flow.metadata.get("ssl_intercepted")),
                rules_applied=flow.metadata.get("charles_rules", []),
            )
            flow_dir = row["flow_dir"]
            flow.metadata["charles_saved_flow_dir"] = flow_dir

        self.store.append_websocket_frame(
            flow_dir,
            direction=direction,
            is_text=msg.is_text,
            content=msg.content,
            rules_applied=rules_hit,
        )

    # ---------- Raw TCP / TLS / MQTT / Redis / STOMP Interception ----------
    async def tcp_message(self, flow: tcp.TCPFlow) -> None:
        if not flow.messages:
            return
        msg = flow.messages[-1]
        direction = "client->server" if msg.from_client else "server->client"
        srv_host, srv_port = (flow.server_conn.address[0], flow.server_conn.address[1]) if flow.server_conn and flow.server_conn.address else ("unknown", 0)
        local_port = flow.client_conn.sockname[1] if flow.client_conn and flow.client_conn.sockname else None
        if self._is_control_plane(srv_host, srv_port) or not self.rules.should_record(srv_host, srv_port):
            return

        hint = flow.metadata.get("proxylens_protocol") or self.rules.get_protocol_hint_for_port(srv_host, srv_port, local_port)
        decoded = decode_tcp_payload(msg.content, protocol_hint=hint)
        detected_proto = decoded.get("protocol") or hint or "tcp"
        flow.metadata["proxylens_protocol"] = detected_proto

        new_bytes, dropped, rules_hit = await self._apply_protocol_rules(
            protocol=detected_proto, direction=direction, content=msg.content, is_text=False
        )
        if dropped:
            msg.content = b""
        elif new_bytes != msg.content:
            msg.content = new_bytes
            decoded = decode_tcp_payload(msg.content, protocol_hint=detected_proto)

        flow_dir = flow.metadata.get("charles_saved_flow_dir")
        if not flow_dir:
            client_peer = f"{flow.client_conn.peername[0]}:{flow.client_conn.peername[1]}" if flow.client_conn and flow.client_conn.peername else ""
            row = self.store.start_protocol_flow(
                protocol=detected_proto,
                transport="tls" if (flow.server_conn and flow.server_conn.tls_established) else "tcp",
                host=srv_host,
                port=srv_port,
                client_addr=client_peer,
                ssl_intercepted=bool(flow.server_conn and flow.server_conn.tls_established),
                rules_applied=rules_hit,
            )
            flow_dir = row["flow_dir"]
            flow.metadata["charles_saved_flow_dir"] = flow_dir

        self.store.append_protocol_frame(
            flow_dir,
            direction=direction,
            protocol=detected_proto,
            decoded=decoded,
            size_bytes=len(msg.content),
            rules_applied=rules_hit,
        )

    # ---------- Raw UDP / CoAP Interception ----------
    async def udp_message(self, flow: udp.UDPFlow) -> None:
        if not flow.messages:
            return
        msg = flow.messages[-1]
        direction = "client->server" if msg.from_client else "server->client"
        srv_host, srv_port = (flow.server_conn.address[0], flow.server_conn.address[1]) if flow.server_conn and flow.server_conn.address else ("unknown", 0)
        local_port = flow.client_conn.sockname[1] if flow.client_conn and flow.client_conn.sockname else None
        if not self.rules.should_record(srv_host, srv_port):
            return

        hint = flow.metadata.get("proxylens_protocol") or self.rules.get_protocol_hint_for_port(srv_host, srv_port, local_port)
        decoded = decode_udp_payload(msg.content, protocol_hint=hint)
        detected_proto = decoded.get("protocol") or hint or "udp"
        flow.metadata["proxylens_protocol"] = detected_proto

        new_bytes, dropped, rules_hit = await self._apply_protocol_rules(
            protocol=detected_proto, direction=direction, content=msg.content, is_text=False
        )
        if dropped:
            msg.content = b""
        elif new_bytes != msg.content:
            msg.content = new_bytes
            decoded = decode_udp_payload(msg.content, protocol_hint=detected_proto)

        flow_dir = flow.metadata.get("charles_saved_flow_dir")
        if not flow_dir:
            client_peer = f"{flow.client_conn.peername[0]}:{flow.client_conn.peername[1]}" if flow.client_conn and flow.client_conn.peername else ""
            row = self.store.start_protocol_flow(
                protocol=detected_proto,
                transport="udp",
                host=srv_host,
                port=srv_port,
                client_addr=client_peer,
                rules_applied=rules_hit,
            )
            flow_dir = row["flow_dir"]
            flow.metadata["charles_saved_flow_dir"] = flow_dir

        self.store.append_protocol_frame(
            flow_dir,
            direction=direction,
            protocol=detected_proto,
            decoded=decoded,
            size_bytes=len(msg.content),
            rules_applied=rules_hit,
        )

    # ---------- DNS Proxy Interception & Live DNS Spoofing ----------
    def dns_request(self, flow: dns.DNSFlow) -> None:
        flow.metadata["charles_start_ts"] = time.perf_counter()
        flow.metadata["charles_rules"] = []
        q = flow.request.question
        if not q:
            return
        qname = q.name.rstrip(".")
        spoof = self.rules.resolve_dns_spoof(qname, 53)
        if spoof:
            target_ip, _tport, rule_id = spoof
            try:
                ip_obj = ipaddress.ip_address(target_ip)
                if ip_obj.version == 4 and q.type == dns.types.A:
                    flow.response = flow.request.succeed([dns.ResourceRecord.A(q.name, ip_obj, ttl=60)])
                    flow.metadata["charles_rules"].append(f"dns_spoof:{rule_id}")
                elif ip_obj.version == 6 and q.type == dns.types.AAAA:
                    flow.response = flow.request.succeed([dns.ResourceRecord.AAAA(q.name, ip_obj, ttl=60)])
                    flow.metadata["charles_rules"].append(f"dns_spoof:{rule_id}")
            except Exception:
                pass

    def dns_response(self, flow: dns.DNSFlow) -> None:
        q = flow.request.question
        if not q:
            return
        qname = q.name.rstrip(".")
        if not self.rules.should_record(qname, 53):
            return
        qtype = dns.types.to_str(q.type)
        answers: list[dict[str, Any]] = []
        rcode = "NOERROR"
        if flow.response:
            rcode = dns.response_codes.to_str(flow.response.response_code)
            for ans in flow.response.answers:
                val = None
                try:
                    if ans.type == dns.types.A:
                        val = str(ans.ipv4_address)
                    elif ans.type == dns.types.AAAA:
                        val = str(ans.ipv6_address)
                    elif ans.type in (dns.types.CNAME, dns.types.PTR):
                        val = ans.domain_name
                    elif ans.type == dns.types.TXT:
                        val = ans.text
                    else:
                        val = ans.data.hex()
                except Exception:
                    val = repr(ans.data)
                answers.append(
                    {
                        "name": ans.name,
                        "type": dns.types.to_str(ans.type),
                        "ttl": ans.ttl,
                        "data": val,
                    }
                )
        start_ts = flow.metadata.get("charles_start_ts")
        dur_ms = (time.perf_counter() - start_ts) * 1000.0 if start_ts else 0.0
        client_peer = f"{flow.client_conn.peername[0]}:{flow.client_conn.peername[1]}" if flow.client_conn and flow.client_conn.peername else ""
        self.store.record_dns_flow(
            qname=qname,
            qtype=qtype,
            answers=answers,
            response_code=rcode,
            duration_ms=dur_ms,
            client_addr=client_peer,
            rules_applied=flow.metadata.get("charles_rules", []),
        )

    # ---------- Error Capture ----------
    def error(self, flow: http.HTTPFlow) -> None:
        host = flow.request.host or ""
        port = flow.request.port or 80
        if host.lower() in MAGIC_HOSTS or not self.rules.should_record(host, port):
            return
        start_ts = flow.metadata.get("charles_start_ts")
        duration_ms = (time.perf_counter() - start_ts) * 1000.0 if start_ts else 0.0
        self.store.record_http_flow(
            method=flow.request.method,
            url=flow.request.pretty_url,
            http_version=flow.request.http_version,
            request_headers=list(flow.request.headers.items(multi=True)),
            request_body=flow.request.get_content(strict=False) or b"",
            status_code=None,
            reason="Error",
            response_headers=[],
            response_body=b"",
            duration_ms=duration_ms,
            ssl_intercepted=bool(flow.metadata.get("ssl_intercepted")),
            rules_applied=flow.metadata.get("charles_rules", []),
            error_message=str(flow.error.msg if flow.error else "Unknown proxy error"),
        )
