"""Unified controller backing all 29 Charles Proxy & Proxyman MCP tools and CLI commands."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from .ca import CAManager
from .chrome import ChromeRunner, DEFAULT_CDP_PORT
from .config import (
    AppPaths,
    DEFAULT_CONTROL_PORT,
    DEFAULT_PROXY_HOST,
    DEFAULT_PROXY_PORT,
    THROTTLE_PRESETS,
)
from .daemon import DaemonClient
from .dict_converter import (
    body_to_text_and_dict,
    flatten_dict,
    infer_schema,
    query_dict,
    run_transform_script,
)
from .mobile import MobileSetupManager
from .protocols import (
    build_coap_packet,
    build_connect_packet,
    build_disconnect_packet,
    build_publish_packet,
    decode_tcp_payload,
    decode_udp_payload,
    mqtt_topic_matches,
)
from .replay_har import (
    compose_or_repeat,
    export_code_snippet,
    export_curl,
    export_har,
    export_openapi,
    import_har,
    parse_curl,
)
from .rules import RuleManager
from .storage import SessionStore


class CharlesController:
    """Implements every Charles Proxy + Proxyman capability as clean, deterministic operations."""

    def __init__(self, paths: AppPaths | None = None) -> None:
        self.paths = (paths or AppPaths()).ensure()
        self.ca = CAManager(self.paths)
        self.rules = RuleManager(self.paths)
        self.store = SessionStore(self.paths)
        self.daemon = DaemonClient(self.paths)
        self.mobile = MobileSetupManager(self.paths, self.ca)
        self.chrome = ChromeRunner(self.paths, self.ca)

    def _sync_rules_to_daemon(self) -> bool:
        self.rules.save()
        return self.daemon.notify_rules_reload()

    def _active_proxy_host_port(self) -> tuple[str, int]:
        st = self.daemon.status()
        if st.get("running"):
            return str(st.get("proxy_host", DEFAULT_PROXY_HOST)), int(st.get("proxy_port", DEFAULT_PROXY_PORT))
        return DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT

    # 1. proxy_control
    def proxy_control(
        self,
        *,
        action: str = "status",
        host: str = DEFAULT_PROXY_HOST,
        port: int = DEFAULT_PROXY_PORT,
        control_port: int = DEFAULT_CONTROL_PORT,
        recording: bool | None = None,
        max_body_bytes: int | None = None,
    ) -> dict[str, Any]:
        act = action.lower()
        if act == "status":
            st = self.daemon.status()
            return {
                **st,
                "active_session_dir": str(self.store.active_dir),
                "recording": self.rules.reload().get("recording", True),
                "ssl_proxying": self.rules.state["ssl_proxying"],
                "ca_initialized": self.ca.ca_cert_pem.is_file(),
            }
        if act == "start":
            self.ca.ensure_ca()
            st = self.daemon.start(host=host, port=port, control_port=control_port)
            return {
                **st,
                "ca": self.ca.status(),
                "active_session_dir": str(self.store.active_dir),
            }
        if act == "stop":
            return self.daemon.stop()
        if act == "restart":
            cur = self.daemon.status()
            eff_host = host if host != DEFAULT_PROXY_HOST or not cur.get("running") else cur.get("proxy_host", host)
            eff_port = port if port != DEFAULT_PROXY_PORT or not cur.get("running") else int(cur.get("proxy_port", port))
            eff_ctrl = control_port if control_port != DEFAULT_CONTROL_PORT or not cur.get("running") else int(cur.get("control_port", control_port))
            self.daemon.stop()
            return self.daemon.start(host=eff_host, port=eff_port, control_port=eff_ctrl)
        if act == "configure":
            self.rules.reload()
            if recording is not None:
                self.rules.state["recording"] = bool(recording)
            if max_body_bytes is not None:
                self.rules.state["max_body_bytes"] = int(max_body_bytes)
            reloaded = self._sync_rules_to_daemon()
            # If user requested different bind host/port while running, restart onto new socket
            cur = self.daemon.status()
            restarted = False
            if cur.get("running") and (host != cur.get("proxy_host") or port != cur.get("proxy_port")):
                if host != DEFAULT_PROXY_HOST or port != DEFAULT_PROXY_PORT:
                    self.daemon.stop()
                    cur = self.daemon.start(host=host, port=port, control_port=int(cur.get("control_port", control_port)))
                    restarted = True
            return {
                "configured": True,
                "recording": self.rules.state["recording"],
                "max_body_bytes": self.rules.state["max_body_bytes"],
                "daemon_reloaded": reloaded,
                "daemon_restarted": restarted,
                "daemon": cur,
            }
        raise ValueError(f"Unsupported proxy_control action: {action}")

    # 2. ca_certificate
    def ca_certificate(
        self,
        *,
        action: str = "status",
        dest_path: str | None = None,
        fmt: str = "pem",
    ) -> dict[str, Any]:
        act = action.lower()
        ph, pp = self._active_proxy_host_port()
        if act == "status":
            self.ca.ensure_ca()
            return self.ca.status()
        if act == "regenerate":
            return self.ca.regenerate_ca()
        if act == "export":
            if not dest_path:
                raise ValueError("dest_path is required for action='export'")
            return self.ca.export_cert(dest_path, fmt=fmt)
        if act == "env_snippets":
            return self.mobile.client_env_snippets(ph, pp)
        raise ValueError(f"Unsupported ca_certificate action: {action}")

    # 3. ssl_proxying
    def ssl_proxying(
        self,
        *,
        action: str = "status",
        mode: str | None = None,
        pattern: str | None = None,
        port: str | None = None,
        list_type: str = "include",
        ssl_insecure_upstream: bool | None = None,
        client_cert_host: str | None = None,
        client_cert_path: str | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "status":
            return self.rules.snapshot()["ssl_proxying"]
        if act == "set_mode":
            if not mode:
                raise ValueError("mode is required ('selective', 'all', or 'off')")
            res = self.rules.ssl_set_mode(mode, ssl_insecure_upstream=ssl_insecure_upstream)
            self._sync_rules_to_daemon()
            return res
        if act == "add":
            if not pattern:
                raise ValueError("pattern is required (e.g. 'api.example.com:443' or '*.example.com')")
            entry = self.rules.ssl_add(pattern, list_type=list_type, port=port)
            self._sync_rules_to_daemon()
            return {"added": entry, "ssl_proxying": self.rules.snapshot()["ssl_proxying"]}
        if act == "remove":
            if not pattern:
                raise ValueError("pattern or rule id is required")
            res = self.rules.ssl_remove(pattern, list_type=list_type)
            self._sync_rules_to_daemon()
            return res
        if act == "clear":
            key = "exclude" if list_type == "exclude" else "include"
            self.rules.state["ssl_proxying"][key] = []
            self._sync_rules_to_daemon()
            return {"cleared": key, "ssl_proxying": self.rules.snapshot()["ssl_proxying"]}
        if act == "set_upstream_insecure":
            if ssl_insecure_upstream is None:
                raise ValueError("ssl_insecure_upstream boolean is required")
            self.rules.state["ssl_proxying"]["ssl_insecure_upstream"] = bool(ssl_insecure_upstream)
            self._sync_rules_to_daemon()
            return self.rules.snapshot()["ssl_proxying"]
        if act == "add_client_cert":
            if not client_cert_host or not client_cert_path:
                raise ValueError("client_cert_host and client_cert_path are required")
            entry = self.rules.add_rule(
                "ssl_proxying",  # handled directly below
                "cc",
                {},
            ) if False else None
            _ = entry
            cc = {
                "id": f"cc_{len(self.rules.state['ssl_proxying']['client_certs']) + 1}",
                "host": client_cert_host,
                "cert_path": str(Path(client_cert_path).expanduser().resolve()),
                "enabled": True,
            }
            self.rules.state["ssl_proxying"]["client_certs"].append(cc)
            self._sync_rules_to_daemon()
            return {"added": cc, "client_certs": self.rules.state["ssl_proxying"]["client_certs"]}
        raise ValueError(f"Unsupported ssl_proxying action: {action}")

    # 4. browser_chrome
    def browser_chrome(
        self,
        *,
        action: str = "status",
        url: str = "http://chls.pro/ssl",
        headless: bool = False,
        cdp_port: int = DEFAULT_CDP_PORT,
        proxy_localhost: bool = True,
        clean_profile: bool = False,
        wait_seconds: float = 2.0,
        js_expression: str | None = None,
    ) -> dict[str, Any]:
        act = action.lower()
        ph, pp = self._active_proxy_host_port()
        if act == "status":
            return self.chrome.status()
        if act == "launch":
            return self.chrome.launch(
                proxy_host=ph,
                proxy_port=pp,
                cdp_port=cdp_port,
                start_url=url,
                headless=headless,
                proxy_localhost=proxy_localhost,
                clean_profile=clean_profile,
            )
        if act == "navigate":
            return asyncio.run(
                self.chrome.navigate_and_inspect(
                    url,
                    wait_seconds=wait_seconds,
                    js_expression=js_expression,
                    ignore_cache=True,
                )
            )
        if act == "close":
            return self.chrome.close()
        raise ValueError(f"Unsupported browser_chrome action: {action}")

    # 5. mobile_setup (Android Emulator/ADB, iOS Simulator, iOS Physical Device, CLI Snippets)
    def mobile_setup(
        self,
        *,
        action: str = "detect",
        serial: str | None = None,
        android_mode: str = "adb_reverse",
        ios_udid: str = "booted",
        lan_ip: str | None = None,
        apply: bool = True,
        push_cert: bool = True,
    ) -> dict[str, Any]:
        ph, pp = self._active_proxy_host_port()
        act = action.lower()
        if act == "detect":
            return self.mobile.detect_environment(ph, pp)
        if act == "android_setup":
            return self.mobile.setup_android(
                proxy_port=pp,
                serial=serial,
                mode=android_mode,
                lan_ip=lan_ip,
                push_cert=push_cert,
                apply=apply,
            )
        if act == "android_reset":
            return self.mobile.reset_android(proxy_port=pp, serial=serial)
        if act == "ios_simulator_setup":
            return self.mobile.setup_ios_simulator(proxy_port=pp, udid=ios_udid, apply=apply)
        if act == "ios_device_setup":
            return self.mobile.setup_ios_device(proxy_port=pp, lan_ip=lan_ip)
        if act == "cli_snippets":
            return self.mobile.client_env_snippets(ph, pp)
        raise ValueError(f"Unsupported mobile_setup action: {action}")

    # 6. network_routing (Reverse Proxies, Upstream Proxy, ACL)
    def network_routing(
        self,
        *,
        action: str = "status",
        local_port: int | None = None,
        target_url: str | None = None,
        rule_id: str | None = None,
        upstream_enabled: bool | None = None,
        upstream_url: str | None = None,
        acl_enabled: bool | None = None,
        allowed_ips: list[str] | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "status":
            s = self.rules.snapshot()
            return {
                "reverse_proxies": s["reverse_proxies"],
                "upstream_proxy": s["upstream_proxy"],
                "acl": s["acl"],
            }
        if act == "reverse_add":
            if not local_port or not target_url:
                raise ValueError("local_port and target_url are required")
            entry = self.rules.add_rule(
                "reverse_proxies", "rev", {"local_port": int(local_port), "target_url": target_url}
            )
            self._sync_rules_to_daemon()
            return entry
        if act == "reverse_remove":
            if not rule_id:
                raise ValueError("rule_id is required")
            res = self.rules.remove_rule("reverse_proxies", rule_id)
            self._sync_rules_to_daemon()
            return res
        if act == "upstream_set":
            up = self.rules.state["upstream_proxy"]
            if upstream_enabled is not None:
                up["enabled"] = bool(upstream_enabled)
            if upstream_url is not None:
                up["url"] = upstream_url
            self._sync_rules_to_daemon()
            return self.rules.snapshot()["upstream_proxy"]
        if act == "acl_set":
            acl = self.rules.state["acl"]
            if acl_enabled is not None:
                acl["enabled"] = bool(acl_enabled)
            if allowed_ips is not None:
                acl["allowed_ips"] = list(allowed_ips)
            self._sync_rules_to_daemon()
            return self.rules.snapshot()["acl"]
        raise ValueError(f"Unsupported network_routing action: {action}")

    # 7. session_manage
    def session_manage(
        self,
        *,
        action: str = "list",
        name: str = "session",
        session_id: str | None = None,
        custom_dir: str | None = None,
        flow_id: str | None = None,
        tags: list[str] | None = None,
        notes: str | None = None,
    ) -> dict[str, Any]:
        act = action.lower()
        if act == "list":
            return {"active_session_dir": str(self.store.active_dir), "sessions": self.store.list_sessions()}
        if act == "new":
            res = self.store.create_session(name=name, custom_dir=custom_dir)
            self.daemon.notify_session_switch(res["session_dir"])
            res.pop("session_dir_path", None)
            return res
        if act == "switch":
            if not session_id:
                raise ValueError("session_id or path is required")
            res = self.store.switch_session(session_id)
            self.daemon.notify_session_switch(res["session_dir"])
            return res
        if act == "clear":
            return self.store.clear_active_session()
        if act == "delete":
            if not session_id:
                raise ValueError("session_id is required")
            res = self.store.delete_session(session_id)
            self.daemon.notify_session_switch(res["active_session_dir"])
            return res
        if act == "annotate":
            if not flow_id:
                raise ValueError("flow_id is required")
            return self.store.annotate_flow(flow_id, tags=tags, notes=notes)
        raise ValueError(f"Unsupported session_manage action: {action}")

    # 8. focus_and_filter
    def focus_and_filter(
        self,
        *,
        action: str = "status",
        host: str | None = None,
        include_hosts: list[str] | None = None,
        exclude_hosts: list[str] | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "status":
            s = self.rules.snapshot()
            return {"focus_hosts": s["focus_hosts"], "recording_filter": s["recording_filter"]}
        if act == "focus_add":
            if not host:
                raise ValueError("host is required")
            if host not in self.rules.state["focus_hosts"]:
                self.rules.state["focus_hosts"].append(host)
            self._sync_rules_to_daemon()
            return {"focus_hosts": self.rules.state["focus_hosts"]}
        if act == "focus_remove":
            self.rules.state["focus_hosts"] = [h for h in self.rules.state["focus_hosts"] if h != host]
            self._sync_rules_to_daemon()
            return {"focus_hosts": self.rules.state["focus_hosts"]}
        if act == "focus_clear":
            self.rules.state["focus_hosts"] = []
            self._sync_rules_to_daemon()
            return {"focus_hosts": []}
        if act == "recording_filter_set":
            if include_hosts is not None:
                self.rules.state["recording_filter"]["include"] = list(include_hosts)
            if exclude_hosts is not None:
                self.rules.state["recording_filter"]["exclude"] = list(exclude_hosts)
            self._sync_rules_to_daemon()
            return {"recording_filter": self.rules.state["recording_filter"]}
        raise ValueError(f"Unsupported focus_and_filter action: {action}")

    # 9. traffic_sequence
    def traffic_sequence(
        self,
        *,
        host: str | None = None,
        url_regex: str | None = None,
        method: str | None = None,
        status: int | None = None,
        status_min: int | None = None,
        status_max: int | None = None,
        mime: str | None = None,
        ssl_only: bool | None = None,
        modified_only: bool = False,
        focused_only: bool = False,
        min_duration_ms: float | None = None,
        limit: int = 50,
        offset: int = 0,
        reverse: bool = True,
    ) -> dict[str, Any]:
        focused = self.rules.reload().get("focus_hosts", []) if focused_only else None
        return self.store.list_sequence(
            host=host,
            url_regex=url_regex,
            method=method,
            status=status,
            status_min=status_min,
            status_max=status_max,
            mime=mime,
            ssl_only=ssl_only,
            modified_only=modified_only,
            min_duration_ms=min_duration_ms,
            focused_hosts=focused,
            limit=limit,
            offset=offset,
            reverse=reverse,
        )

    # 10. traffic_structure
    def traffic_structure(self, *, focused_only: bool = False) -> dict[str, Any]:
        focused = self.rules.reload().get("focus_hosts", []) if focused_only else None
        return self.store.get_structure(focused_hosts=focused)

    # 11. traffic_inspect
    def traffic_inspect(
        self,
        *,
        flow_id: str | int | None = None,
        summary_only: bool = False,
        include_headers: bool = True,
        include_schema: bool = True,
        body_target: str = "response",
        body_start_line: int = 1,
        body_max_lines: int = 80,
    ) -> dict[str, Any]:
        if summary_only or flow_id is None:
            return self.store.summary_stats()
        return self.store.get_flow(
            flow_id,
            include_headers=include_headers,
            include_schema=include_schema,
            body_target=body_target,
            body_start_line=body_start_line,
            body_max_lines=body_max_lines,
        )

    # 12. traffic_grep
    def traffic_grep(
        self,
        *,
        pattern: str,
        regex: bool = True,
        case_sensitive: bool = False,
        scope: str = "all",
        host: str | None = None,
        context_lines: int = 2,
        max_matches: int = 50,
    ) -> dict[str, Any]:
        return self.store.grep_session(
            pattern,
            regex=regex,
            case_sensitive=case_sensitive,
            scope=scope,
            host=host,
            context_lines=context_lines,
            max_matches=max_matches,
        )

    # 13. traffic_diff
    def traffic_diff(self, *, flow_a: str | int, flow_b: str | int) -> dict[str, Any]:
        return self.store.diff_flows(flow_a, flow_b)

    # 14. traffic_stream_frames
    def traffic_stream_frames(
        self,
        *,
        flow_id: str | int,
        kind: str = "auto",
        offset: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        fdir = self.store.find_flow_dir(flow_id)
        ws_p = fdir / "websocket_frames.jsonl"
        sse_p = fdir / "sse_events.jsonl"
        target = ws_p if (kind == "ws" or (kind == "auto" and ws_p.is_file())) else sse_p
        if not target.is_file():
            return {"flow_dir": str(fdir), "kind": kind, "total": 0, "frames": []}
        lines = [json.loads(l) for l in target.read_text(encoding="utf-8").splitlines() if l.strip()]
        return {
            "flow_dir": str(fdir),
            "file": str(target),
            "total": len(lines),
            "offset": offset,
            "frames": lines[offset : offset + limit],
        }

    # 15. traffic_to_dict
    def traffic_to_dict(
        self,
        *,
        flow_id: str | int,
        target: str = "response",
        flatten: bool = False,
        schema_only: bool = False,
        save_to_file: str | None = None,
        max_preview_chars: int = 12000,
    ) -> dict[str, Any]:
        fdir = self.store.find_flow_dir(flow_id)
        meta = json.loads((fdir / "meta.json").read_text(encoding="utf-8"))
        dict_file = fdir / ("request_dict.json" if target == "request" else "response_dict.json")
        bin_file = fdir / ("request_body.bin" if target == "request" else "response_body.bin")
        ct = meta.get("request_content_type" if target == "request" else "response_content_type", "")

        if dict_file.is_file():
            data = json.loads(dict_file.read_text(encoding="utf-8"))
        elif bin_file.is_file():
            _, data, _ = body_to_text_and_dict(bin_file.read_bytes(), ct)
            if data is not None:
                dict_file.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        else:
            data = None

        if target == "full":
            req_h = json.loads((fdir / "request_headers.json").read_text(encoding="utf-8")) if (fdir / "request_headers.json").is_file() else {}
            resp_h = json.loads((fdir / "response_headers.json").read_text(encoding="utf-8")) if (fdir / "response_headers.json").is_file() else {}
            req_d = json.loads((fdir / "request_dict.json").read_text(encoding="utf-8")) if (fdir / "request_dict.json").is_file() else None
            resp_d = json.loads((fdir / "response_dict.json").read_text(encoding="utf-8")) if (fdir / "response_dict.json").is_file() else None
            data = {
                "meta": meta,
                "request": {**req_h, "body": req_d},
                "response": {**resp_h, "body": resp_d},
            }

        out_obj = flatten_dict(data) if (flatten and data is not None) else data
        schema = infer_schema(data) if data is not None else None

        saved_path = None
        if save_to_file:
            sp = Path(save_to_file).expanduser().resolve()
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(json.dumps(out_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            saved_path = str(sp)

        if schema_only:
            return {
                "flow_id": meta["flow_id"],
                "dict_path": str(dict_file) if dict_file.is_file() else None,
                "saved_path": saved_path,
                "schema": schema,
            }

        serialized = json.dumps(out_obj, indent=2, ensure_ascii=False)
        truncated = len(serialized) > max_preview_chars
        return {
            "flow_id": meta["flow_id"],
            "dict_path": str(dict_file) if dict_file.is_file() else None,
            "saved_path": saved_path,
            "flattened": flatten,
            "truncated": truncated,
            "data": out_obj if not truncated else None,
            "preview": serialized[:max_preview_chars] if truncated else None,
            "schema": schema,
        }

    # 16. traffic_query_dict
    def traffic_query_dict(
        self,
        *,
        flow_id: str | int,
        query: str,
        target: str = "response",
    ) -> dict[str, Any]:
        fdir = self.store.find_flow_dir(flow_id)
        if target == "headers":
            p = fdir / "response_headers.json"
        elif target == "request_headers":
            p = fdir / "request_headers.json"
        elif target == "request":
            p = fdir / "request_dict.json"
        else:
            p = fdir / "response_dict.json"
        if not p.is_file():
            raise FileNotFoundError(f"Dictionary file not found: {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        val = query_dict(data, query)
        return {"flow_dir": str(fdir), "source_file": str(p), "query": query, "result": val}

    # 17. traffic_transform_script
    def traffic_transform_script(
        self,
        *,
        script_code: str | None = None,
        script_path: str | None = None,
        flow_ids: list[str] | None = None,
        host: str | None = None,
        url_regex: str | None = None,
        output_filename: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        if flow_ids:
            dirs = [self.store.find_flow_dir(fid) for fid in flow_ids]
        else:
            seq = self.store.list_sequence(host=host, url_regex=url_regex, limit=limit, reverse=False)
            dirs = [Path(r["flow_dir"]) for r in seq["flows"]]

        flows_payload: list[dict[str, Any]] = []
        for fdir in dirs:
            if not (fdir / "meta.json").is_file():
                continue
            meta = json.loads((fdir / "meta.json").read_text(encoding="utf-8"))
            req_h = json.loads((fdir / "request_headers.json").read_text(encoding="utf-8")) if (fdir / "request_headers.json").is_file() else {}
            resp_h = json.loads((fdir / "response_headers.json").read_text(encoding="utf-8")) if (fdir / "response_headers.json").is_file() else {}
            req_d = json.loads((fdir / "request_dict.json").read_text(encoding="utf-8")) if (fdir / "request_dict.json").is_file() else None
            resp_d = json.loads((fdir / "response_dict.json").read_text(encoding="utf-8")) if (fdir / "response_dict.json").is_file() else None
            flows_payload.append(
                {
                    "meta": meta,
                    "request_headers": req_h,
                    "response_headers": resp_h,
                    "request_dict": req_d,
                    "response_dict": resp_d,
                }
            )

        result = run_transform_script(flows_payload, script_code=script_code, script_path=script_path)
        saved_path = None
        if output_filename:
            out_p = self.store.transforms_dir / output_filename
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
            saved_path = str(out_p)

        serialized = json.dumps(result, indent=2, ensure_ascii=False, default=str)
        truncated = len(serialized) > 12000
        return {
            "processed_flows": len(flows_payload),
            "saved_path": saved_path,
            "truncated": truncated,
            "result": result if not truncated else None,
            "preview": serialized[:12000] if truncated else None,
        }

    # 18. map_local
    def map_local(
        self,
        *,
        action: str = "list",
        rule_id: str | None = None,
        name: str | None = None,
        match: dict[str, Any] | None = None,
        local_file: str | None = None,
        local_dir: str | None = None,
        strip_path_prefix: str | None = None,
        inline_body: Any = None,
        status_code: int = 200,
        content_type: str | None = None,
        headers: dict[str, str] | None = None,
        cors: bool = True,
        delay_ms: int = 0,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "list":
            return {"rules": self.rules.list_rules("map_local")}
        if act == "add":
            if not match:
                raise ValueError("match object is required (e.g. {'host': 'example.com', 'path': '/api/*'})")
            if local_file is None and local_dir is None and inline_body is None:
                raise ValueError("Provide one of: local_file, local_dir, or inline_body")
            rule: dict[str, Any] = {
                "name": name or "map_local_rule",
                "match": match,
                "status_code": status_code,
                "content_type": content_type,
                "headers": headers or {},
                "cors": cors,
                "delay_ms": delay_ms,
                "enabled": True if enabled is None else bool(enabled),
            }
            if local_file:
                rule["local_file"] = str(Path(local_file).expanduser().resolve())
            if local_dir:
                rule["local_dir"] = str(Path(local_dir).expanduser().resolve())
                if strip_path_prefix:
                    rule["strip_path_prefix"] = strip_path_prefix
            if inline_body is not None:
                rule["inline_body"] = inline_body
                # Also write a readable copy under session/mocks/
                ext = ".json" if isinstance(inline_body, (dict, list)) else ".txt"
                mock_path = self.store.mocks_dir / f"mock_{len(self.rules.state['map_local']) + 1}{ext}"
                mock_path.parent.mkdir(parents=True, exist_ok=True)
                mock_path.write_text(
                    json.dumps(inline_body, indent=2, ensure_ascii=False) if isinstance(inline_body, (dict, list)) else str(inline_body),
                    encoding="utf-8",
                )
                rule["mock_preview_file"] = str(mock_path)
            entry = self.rules.add_rule("map_local", "ml", rule)
            self._sync_rules_to_daemon()
            return entry
        if act == "update":
            if not rule_id:
                raise ValueError("rule_id is required")
            updates = {
                k: v
                for k, v in {
                    "name": name,
                    "match": match,
                    "local_file": str(Path(local_file).expanduser().resolve()) if local_file else None,
                    "local_dir": str(Path(local_dir).expanduser().resolve()) if local_dir else None,
                    "inline_body": inline_body,
                    "status_code": status_code,
                    "content_type": content_type,
                    "headers": headers,
                    "cors": cors,
                    "delay_ms": delay_ms,
                    "enabled": enabled,
                }.items()
                if v is not None
            }
            res = self.rules.update_rule("map_local", rule_id, updates)
            self._sync_rules_to_daemon()
            return res
        if act == "remove":
            if not rule_id:
                raise ValueError("rule_id is required")
            res = self.rules.remove_rule("map_local", rule_id)
            self._sync_rules_to_daemon()
            return res
        if act == "toggle":
            if not rule_id:
                raise ValueError("rule_id is required")
            res = self.rules.toggle_rule("map_local", rule_id, enabled=enabled)
            self._sync_rules_to_daemon()
            return res
        if act == "clear":
            res = self.rules.clear_rules("map_local")
            self._sync_rules_to_daemon()
            return res
        raise ValueError(f"Unsupported map_local action: {action}")

    # 19. map_remote
    def map_remote(
        self,
        *,
        action: str = "list",
        rule_id: str | None = None,
        name: str | None = None,
        match: dict[str, Any] | None = None,
        target: dict[str, Any] | None = None,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "list":
            return {"rules": self.rules.list_rules("map_remote")}
        if act == "add":
            if not match or not target:
                raise ValueError("match and target objects are required")
            entry = self.rules.add_rule(
                "map_remote",
                "mr",
                {"name": name or "map_remote_rule", "match": match, "target": target, "enabled": True if enabled is None else bool(enabled)},
            )
            self._sync_rules_to_daemon()
            return entry
        if act == "remove":
            res = self.rules.remove_rule("map_remote", rule_id or "")
            self._sync_rules_to_daemon()
            return res
        if act == "toggle":
            res = self.rules.toggle_rule("map_remote", rule_id or "", enabled=enabled)
            self._sync_rules_to_daemon()
            return res
        if act == "clear":
            res = self.rules.clear_rules("map_remote")
            self._sync_rules_to_daemon()
            return res
        raise ValueError(f"Unsupported map_remote action: {action}")

    # 20. rewrite_rules
    def rewrite_rules(
        self,
        *,
        action: str = "list",
        rule_id: str | None = None,
        name: str | None = None,
        match: dict[str, Any] | None = None,
        actions: list[dict[str, Any]] | None = None,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "list":
            return {"rules": self.rules.list_rules("rewrite_rules")}
        if act == "add":
            if not match or not actions:
                raise ValueError("match and actions list are required")
            entry = self.rules.add_rule(
                "rewrite_rules",
                "rw",
                {"name": name or "rewrite_rule", "match": match, "actions": actions, "enabled": True if enabled is None else bool(enabled)},
            )
            self._sync_rules_to_daemon()
            return entry
        if act == "remove":
            res = self.rules.remove_rule("rewrite_rules", rule_id or "")
            self._sync_rules_to_daemon()
            return res
        if act == "toggle":
            res = self.rules.toggle_rule("rewrite_rules", rule_id or "", enabled=enabled)
            self._sync_rules_to_daemon()
            return res
        if act == "clear":
            res = self.rules.clear_rules("rewrite_rules")
            self._sync_rules_to_daemon()
            return res
        raise ValueError(f"Unsupported rewrite_rules action: {action}")

    # 21. breakpoints
    def breakpoints(
        self,
        *,
        action: str = "list",
        rule_id: str | None = None,
        match: dict[str, Any] | None = None,
        phase: str = "both",
        timeout_seconds: float = 30.0,
        timeout_action: str = "resume",
        flow_id: str | None = None,
        resolution: str = "resume",
        modified_method: str | None = None,
        modified_url: str | None = None,
        modified_headers: dict[str, Any] | None = None,
        modified_status: int | None = None,
        modified_body: Any = None,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "list":
            return {
                "rules": self.rules.list_rules("breakpoints"),
                "pending": self.daemon.get_pending_breakpoints(),
            }
        if act == "pending":
            return {"pending": self.daemon.get_pending_breakpoints()}
        if act == "add":
            if not match:
                raise ValueError("match object is required")
            entry = self.rules.add_rule(
                "breakpoints",
                "bp",
                {
                    "match": match,
                    "phase": phase,
                    "timeout_seconds": timeout_seconds,
                    "timeout_action": timeout_action,
                    "enabled": True if enabled is None else bool(enabled),
                },
            )
            self._sync_rules_to_daemon()
            return entry
        if act == "remove":
            res = self.rules.remove_rule("breakpoints", rule_id or "")
            self._sync_rules_to_daemon()
            return res
        if act == "clear":
            res = self.rules.clear_rules("breakpoints")
            self._sync_rules_to_daemon()
            return res
        if act == "resolve":
            if not flow_id:
                raise ValueError("flow_id is required to resolve a paused breakpoint")
            payload: dict[str, Any] = {"flow_id": flow_id, "action": resolution}
            if modified_method is not None:
                payload["modified_method"] = modified_method
            if modified_url is not None:
                payload["modified_url"] = modified_url
            if modified_headers is not None:
                payload["modified_headers"] = modified_headers
            if modified_status is not None:
                payload["modified_status"] = modified_status
                payload["status_code"] = modified_status
            if modified_body is not None:
                payload["modified_body"] = modified_body
                payload["body"] = modified_body
            return self.daemon.resolve_breakpoint(payload)
        if act == "resolve_all":
            return self.daemon.resolve_breakpoint({"resolve_all": True, "action": resolution})
        raise ValueError(f"Unsupported breakpoints action: {action}")

    # 22. script_hooks
    def script_hooks(
        self,
        *,
        action: str = "list",
        rule_id: str | None = None,
        name: str | None = None,
        match: dict[str, Any] | None = None,
        code: str | None = None,
        script_path: str | None = None,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "list":
            return {"hooks": self.rules.list_rules("script_hooks")}
        if act == "add":
            if not match or (not code and not script_path):
                raise ValueError("match and either code or script_path are required")
            entry = self.rules.add_rule(
                "script_hooks",
                "sc",
                {
                    "name": name or "script_hook",
                    "match": match,
                    "code": code,
                    "script_path": str(Path(script_path).expanduser().resolve()) if script_path else None,
                    "enabled": True if enabled is None else bool(enabled),
                },
            )
            self._sync_rules_to_daemon()
            return entry
        if act == "remove":
            res = self.rules.remove_rule("script_hooks", rule_id or "")
            self._sync_rules_to_daemon()
            return res
        if act == "toggle":
            res = self.rules.toggle_rule("script_hooks", rule_id or "", enabled=enabled)
            self._sync_rules_to_daemon()
            return res
        if act == "clear":
            res = self.rules.clear_rules("script_hooks")
            self._sync_rules_to_daemon()
            return res
        raise ValueError(f"Unsupported script_hooks action: {action}")

    # 23. network_throttle
    def network_throttle(
        self,
        *,
        action: str = "status",
        enabled: bool | None = None,
        preset: str | None = None,
        download_kbps: float | None = None,
        upload_kbps: float | None = None,
        latency_ms: int | None = None,
        jitter_ms: int | None = None,
        error_rate_percent: float | None = None,
        only_selected_hosts: bool | None = None,
        selected_hosts: list[str] | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "status":
            return self.rules.snapshot()["throttle"]
        if act == "presets":
            return {"presets": THROTTLE_PRESETS}
        if act == "set":
            res = self.rules.set_throttle(
                enabled=enabled,
                preset=preset,
                download_kbps=download_kbps,
                upload_kbps=upload_kbps,
                latency_ms=latency_ms,
                jitter_ms=jitter_ms,
                error_rate_percent=error_rate_percent,
                only_selected_hosts=only_selected_hosts,
                selected_hosts=selected_hosts,
            )
            self._sync_rules_to_daemon()
            return res
        if act == "disable":
            res = self.rules.set_throttle(enabled=False)
            self._sync_rules_to_daemon()
            return res
        raise ValueError(f"Unsupported network_throttle action: {action}")

    # 24. block_allow_list
    def block_allow_list(
        self,
        *,
        action: str = "list",
        rule_id: str | None = None,
        match: dict[str, Any] | None = None,
        block_action: str = "403",
        allow_enabled: bool | None = None,
        allow_hosts: list[str] | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "list":
            s = self.rules.snapshot()
            return {"block_list": s["block_list"], "allow_list": s["allow_list"]}
        if act == "block_add":
            if not match:
                raise ValueError("match object is required")
            entry = self.rules.add_rule("block_list", "blk", {"match": match, "action": block_action})
            self._sync_rules_to_daemon()
            return entry
        if act == "block_remove":
            res = self.rules.remove_rule("block_list", rule_id or "")
            self._sync_rules_to_daemon()
            return res
        if act == "block_clear":
            res = self.rules.clear_rules("block_list")
            self._sync_rules_to_daemon()
            return res
        if act == "allow_set":
            al = self.rules.state["allow_list"]
            if allow_enabled is not None:
                al["enabled"] = bool(allow_enabled)
            if allow_hosts is not None:
                al["hosts"] = list(allow_hosts)
            self._sync_rules_to_daemon()
            return self.rules.snapshot()["allow_list"]
        raise ValueError(f"Unsupported block_allow_list action: {action}")

    # 25. dns_spoof
    def dns_spoof(
        self,
        *,
        action: str = "list",
        rule_id: str | None = None,
        host: str | None = None,
        target_ip: str | None = None,
        target_port: int | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "list":
            return {"rules": self.rules.list_rules("dns_spoof")}
        if act == "add":
            if not host or not target_ip:
                raise ValueError("host and target_ip are required")
            entry = self.rules.add_rule(
                "dns_spoof", "dns", {"host": host, "target_ip": target_ip, "target_port": target_port}
            )
            self._sync_rules_to_daemon()
            return entry
        if act == "remove":
            res = self.rules.remove_rule("dns_spoof", rule_id or "")
            self._sync_rules_to_daemon()
            return res
        if act == "clear":
            res = self.rules.clear_rules("dns_spoof")
            self._sync_rules_to_daemon()
            return res
        raise ValueError(f"Unsupported dns_spoof action: {action}")

    # 26. cache_and_cookies
    def cache_and_cookies(
        self,
        *,
        action: str = "status",
        no_caching_enabled: bool | None = None,
        no_caching_hosts: list[str] | None = None,
        block_cookies_enabled: bool | None = None,
        block_request_cookies: bool | None = None,
        block_response_set_cookie: bool | None = None,
        block_cookies_hosts: list[str] | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "status":
            s = self.rules.snapshot()
            return {"no_caching": s["no_caching"], "block_cookies": s["block_cookies"]}
        if act == "set":
            nc = self.rules.state["no_caching"]
            if no_caching_enabled is not None:
                nc["enabled"] = bool(no_caching_enabled)
            if no_caching_hosts is not None:
                nc["hosts"] = list(no_caching_hosts)
                nc["only_selected_hosts"] = len(no_caching_hosts) > 0
            bc = self.rules.state["block_cookies"]
            if block_cookies_enabled is not None:
                bc["enabled"] = bool(block_cookies_enabled)
            if block_request_cookies is not None:
                bc["block_request_cookies"] = bool(block_request_cookies)
            if block_response_set_cookie is not None:
                bc["block_response_set_cookie"] = bool(block_response_set_cookie)
            if block_cookies_hosts is not None:
                bc["hosts"] = list(block_cookies_hosts)
                bc["only_selected_hosts"] = len(block_cookies_hosts) > 0
            self._sync_rules_to_daemon()
            return {
                "no_caching": self.rules.state["no_caching"],
                "block_cookies": self.rules.state["block_cookies"],
            }
        raise ValueError(f"Unsupported cache_and_cookies action: {action}")

    # 27. mirror_tool
    def mirror_tool(
        self,
        *,
        action: str = "status",
        enabled: bool | None = None,
        save_dir: str | None = None,
        hosts: list[str] | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "status":
            m = self.rules.snapshot()["mirror"]
            m.setdefault("effective_save_dir", m.get("save_dir") or str(self.store.mirror_dir))
            return m
        if act == "set":
            m = self.rules.state["mirror"]
            if enabled is not None:
                m["enabled"] = bool(enabled)
            if save_dir is not None:
                m["save_dir"] = str(Path(save_dir).expanduser().resolve())
            if hosts is not None:
                m["hosts"] = list(hosts)
            self._sync_rules_to_daemon()
            return self.rules.snapshot()["mirror"]
        raise ValueError(f"Unsupported mirror_tool action: {action}")

    # 28. request_compose_repeat
    def request_compose_repeat(
        self,
        *,
        flow_id: str | int | None = None,
        method: str | None = None,
        url: str | None = None,
        headers: dict[str, str] | None = None,
        query_params: dict[str, str] | None = None,
        body: Any = None,
        via_proxy: bool = True,
        iterations: int = 1,
        concurrency: int = 1,
        delay_ms: int = 0,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        proxy_url = None
        if via_proxy:
            st = self.daemon.status()
            if st.get("running"):
                proxy_url = f"http://{st['proxy_host']}:{st['proxy_port']}"
        return asyncio.run(
            compose_or_repeat(
                store=self.store,
                ca=self.ca,
                proxy_url=proxy_url,
                flow_id=flow_id,
                method=method,
                url=url,
                headers=headers,
                query_params=query_params,
                body=body,
                iterations=iterations,
                concurrency=concurrency,
                delay_ms=delay_ms,
                timeout=timeout,
            )
        )

    # 29. import_export
    def import_export(
        self,
        *,
        action: str,
        path: str | None = None,
        flow_id: str | int | None = None,
        flow_ids: list[str] | None = None,
        host: str | None = None,
        curl_command: str | None = None,
        language: str = "python",
        create_new_session: bool = False,
        replace_rules: bool = True,
    ) -> dict[str, Any]:
        act = action.lower()
        if act == "export_har":
            out = path or str(self.store.active_dir / "session.har")
            return export_har(self.store, out, host=host, flow_ids=flow_ids)
        if act == "export_openapi":
            out = path or str(self.store.active_dir / "openapi.json")
            return export_openapi(self.store, out, host=host)
        if act == "import_har":
            if not path:
                raise ValueError("path to .har file is required")
            return import_har(self.store, path, create_new_session=create_new_session)
        if act == "export_curl":
            if flow_id is None:
                raise ValueError("flow_id is required")
            return {"flow_id": str(flow_id), "curl": export_curl(self.store, flow_id)}
        if act == "parse_curl":
            if not curl_command:
                raise ValueError("curl_command is required")
            return parse_curl(curl_command)
        if act == "export_code":
            if flow_id is None:
                raise ValueError("flow_id is required")
            return {"flow_id": str(flow_id), "language": language, "code": export_code_snippet(self.store, flow_id, language=language)}
        if act == "export_rules":
            out = Path(path or (self.store.active_dir / "rules_profile.json")).expanduser().resolve()
            out.parent.mkdir(parents=True, exist_ok=True)
            data = self.rules.reload()
            out.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            return {"exported_path": str(out)}
        if act == "import_rules":
            if not path:
                raise ValueError("path to rules JSON file is required")
            loaded = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
            state = self.rules.import_profile(loaded, replace=replace_rules)
            self._sync_rules_to_daemon()
            return {"imported": True, "ssl_mode": state["ssl_proxying"]["mode"]}
        if act == "reset_rules":
            self.rules.reset()
            self._sync_rules_to_daemon()
            return {"reset": True}
        raise ValueError(f"Unsupported import_export action: {action}")

    # 30. protocol_listeners (MQTT/MQTTS, Redis, CoAP, Raw TCP/TLS/UDP, SOCKS5, DNS Proxy)
    def protocol_listeners(
        self,
        *,
        action: str = "status",
        rule_id: str | None = None,
        name: str | None = None,
        protocol: str = "mqtt",
        local_port: int | None = None,
        target_host: str | None = None,
        target_port: int | None = None,
        tls: bool = False,
        port: int | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        pl = self.rules.state.setdefault(
            "protocol_listeners",
            {"socks5": {"enabled": False, "port": 1080}, "dns": {"enabled": False, "port": 5353}, "services": []},
        )
        act = action.lower()
        if act == "status":
            return pl
        if act == "enable_socks5":
            pl["socks5"]["enabled"] = True
            if port is not None or local_port is not None:
                pl["socks5"]["port"] = int(port or local_port)
            self._sync_rules_to_daemon()
            return {"socks5": pl["socks5"], "protocol_listeners": pl}
        if act == "disable_socks5":
            pl["socks5"]["enabled"] = False
            self._sync_rules_to_daemon()
            return {"socks5": pl["socks5"]}
        if act == "enable_dns":
            pl["dns"]["enabled"] = True
            if port is not None or local_port is not None:
                pl["dns"]["port"] = int(port or local_port)
            self._sync_rules_to_daemon()
            return {"dns": pl["dns"], "protocol_listeners": pl}
        if act == "disable_dns":
            pl["dns"]["enabled"] = False
            self._sync_rules_to_daemon()
            return {"dns": pl["dns"]}
        if act == "add":
            if not (local_port and target_host and target_port):
                raise ValueError("local_port, target_host, and target_port are required")
            entry = {
                "id": f"pl_{len(pl['services']) + 1}_{int(local_port)}",
                "name": name or f"{protocol}_{local_port}",
                "protocol": protocol.lower(),
                "local_port": int(local_port),
                "target_host": target_host,
                "target_port": int(target_port),
                "tls": bool(tls or protocol.lower() in ("tls", "mqtts")),
                "enabled": True,
            }
            pl["services"].append(entry)
            self._sync_rules_to_daemon()
            return {"added": entry, "protocol_listeners": pl}
        if act == "remove":
            if not rule_id:
                raise ValueError("rule_id is required")
            before = len(pl["services"])
            pl["services"] = [s for s in pl["services"] if s.get("id") != rule_id and s.get("name") != rule_id]
            self._sync_rules_to_daemon()
            return {"removed": before - len(pl["services"]), "protocol_listeners": pl}
        raise ValueError(f"Unsupported protocol_listeners action: {action}")

    # 31. protocol_rules (Live MQTT topic rewrite/drop, Socket.IO/WS/TCP/UDP mutate & delay)
    def protocol_rules(
        self,
        *,
        action: str = "list",
        rule_id: str | None = None,
        name: str | None = None,
        protocol: str = "*",
        direction: str = "both",
        topic: str | None = None,
        event: str | None = None,
        match_text: str | None = None,
        replace_text: str | None = None,
        replace_payload: Any = None,
        regex: bool = False,
        rule_action: str = "rewrite",
        delay_ms: int = 0,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        self.rules.reload()
        act = action.lower()
        if act == "list":
            return {"rules": self.rules.list_rules("protocol_rules")}
        if act == "add":
            entry = self.rules.add_rule(
                "protocol_rules",
                "pr",
                {
                    "name": name or f"{protocol}_{rule_action}",
                    "protocol": protocol.lower(),
                    "direction": direction.lower(),
                    "topic": topic,
                    "event": event,
                    "match_text": match_text,
                    "replace_text": replace_text,
                    "replace_payload": replace_payload,
                    "regex": bool(regex),
                    "action": rule_action.lower(),
                    "delay_ms": int(delay_ms),
                    "enabled": True if enabled is None else bool(enabled),
                },
            )
            self._sync_rules_to_daemon()
            return entry
        if act == "remove":
            res = self.rules.remove_rule("protocol_rules", rule_id or "")
            self._sync_rules_to_daemon()
            return res
        if act == "toggle":
            res = self.rules.toggle_rule("protocol_rules", rule_id or "", enabled=enabled)
            self._sync_rules_to_daemon()
            return res
        if act == "clear":
            res = self.rules.clear_rules("protocol_rules")
            self._sync_rules_to_daemon()
            return res
        raise ValueError(f"Unsupported protocol_rules action: {action}")

    # 32. protocol_inspect_replay (Inspect/grep MQTT/WS/Socket.IO/Redis/CoAP/DNS frames + live MQTT/TCP/UDP/DNS replay)
    def protocol_inspect_replay(
        self,
        *,
        action: str = "list_frames",
        flow_id: str | int | None = None,
        protocol: str | None = None,
        topic: str | None = None,
        event: str | None = None,
        direction: str | None = None,
        pattern: str | None = None,
        host: str = "127.0.0.1",
        port: int | None = None,
        payload: Any = None,
        qos: int = 0,
        retain: bool = False,
        client_id: str = "proxylens-publisher",
        qname: str | None = None,
        qtype: str = "A",
        coap_path: str | None = None,
        timeout: float = 5.0,
        limit: int = 50,
    ) -> dict[str, Any]:
        import re
        import socket

        act = action.lower()
        if act in ("list_frames", "grep_frames"):
            frames_out: list[dict[str, Any]] = []
            pat_re = re.compile(pattern, re.IGNORECASE) if pattern else None
            rows = self.store.load_index()
            if flow_id is not None:
                fdirs = [(str(flow_id), self.store.find_flow_dir(flow_id))]
            else:
                fdirs = [(r["flow_id"], Path(r["flow_dir"])) for r in reversed(rows)]

            for fid, fdir in fdirs:
                for fname in ("protocol_frames.jsonl", "websocket_frames.jsonl"):
                    fp = fdir / fname
                    if not fp.is_file():
                        continue
                    for line in fp.read_text(encoding="utf-8", errors="replace").splitlines():
                        if not line.strip():
                            continue
                        try:
                            fr = json.loads(line)
                        except Exception:
                            continue
                        fr_proto = (fr.get("protocol") or fr.get("subprotocol") or "ws").lower()
                        if protocol and protocol.lower() not in fr_proto:
                            continue
                        if direction and fr.get("direction") != direction:
                            continue
                        if topic:
                            pkts = (fr.get("decoded") or {}).get("packets") or []
                            if not any(mqtt_topic_matches(p.get("topic", ""), topic) for p in pkts if "topic" in p):
                                continue
                        if event:
                            dec = fr.get("decoded") or {}
                            ev_val = dec.get("event") or dec.get("message_type") or dec.get("command")
                            if ev_val != event:
                                continue
                        if pat_re and not pat_re.search(line):
                            continue
                        frames_out.append({"flow_id": fid, "source": fname, **fr})
                        if len(frames_out) >= limit:
                            return {"count": len(frames_out), "truncated": True, "frames": frames_out}
            return {"count": len(frames_out), "truncated": False, "frames": frames_out}

        if act == "mqtt_publish":
            if not topic:
                raise ValueError("topic is required for action='mqtt_publish'")
            eff_port = port
            if eff_port is None:
                for svc in self.rules.reload().get("protocol_listeners", {}).get("services", []):
                    if svc.get("enabled", True) and svc.get("protocol") in ("mqtt", "mqtts"):
                        eff_port = int(svc["local_port"])
                        break
            eff_port = int(eff_port or 1883)
            conn_pkt = build_connect_packet(client_id=client_id)
            pub_pkt = build_publish_packet(topic, payload if payload is not None else "", qos=qos, retain=retain)
            disc_pkt = build_disconnect_packet()
            with socket.create_connection((host, eff_port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(conn_pkt)
                connack = sock.recv(256)
                sock.sendall(pub_pkt)
                ack = b""
                if qos > 0:
                    try:
                        ack = sock.recv(256)
                    except socket.timeout:
                        pass
                sock.sendall(disc_pkt)
            return {
                "published": True,
                "target": f"{host}:{eff_port}",
                "topic": topic,
                "qos": qos,
                "connack": decode_tcp_payload(connack, "mqtt") if connack else None,
                "puback": decode_tcp_payload(ack, "mqtt") if ack else None,
            }

        if act == "tcp_send":
            if not port:
                raise ValueError("port is required for action='tcp_send'")
            raw = (
                json.dumps(payload).encode("utf-8")
                if isinstance(payload, (dict, list))
                else str(payload or "").encode("utf-8")
            )
            with socket.create_connection((host, int(port)), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(raw)
                resp = b""
                try:
                    resp = sock.recv(8192)
                except socket.timeout:
                    pass
            return {
                "target": f"{host}:{port}",
                "sent_bytes": len(raw),
                "received_bytes": len(resp),
                "decoded_response": decode_tcp_payload(resp, protocol or "auto") if resp else None,
            }

        if act == "udp_send":
            if not port:
                raise ValueError("port is required for action='udp_send'")
            if coap_path is not None or (protocol and protocol.lower() == "coap"):
                raw = build_coap_packet(uri_path=coap_path or "/", payload=payload)
            elif isinstance(payload, (dict, list)):
                raw = json.dumps(payload).encode("utf-8")
            else:
                raw = str(payload or "").encode("utf-8")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(raw, (host, int(port)))
                resp = b""
                try:
                    resp, _ = sock.recvfrom(8192)
                except socket.timeout:
                    pass
            return {
                "target": f"{host}:{port}",
                "sent_bytes": len(raw),
                "received_bytes": len(resp),
                "decoded_response": decode_udp_payload(resp, protocol or "auto") if resp else None,
            }

        if act == "dns_query":
            from mitmproxy import dns as mitm_dns

            if not qname:
                raise ValueError("qname is required for action='dns_query' (e.g. 'api.example.com')")
            eff_port = int(port or self.rules.reload().get("protocol_listeners", {}).get("dns", {}).get("port", 5353))
            qtype_code = getattr(mitm_dns.types, qtype.upper(), mitm_dns.types.A)
            query_msg = mitm_dns.DNSMessage(
                timestamp=0,
                id=0x1234,
                query=True,
                op_code=0,
                authoritative_answer=False,
                truncation=False,
                recursion_desired=True,
                recursion_available=False,
                reserved=0,
                response_code=0,
                questions=[mitm_dns.Question(name=qname, type=qtype_code, class_=mitm_dns.classes.IN)],
                answers=[],
                authorities=[],
                additionals=[],
            )
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(query_msg.packed, (host, eff_port))
                raw_resp, _ = sock.recvfrom(4096)
            resp_msg = mitm_dns.DNSMessage.unpack(raw_resp)
            answers = []
            for a in resp_msg.answers:
                val = str(a.ipv4_address) if a.type == mitm_dns.types.A else (
                    str(a.ipv6_address) if a.type == mitm_dns.types.AAAA else a.data.hex()
                )
                answers.append({"name": a.name, "type": mitm_dns.types.to_str(a.type), "ttl": a.ttl, "data": val})
            return {
                "dns_server": f"{host}:{eff_port}",
                "qname": qname,
                "qtype": qtype.upper(),
                "response_code": mitm_dns.response_codes.to_str(resp_msg.response_code),
                "answers": answers,
            }

        raise ValueError(f"Unsupported protocol_inspect_replay action: {action}")

    # 33. redaction
    def redaction(
        self,
        action: str = "status",
        enabled: bool | None = None,
        mask_headers: list[str] | None = None,
        mask_key_patterns: list[str] | None = None,
        mask_query_params: list[str] | None = None,
        add_headers: list[str] | None = None,
        add_key_patterns: list[str] | None = None,
        add_query_params: list[str] | None = None,
        mask_value_patterns: bool | None = None,
        redact_raw_files: bool | None = None,
        preserve_jwt_claims: bool | None = None,
    ) -> dict[str, Any]:
        """Configure secret & token redaction for persisted captures & schemas (preserves key paths, types & lengths)."""
        act = action.lower()
        if act == "status":
            self.rules.reload()
            return {"redaction": self.rules.get_redaction_config()}
        if act == "enable":
            cfg = self.rules.set_redaction(enabled=True)
            self._sync_rules_to_daemon()
            return {"redaction": cfg}
        if act == "disable":
            cfg = self.rules.set_redaction(enabled=False)
            self._sync_rules_to_daemon()
            return {"redaction": cfg}
        if act == "reset":
            cfg = self.rules.set_redaction(reset=True)
            self._sync_rules_to_daemon()
            return {"redaction": cfg}
        if act in ("set", "configure", "add"):
            cfg = self.rules.set_redaction(
                enabled=enabled,
                mask_headers=mask_headers,
                mask_key_patterns=mask_key_patterns,
                mask_query_params=mask_query_params,
                add_headers=add_headers,
                add_key_patterns=add_key_patterns,
                add_query_params=add_query_params,
                mask_value_patterns=mask_value_patterns,
                redact_raw_files=redact_raw_files,
                preserve_jwt_claims=preserve_jwt_claims,
            )
            self._sync_rules_to_daemon()
            return {"redaction": cfg}
        raise ValueError(f"Unsupported redaction action: {action}")
