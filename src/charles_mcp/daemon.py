"""Managed local proxy daemon running mitmproxy DumpMaster + localhost Control API."""

from __future__ import annotations

import argparse
import asyncio
import hmac
import ipaddress
import json
import os
import secrets
import signal
import subprocess
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
from aiohttp import web
from mitmproxy import options
from mitmproxy.tools.dump import DumpMaster

from .addon import CharlesAddon
from .ca import CAManager
from .config import (
    AppPaths,
    DEFAULT_CONTROL_HOST,
    DEFAULT_CONTROL_PORT,
    DEFAULT_PROXY_HOST,
    DEFAULT_PROXY_PORT,
)
from .dashboard import DASHBOARD_HTML
from .rules import BreakpointCoordinator, RuleManager
from .storage import SessionStore


def _build_mitm_modes(rules_state: dict[str, Any], proxy_host: str = "127.0.0.1", proxy_port: int = 8888) -> list[str]:
    modes: list[str] = []
    up = rules_state.get("upstream_proxy", {})
    if up.get("enabled") and up.get("url"):
        modes.append(f"upstream:{up['url']}@{proxy_host}:{proxy_port}")
    else:
        modes.append(f"regular@{proxy_host}:{proxy_port}")

    for rp in rules_state.get("reverse_proxies", []):
        if rp.get("enabled", True) and rp.get("target_url") and rp.get("local_port"):
            modes.append(f"reverse:{rp['target_url']}@{proxy_host}:{int(rp['local_port'])}")

    pl = rules_state.get("protocol_listeners", {})
    if pl.get("socks5", {}).get("enabled"):
        s_port = int(pl["socks5"].get("port", 1080))
        modes.append(f"socks5@{proxy_host}:{s_port}")
    if pl.get("dns", {}).get("enabled"):
        d_port = int(pl["dns"].get("port", 5353))
        modes.append(f"dns@{proxy_host}:{d_port}")
    for svc in pl.get("services", []):
        if not svc.get("enabled", True):
            continue
        proto = str(svc.get("protocol", "tcp")).lower()
        t_host = svc.get("target_host")
        t_port = svc.get("target_port")
        l_port = svc.get("local_port")
        if not (t_host and t_port and l_port):
            continue
        if proto in ("udp", "coap"):
            scheme = "udp"
        elif proto in ("tls", "mqtts") or svc.get("tls"):
            scheme = "tls"
        else:
            scheme = "tcp"
        modes.append(f"reverse:{scheme}://{t_host}:{int(t_port)}@{proxy_host}:{int(l_port)}")
    return modes


def _host_name(authority: str) -> str:
    """The name in a Host header, lower-cased, without the port or IPv6 brackets."""
    authority = authority.strip().lower()
    if authority.startswith("["):
        return authority[1:].split("]", 1)[0]
    return authority.rsplit(":", 1)[0] if ":" in authority else authority


def _is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def _header_ci(headers: Mapping[str, str], name: str) -> str | None:
    """Case-insensitive header lookup supporting both aiohttp CIMultiDict and plain dicts."""
    val = headers.get(name)
    if val is not None:
        return val
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def control_request_refusal(headers: Mapping[str, str], extra_hosts: frozenset[str] = frozenset()) -> str | None:
    """Why a Control API request is refused, or None when it may pass.

    Refuses requests that an untrusted web page open in the user's browser could trigger:
      - `Host` must be `localhost`, an IP address, or a name listed in
        CHARLES_MCP_CONTROL_ALLOWED_HOSTS (blocks DNS rebinding);
      - a request carrying `Origin` must come from the inspector itself (same host and port);
      - a request marked by the browser as cross-site or same-site (`Sec-Fetch-Site`) is refused.
    Local clients (the MCP server, the CLI, curl) send none of these browser headers and still pass.
    """
    host = (_header_ci(headers, "Host") or "").strip().lower()
    name = _host_name(host)
    if not host or not (name == "localhost" or _is_ip(name) or name in extra_hosts):
        return "forbidden host"
    origin = _header_ci(headers, "Origin")
    if origin is not None and origin.strip().lower() not in (f"http://{host}", f"https://{host}"):
        return "forbidden origin"
    site = _header_ci(headers, "Sec-Fetch-Site")
    if site is not None and site.strip().lower() not in ("same-origin", "none"):
        return "forbidden cross-site request"
    return None


def _extract_control_token(headers: Mapping[str, str]) -> str | None:
    """Extract bearer token from Authorization or X-ProxyLens-Token header."""
    auth = (_header_ci(headers, "Authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        tok = auth[7:].strip()
        if tok:
            return tok
    alt = (_header_ci(headers, "X-ProxyLens-Token") or "").strip()
    return alt or None


class ProxyDaemonApp:
    """Hosts mitmproxy DumpMaster and an aiohttp control API on the same asyncio event loop."""

    def __init__(
        self,
        *,
        paths: AppPaths,
        proxy_host: str = DEFAULT_PROXY_HOST,
        proxy_port: int = DEFAULT_PROXY_PORT,
        control_host: str = DEFAULT_CONTROL_HOST,
        control_port: int = DEFAULT_CONTROL_PORT,
        control_token: str | None = None,
    ) -> None:
        self.paths = paths.ensure()
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.control_host = control_host
        self.control_port = control_port
        self.control_token: str = (
            control_token
            or os.environ.get("CHARLES_MCP_CONTROL_TOKEN")
            or secrets.token_urlsafe(32)
        )

        self.ca = CAManager(self.paths)
        self.ca.ensure_ca()
        self.rules = RuleManager(self.paths)
        self.store = SessionStore(self.paths)
        self.breakpoints = BreakpointCoordinator()
        self.master: DumpMaster | None = None
        self.addon: CharlesAddon | None = None
        self.started_at = time.time()
        self._shutdown_event = asyncio.Event()

    def _build_control_app(self) -> web.Application:
        extra_hosts = frozenset(
            h.strip().lower()
            for h in os.environ.get("CHARLES_MCP_CONTROL_ALLOWED_HOSTS", "").split(",")
            if h.strip()
        )
        auth_reads = os.environ.get("CHARLES_MCP_CONTROL_AUTH_READS", "").strip().lower() in (
            "1",
            "true",
            "yes",
        )

        @web.middleware
        async def local_guard(request: web.Request, handler: Any) -> web.StreamResponse:
            why = control_request_refusal(request.headers, extra_hosts)
            if why:
                return web.json_response({"error": why}, status=403)
            needs_auth = (
                request.method not in ("GET", "HEAD", "OPTIONS")
                or request.path == "/breakpoints/pending"
                or (auth_reads and request.path not in ("/", "/ui", "/health"))
            )
            if needs_auth:
                provided = _extract_control_token(request.headers)
                if not provided or not hmac.compare_digest(provided, self.control_token):
                    return web.json_response({"error": "unauthorized"}, status=401)
            return await handler(request)

        app = web.Application(middlewares=[local_guard])
        app.router.add_get("/", self._handle_dashboard)
        app.router.add_get("/ui", self._handle_dashboard)
        app.router.add_get("/api/flows", self._handle_api_flows)
        app.router.add_get("/api/flows/{flow_id}", self._handle_api_flow_detail)
        app.router.add_get("/api/structure", self._handle_api_structure)
        app.router.add_get("/api/summary", self._handle_api_summary)
        app.router.add_get("/health", self._handle_health)
        app.router.add_get("/rules", self._handle_get_rules)
        app.router.add_post("/rules/reload", self._handle_reload_rules)
        app.router.add_post("/rules/update", self._handle_update_rules)
        app.router.add_get("/breakpoints/pending", self._handle_bp_pending)
        app.router.add_post("/breakpoints/resolve", self._handle_bp_resolve)
        app.router.add_post("/session/switch", self._handle_session_switch)
        app.router.add_post("/shutdown", self._handle_shutdown)
        return app

    async def _handle_dashboard(self, _req: web.Request) -> web.Response:
        return web.Response(text=DASHBOARD_HTML, content_type="text/html")

    async def _handle_api_flows(self, req: web.Request) -> web.Response:
        limit = int(req.query.get("limit", "100"))
        host = req.query.get("host") or None
        return web.json_response(self.store.list_sequence(host=host, limit=limit, reverse=True))

    async def _handle_api_flow_detail(self, req: web.Request) -> web.Response:
        flow_id = req.match_info["flow_id"]
        try:
            detail = self.store.get_flow(flow_id, body_max_lines=160)
            fdir = Path(detail["meta"]["flow_dir"])
            dict_p = fdir / "response_dict.json"
            if dict_p.is_file():
                detail["response_dict"] = json.loads(dict_p.read_text(encoding="utf-8"))
            return web.json_response(detail)
        except FileNotFoundError as exc:
            return web.json_response({"error": str(exc)}, status=404)

    async def _handle_api_structure(self, _req: web.Request) -> web.Response:
        return web.json_response(self.store.get_structure())

    async def _handle_api_summary(self, _req: web.Request) -> web.Response:
        return web.json_response(self.store.summary_stats())

    async def _handle_health(self, _req: web.Request) -> web.Response:
        return web.json_response(
            {
                "running": True,
                "pid": os.getpid(),
                "uptime_seconds": round(time.time() - self.started_at, 2),
                "proxy_host": self.proxy_host,
                "proxy_port": self.proxy_port,
                "control_host": self.control_host,
                "control_port": self.control_port,
                "session_dir": str(self.store.active_dir),
                "recording": self.rules.state.get("recording", True),
                "ssl_mode": self.rules.state["ssl_proxying"].get("mode", "selective"),
                "pending_breakpoints": len(self.breakpoints.list_pending()),
            }
        )

    async def _handle_get_rules(self, _req: web.Request) -> web.Response:
        return web.json_response(self.rules.snapshot())

    async def _handle_reload_rules(self, _req: web.Request) -> web.Response:
        state = self.rules.reload()
        self._apply_live_master_options(state)
        return web.json_response({"reloaded": True, "ssl_mode": state["ssl_proxying"]["mode"]})

    async def _handle_update_rules(self, req: web.Request) -> web.Response:
        if req.content_type != "application/json":
            return web.json_response({"error": "Content-Type must be application/json"}, status=415)
        try:
            payload = await req.json()
        except Exception:
            return web.json_response({"error": "Invalid JSON body"}, status=400)
        if not isinstance(payload, dict):
            return web.json_response({"error": "JSON object body required"}, status=400)
        if payload.get("script_hooks"):
            return web.json_response(
                {
                    "error": (
                        "script_hooks cannot be modified over HTTP; "
                        "edit rules.json locally and call /rules/reload"
                    )
                },
                status=403,
            )
        sanitized = dict(payload)
        sanitized["script_hooks"] = list(self.rules.state.get("script_hooks", []))
        state = self.rules.import_profile(sanitized, replace=True)
        self._apply_live_master_options(state)
        return web.json_response({"updated": True})

    async def _handle_bp_pending(self, _req: web.Request) -> web.Response:
        return web.json_response({"pending": self.breakpoints.list_pending()})

    async def _handle_bp_resolve(self, req: web.Request) -> web.Response:
        if req.content_type != "application/json":
            return web.json_response({"error": "Content-Type must be application/json"}, status=415)
        payload = await req.json()
        if payload.get("resolve_all"):
            res = self.breakpoints.resolve_all(payload.get("action", "resume"))
            return web.json_response(res)
        try:
            res = self.breakpoints.resolve(payload["flow_id"], payload)
            return web.json_response(res)
        except KeyError as exc:
            return web.json_response({"error": str(exc)}, status=404)

    async def _handle_session_switch(self, req: web.Request) -> web.Response:
        if req.content_type != "application/json":
            return web.json_response({"error": "Content-Type must be application/json"}, status=415)
        payload = await req.json()
        res = self.store.switch_session(payload["session_dir"])
        return web.json_response(res)

    async def _handle_shutdown(self, _req: web.Request) -> web.Response:
        self._shutdown_event.set()
        return web.json_response({"shutting_down": True})

    def _apply_live_master_options(self, state: dict[str, Any]) -> None:
        if not self.master:
            return
        self.master.options.ssl_insecure = bool(state["ssl_proxying"].get("ssl_insecure_upstream", False))
        # Update modes (reverse proxies / upstream / socks5 / dns / mqtt / redis / coap) if changed
        desired_modes = _build_mitm_modes(state, self.proxy_host, self.proxy_port)
        if list(self.master.options.mode) != desired_modes:
            try:
                self.master.options.mode = desired_modes
            except Exception:
                pass
        # Flush stale keep-alive passthrough tunnels for hosts that are now SSL-intercepted!
        if self.addon and self.addon.passthrough_clients:
            proxyserver = self.master.addons.get("proxyserver")
            if proxyserver and hasattr(proxyserver, "connections"):
                for handler in list(proxyserver.connections.values()):
                    cid = getattr(handler.client, "id", "")
                    hp = self.addon.passthrough_clients.get(cid)
                    if hp:
                        host, port = hp
                        should_int, _ = self.rules.should_intercept_ssl(host, port)
                        if should_int:
                            try:
                                handler.close_connection(handler.client)
                                self.addon.passthrough_clients.pop(cid, None)
                            except Exception:
                                pass

    def _write_state_file(self) -> None:
        payload = (
            json.dumps(
                {
                    "pid": os.getpid(),
                    "proxy_host": self.proxy_host,
                    "proxy_port": self.proxy_port,
                    "control_host": self.control_host,
                    "control_port": self.control_port,
                    "control_token": self.control_token,
                    "data_dir": str(self.paths.data_dir),
                    "started_at": self.started_at,
                },
                indent=2,
            )
            + "\n"
        )
        fd = os.open(self.paths.state_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        try:
            os.chmod(self.paths.state_file, 0o600)
        except OSError:
            pass

    def _clear_state_file(self) -> None:
        try:
            if self.paths.state_file.is_file():
                data = json.loads(self.paths.state_file.read_text(encoding="utf-8"))
                if data.get("pid") == os.getpid():
                    self.paths.state_file.unlink()
        except Exception:
            pass

    async def run(self) -> None:
        opts = options.Options(
            listen_host=self.proxy_host,
            listen_port=self.proxy_port,
            confdir=str(self.ca.ca_dir),
            mode=_build_mitm_modes(self.rules.state, self.proxy_host, self.proxy_port),
            ssl_insecure=bool(self.rules.state["ssl_proxying"].get("ssl_insecure_upstream", False)),
            http2=True,
        )
        self.master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        self.addon = CharlesAddon(
            rules=self.rules,
            store=self.store,
            ca_manager=self.ca,
            breakpoints=self.breakpoints,
            proxy_host=self.proxy_host,
            proxy_port=self.proxy_port,
            control_port=self.control_port,
        )
        self.master.addons.add(self.addon)

        ctrl_app = self._build_control_app()
        runner = web.AppRunner(ctrl_app)
        await runner.setup()
        self._write_state_file()
        site = web.TCPSite(runner, self.control_host, self.control_port)
        try:
            await site.start()
        except Exception:
            self._clear_state_file()
            await runner.cleanup()
            raise

        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self._shutdown_event.set)
            except NotImplementedError:
                pass

        master_task = asyncio.create_task(self.master.run())
        shutdown_task = asyncio.create_task(self._shutdown_event.wait())
        try:
            await asyncio.wait([master_task, shutdown_task], return_when=asyncio.FIRST_COMPLETED)
        finally:
            self.breakpoints.resolve_all("resume")
            if self.master:
                self.master.shutdown()
            if not master_task.done():
                try:
                    await asyncio.wait_for(master_task, timeout=3.0)
                except Exception:
                    master_task.cancel()
            await runner.cleanup()
            self._clear_state_file()


class DaemonClient:
    """Lifecycle controller used by the MCP server and CLI to start, query, hot-reload, and stop the daemon."""

    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths.ensure()

    def read_state(self) -> dict[str, Any] | None:
        if not self.paths.state_file.is_file():
            return None
        try:
            return json.loads(self.paths.state_file.read_text(encoding="utf-8"))
        except Exception:
            return None

    def _control_url(self, state: dict[str, Any] | None = None) -> str:
        st = state or self.read_state() or {}
        host = st.get("control_host", DEFAULT_CONTROL_HOST)
        port = st.get("control_port", DEFAULT_CONTROL_PORT)
        return f"http://{host}:{port}"

    def _auth_headers(self, state: dict[str, Any] | None = None) -> dict[str, str]:
        st = state or self.read_state() or {}
        token = st.get("control_token") or os.environ.get("CHARLES_MCP_CONTROL_TOKEN")
        if token:
            return {"Authorization": f"Bearer {token}"}
        return {}

    def status(self) -> dict[str, Any]:
        st = self.read_state()
        if not st:
            return {
                "running": False,
                "data_dir": str(self.paths.data_dir),
                "default_proxy_host": DEFAULT_PROXY_HOST,
                "default_proxy_port": DEFAULT_PROXY_PORT,
            }
        try:
            r = httpx.get(
                f"{self._control_url(st)}/health",
                headers=self._auth_headers(st),
                timeout=1.5,
            )
            if r.status_code == 200:
                return r.json()
        except Exception:
            pass
        # Stale state file cleanup
        try:
            self.paths.state_file.unlink(missing_ok=True)
        except OSError:
            pass
        return {"running": False, "stale_state_cleaned": True}

    def start(
        self,
        *,
        host: str = DEFAULT_PROXY_HOST,
        port: int = DEFAULT_PROXY_PORT,
        control_port: int = DEFAULT_CONTROL_PORT,
    ) -> dict[str, Any]:
        cur = self.status()
        if cur.get("running"):
            if cur.get("proxy_host") == host and cur.get("proxy_port") == port:
                return {**cur, "already_running": True}
            self.stop()

        log_fh = self.paths.daemon_log.open("ab")
        cmd = [
            sys.executable,
            "-m",
            "charles_mcp.daemon",
            "--data-dir",
            str(self.paths.data_dir),
            "--cache-dir",
            str(self.paths.cache_dir),
            "--host",
            host,
            "--port",
            str(port),
            "--control-port",
            str(control_port),
        ]
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=log_fh,
            start_new_session=True,
        )
        log_fh.close()

        deadline = time.time() + 12.0
        while time.time() < deadline:
            try:
                r = httpx.get(f"http://{DEFAULT_CONTROL_HOST}:{control_port}/health", timeout=0.5)
                if r.status_code == 200:
                    return r.json()
            except Exception:
                pass
            time.sleep(0.15)

        tail = ""
        if self.paths.daemon_log.is_file():
            tail = self.paths.daemon_log.read_text(encoding="utf-8", errors="replace")[-1500:]
        raise RuntimeError(f"Proxy daemon failed to start on {host}:{port}. Log tail:\n{tail}")

    def stop(self) -> dict[str, Any]:
        st = self.read_state()
        if not st:
            return {"stopped": True, "was_running": False}
        pid = st.get("pid")
        try:
            httpx.post(
                f"{self._control_url(st)}/shutdown",
                headers=self._auth_headers(st),
                timeout=2.0,
            )
        except Exception:
            pass

        deadline = time.time() + 5.0
        while time.time() < deadline:
            if not self._pid_alive(pid):
                break
            time.sleep(0.1)

        if pid and self._pid_alive(pid):
            try:
                os.kill(int(pid), signal.SIGTERM)
                time.sleep(0.3)
            except OSError:
                pass
        self.paths.state_file.unlink(missing_ok=True)
        return {"stopped": True, "was_running": True, "pid": pid}

    @staticmethod
    def _pid_alive(pid: int | None) -> bool:
        if not pid:
            return False
        try:
            os.kill(int(pid), 0)
            return True
        except OSError:
            return False

    def notify_rules_reload(self) -> bool:
        st = self.read_state()
        if not st:
            return False
        try:
            r = httpx.post(
                f"{self._control_url(st)}/rules/reload",
                headers=self._auth_headers(st),
                timeout=2.0,
            )
            return r.status_code == 200
        except Exception:
            return False

    def notify_session_switch(self, session_dir: str) -> bool:
        st = self.read_state()
        if not st:
            return False
        try:
            r = httpx.post(
                f"{self._control_url(st)}/session/switch",
                json={"session_dir": session_dir},
                headers=self._auth_headers(st),
                timeout=2.0,
            )
            return r.status_code == 200
        except Exception:
            return False

    def get_pending_breakpoints(self) -> list[dict[str, Any]]:
        st = self.read_state()
        if not st:
            return []
        try:
            r = httpx.get(
                f"{self._control_url(st)}/breakpoints/pending",
                headers=self._auth_headers(st),
                timeout=2.0,
            )
            if r.status_code == 200:
                return r.json().get("pending", [])
        except Exception:
            pass
        return []

    def resolve_breakpoint(self, payload: dict[str, Any]) -> dict[str, Any]:
        st = self.read_state()
        if not st:
            raise RuntimeError("Proxy daemon is not running")
        r = httpx.post(
            f"{self._control_url(st)}/breakpoints/resolve",
            json=payload,
            headers=self._auth_headers(st),
            timeout=5.0,
        )
        if r.status_code >= 400:
            raise RuntimeError(r.text)
        return r.json()


def main() -> None:
    parser = argparse.ArgumentParser(description="charles-proxy-mcp background proxy daemon")
    parser.add_argument("--data-dir", default=str(AppPaths().data_dir))
    parser.add_argument("--cache-dir", default=str(AppPaths().cache_dir))
    parser.add_argument("--host", default=DEFAULT_PROXY_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT)
    parser.add_argument("--control-host", default=DEFAULT_CONTROL_HOST)
    parser.add_argument("--control-port", type=int, default=DEFAULT_CONTROL_PORT)
    args = parser.parse_args()

    paths = AppPaths(data_dir=Path(args.data_dir), cache_dir=Path(args.cache_dir))
    daemon = ProxyDaemonApp(
        paths=paths,
        proxy_host=args.host,
        proxy_port=args.port,
        control_host=args.control_host,
        control_port=args.control_port,
    )
    asyncio.run(daemon.run())


if __name__ == "__main__":
    main()
