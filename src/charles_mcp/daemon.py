"""Managed local proxy daemon running mitmproxy DumpMaster + localhost Control API."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import subprocess
import sys
import time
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
    ) -> None:
        self.paths = paths.ensure()
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.control_host = control_host
        self.control_port = control_port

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
        app = web.Application()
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
        payload = await req.json()
        state = self.rules.import_profile(payload, replace=True)
        self._apply_live_master_options(state)
        return web.json_response({"updated": True})

    async def _handle_bp_pending(self, _req: web.Request) -> web.Response:
        return web.json_response({"pending": self.breakpoints.list_pending()})

    async def _handle_bp_resolve(self, req: web.Request) -> web.Response:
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
        self.paths.state_file.write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "proxy_host": self.proxy_host,
                    "proxy_port": self.proxy_port,
                    "control_host": self.control_host,
                    "control_port": self.control_port,
                    "data_dir": str(self.paths.data_dir),
                    "started_at": self.started_at,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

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
        site = web.TCPSite(runner, self.control_host, self.control_port)
        await site.start()
        self._write_state_file()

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
            r = httpx.get(f"{self._control_url(st)}/health", timeout=1.5)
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
            httpx.post(f"{self._control_url(st)}/shutdown", timeout=2.0)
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
            r = httpx.post(f"{self._control_url(st)}/rules/reload", timeout=2.0)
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
            r = httpx.get(f"{self._control_url(st)}/breakpoints/pending", timeout=2.0)
            if r.status_code == 200:
                return r.json().get("pending", [])
        except Exception:
            pass
        return []

    def resolve_breakpoint(self, payload: dict[str, Any]) -> dict[str, Any]:
        st = self.read_state()
        if not st:
            raise RuntimeError("Proxy daemon is not running")
        r = httpx.post(f"{self._control_url(st)}/breakpoints/resolve", json=payload, timeout=5.0)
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
