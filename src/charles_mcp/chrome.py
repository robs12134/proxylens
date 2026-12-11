"""Isolated proxied Google Chrome launcher and lightweight CDP test helpers."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

import aiohttp
import httpx

from .ca import CAManager
from .config import AppPaths


DEFAULT_CDP_PORT = 9223


def find_chrome_binary() -> str | None:
    for name in (
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
    ):
        found = shutil.which(name) if not name.startswith("/") else (name if Path(name).is_file() else None)
        if found:
            return found
    return None


class ChromeRunner:
    """Launches and controls an isolated Google Chrome profile routed through charles-proxy-mcp."""

    def __init__(self, paths: AppPaths, ca_manager: CAManager) -> None:
        self.paths = paths.ensure()
        self.ca = ca_manager

    def _read_state(self) -> dict[str, Any] | None:
        if not self.paths.chrome_state_file.is_file():
            return None
        try:
            return json.loads(self.paths.chrome_state_file.read_text(encoding="utf-8"))
        except Exception:
            return None

    def _cdp_ready(self, port: int) -> dict[str, Any] | None:
        try:
            r = httpx.get(f"http://127.0.0.1:{port}/json/version", timeout=1.0)
            if r.status_code == 200:
                return r.json()
        except Exception:
            pass
        return None

    def status(self) -> dict[str, Any]:
        st = self._read_state()
        if not st:
            return {"running": False, "chrome_binary": find_chrome_binary()}
        ver = self._cdp_ready(int(st.get("cdp_port", DEFAULT_CDP_PORT)))
        if not ver:
            self.paths.chrome_state_file.unlink(missing_ok=True)
            return {"running": False, "chrome_binary": find_chrome_binary()}
        tabs = self._list_tabs(int(st["cdp_port"]))
        return {
            "running": True,
            **st,
            "browser_version": ver.get("Browser"),
            "tabs": [{"id": t.get("id"), "title": t.get("title"), "url": t.get("url")} for t in tabs],
        }

    def _list_tabs(self, cdp_port: int) -> list[dict[str, Any]]:
        try:
            r = httpx.get(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.5)
            if r.status_code == 200:
                return [t for t in r.json() if t.get("type") == "page"]
        except Exception:
            pass
        return []

    def launch(
        self,
        *,
        proxy_host: str = "127.0.0.1",
        proxy_port: int = 8888,
        cdp_port: int = DEFAULT_CDP_PORT,
        start_url: str = "http://chls.pro/ssl",
        headless: bool = False,
        proxy_localhost: bool = True,
        clean_profile: bool = False,
    ) -> dict[str, Any]:
        chrome_bin = find_chrome_binary()
        if not chrome_bin:
            raise RuntimeError("Google Chrome / Chromium binary not found on PATH.")

        # Reuse if already running on same CDP port & proxy
        cur = self.status()
        if cur.get("running") and cur.get("proxy_port") == proxy_port and cur.get("cdp_port") == cdp_port:
            return {**cur, "already_running": True}
        if cur.get("running"):
            self.close()

        self.ca.ensure_ca()
        spki_hash = self.ca.get_spki_sha256_b64()
        profile_dir = self.paths.chrome_profile_dir
        if clean_profile and profile_dir.is_dir():
            shutil.rmtree(profile_dir, ignore_errors=True)
        profile_dir.mkdir(parents=True, exist_ok=True)

        cmd = [
            chrome_bin,
            f"--proxy-server=http://{proxy_host}:{proxy_port}",
            f"--ignore-certificate-errors-spki-list={spki_hash}",
            f"--user-data-dir={profile_dir}",
            f"--remote-debugging-address=127.0.0.1",
            f"--remote-debugging-port={cdp_port}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-quic",
        ]
        if proxy_localhost:
            cmd.append("--proxy-bypass-list=<-loopback>")
        if headless:
            cmd.extend(["--headless=new", "--disable-gpu"])
        cmd.append(start_url)

        log_path = self.paths.cache_dir / "chrome.log"
        log_fh = log_path.open("ab")
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=log_fh,
            start_new_session=True,
        )
        log_fh.close()

        deadline = time.time() + 15.0
        ver = None
        while time.time() < deadline:
            ver = self._cdp_ready(cdp_port)
            if ver:
                break
            time.sleep(0.2)

        if not ver:
            raise RuntimeError(f"Chrome launched (pid {proc.pid}) but CDP did not respond on 127.0.0.1:{cdp_port}")

        state = {
            "pid": proc.pid,
            "chrome_binary": chrome_bin,
            "proxy_host": proxy_host,
            "proxy_port": proxy_port,
            "cdp_port": cdp_port,
            "headless": headless,
            "spki_sha256_b64": spki_hash,
            "profile_dir": str(profile_dir),
        }
        self.paths.chrome_state_file.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        return {**state, "running": True, "browser_version": ver.get("Browser")}

    def close(self) -> dict[str, Any]:
        st = self._read_state()
        if not st:
            return {"closed": True, "was_running": False}
        pid = st.get("pid")
        if pid:
            try:
                os.killpg(os.getpgid(int(pid)), signal.SIGTERM)
            except Exception:
                try:
                    os.kill(int(pid), signal.SIGTERM)
                except Exception:
                    pass
            time.sleep(0.4)
        self.paths.chrome_state_file.unlink(missing_ok=True)
        return {"closed": True, "was_running": True, "pid": pid}

    async def navigate_and_inspect(
        self,
        url: str,
        *,
        wait_seconds: float = 2.0,
        js_expression: str | None = None,
        ignore_cache: bool = True,
    ) -> dict[str, Any]:
        """Navigate the active proxied Chrome tab to a URL over CDP and inspect title/body/DOM/timing."""
        st = self._read_state()
        if not st:
            raise RuntimeError("Proxied Chrome is not running. Launch it first with browser_chrome(action='launch').")
        cdp_port = int(st["cdp_port"])
        tabs = self._list_tabs(cdp_port)
        if not tabs:
            httpx.put(f"http://127.0.0.1:{cdp_port}/json/new?about:blank", timeout=3.0)
            tabs = self._list_tabs(cdp_port)
        if not tabs:
            raise RuntimeError("No Chrome page target available over CDP.")

        ws_url = tabs[0]["webSocketDebuggerUrl"]
        msg_id = 0

        async with aiohttp.ClientSession() as session:
            async with session.ws_connect(ws_url, timeout=15.0) as ws:
                async def cdp_call(method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
                    nonlocal msg_id
                    msg_id += 1
                    cur_id = msg_id
                    await ws.send_json({"id": cur_id, "method": method, "params": params or {}})
                    deadline = time.time() + 15.0
                    while time.time() < deadline:
                        msg = await ws.receive(timeout=max(0.5, deadline - time.time()))
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            data = json.loads(msg.data)
                            if data.get("id") == cur_id:
                                return data.get("result", {})
                    return {}

                await cdp_call("Page.enable")
                await cdp_call("Network.enable")
                if ignore_cache:
                    await cdp_call("Network.setCacheDisabled", {"cacheDisabled": True})

                t0 = time.perf_counter()
                await cdp_call("Page.navigate", {"url": url})
                await asyncio.sleep(max(0.3, wait_seconds))
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

                eval_script = (
                    "(() => ({"
                    "href: location.href, "
                    "title: document.title, "
                    "readyState: document.readyState, "
                    "textPreview: (document.body ? document.body.innerText : '').slice(0, 2000), "
                    "htmlLength: document.documentElement ? document.documentElement.outerHTML.length : 0"
                    "}))()"
                )
                page_eval = await cdp_call(
                    "Runtime.evaluate",
                    {"expression": eval_script, "returnByValue": True, "awaitPromise": True},
                )
                page_info = page_eval.get("result", {}).get("value", {})

                custom_result = None
                if js_expression:
                    custom_eval = await cdp_call(
                        "Runtime.evaluate",
                        {"expression": js_expression, "returnByValue": True, "awaitPromise": True},
                    )
                    custom_result = custom_eval.get("result", {}).get("value")

                return {
                    "requested_url": url,
                    "elapsed_ms": elapsed_ms,
                    "page": page_info,
                    "custom_js_result": custom_result,
                }
