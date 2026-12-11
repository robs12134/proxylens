#!/usr/bin/env python3
"""Capture crisp high-DPI Google Chrome product screenshots of ProxyLens in action for docs/README."""

from __future__ import annotations

import asyncio
import base64
import json
import tempfile
import time
from pathlib import Path

import aiohttp
import httpx

from charles_mcp.config import AppPaths
from charles_mcp.controller import CharlesController


ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"


async def capture_cdp_screenshot(
    cdp_port: int,
    url: str,
    output_path: Path,
    *,
    width: int = 1440,
    height: int = 860,
    wait_seconds: float = 2.0,
    click_selector: str | None = None,
) -> None:
    tabs = [t for t in httpx.get(f"http://127.0.0.1:{cdp_port}/json/list", timeout=3.0).json() if t.get("type") == "page"]
    ws_url = tabs[0]["webSocketDebuggerUrl"]
    msg_id = 0

    async with aiohttp.ClientSession() as session:
        async with session.ws_connect(ws_url, timeout=20.0) as ws:
            async def cdp(method: str, params: dict | None = None) -> dict:
                nonlocal msg_id
                msg_id += 1
                cur = msg_id
                await ws.send_json({"id": cur, "method": method, "params": params or {}})
                while True:
                    msg = await ws.receive(timeout=15.0)
                    if msg.type == aiohttp.WSMsgType.TEXT:
                        data = json.loads(msg.data)
                        if data.get("id") == cur:
                            return data.get("result", {})

            await cdp("Page.enable")
            await cdp("Network.enable")
            await cdp("Network.setCacheDisabled", {"cacheDisabled": True})
            await cdp(
                "Emulation.setDeviceMetricsOverride",
                {"width": width, "height": height, "deviceScaleFactor": 2, "mobile": False},
            )
            await cdp("Page.navigate", {"url": url})
            await asyncio.sleep(wait_seconds)
            if click_selector:
                await cdp(
                    "Runtime.evaluate",
                    {"expression": f"document.querySelector({click_selector!r})?.click()"},
                )
                await asyncio.sleep(0.5)

            shot = await cdp("Page.captureScreenshot", {"format": "png", "fromSurface": True})
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_bytes(base64.b64decode(shot["data"]))


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="proxylens_shots_"))
    paths = AppPaths(data_dir=tmp / "data", cache_dir=tmp / "cache").ensure()
    ctrl = CharlesController(paths)

    proxy_port = 18988
    control_port = 18989
    cdp_port = 19224

    try:
        ctrl.proxy_control(action="start", host="127.0.0.1", port=proxy_port, control_port=control_port)
        ctrl.session_manage(action="new", name="production-checkout-debug")
        ctrl.focus_and_filter(
            action="recording_filter_set",
            exclude_hosts=["*.googleapis.com", "*.gvt1.com", "*.gstatic.com", "clients2.google.com", "accounts.google.com"],
        )

        ctrl.browser_chrome(
            action="launch",
            url="http://proxylens.local/ssl",
            headless=True,
            cdp_port=cdp_port,
            clean_profile=True,
        )

        # 1. Screenshot the SSL Certificate & Multi-Platform Onboarding Portal
        asyncio.run(
            capture_cdp_screenshot(
                cdp_port,
                "http://proxylens.local/ssl",
                ASSETS_DIR / "screenshot-ssl-portal.png",
                width=1280,
                height=780,
                wait_seconds=1.5,
            )
        )
        print("Saved assets/screenshot-ssl-portal.png")

        # 2. Generate realistic mixed traffic: passthrough + selective SSL + Map Local + Rewrite + Throttle
        ctrl.browser_chrome(action="navigate", url="https://example.com/", wait_seconds=2.0)

        ctrl.ssl_proxying(action="add", pattern="httpbin.org:443")
        ctrl.ssl_proxying(action="add", pattern="example.com:443")

        ctrl.browser_chrome(action="navigate", url="https://httpbin.org/json", wait_seconds=2.5)
        ctrl.browser_chrome(action="navigate", url="https://httpbin.org/headers", wait_seconds=2.0)

        ctrl.map_local(
            action="add",
            name="mock_pricing_api",
            match={"host": "httpbin.org", "path": "/json"},
            inline_body={
                "service": "billing-api",
                "environment": "staging-mocked-by-proxylens",
                "feature_flags": {"instant_checkout": True, "ai_diagnostics": True},
                "plans": [
                    {"tier": "Team", "price_usd": 0, "license": "MIT Open Source"},
                    {"tier": "Enterprise", "sla": "99.99%", "sso": True},
                ],
                "mock_rule": "map_local",
            },
            status_code=200,
        )
        ctrl.rewrite_rules(
            action="add",
            name="inject_debug_headers",
            match={"host": "httpbin.org", "path": "/json"},
            actions=[
                {"phase": "response", "type": "add_header", "name": "X-ProxyLens-Mock", "value": "active"},
                {"phase": "response", "type": "add_header", "name": "X-Trace-Source", "value": "local-dev"},
            ],
        )
        ctrl.network_throttle(
            action="set",
            enabled=True,
            preset="3g",
            only_selected_hosts=True,
            selected_hosts=["example.com"],
        )

        # Trigger mocked + rewritten JSON request AND throttled example.com request
        ctrl.browser_chrome(action="navigate", url="https://httpbin.org/json", wait_seconds=2.0)
        ctrl.browser_chrome(action="navigate", url="https://example.com/", wait_seconds=2.5)
        time.sleep(0.5)

        # 3. Screenshot Live Web Inspector Dashboard (Response Body view)
        asyncio.run(
            capture_cdp_screenshot(
                cdp_port,
                f"http://127.0.0.1:{control_port}/",
                ASSETS_DIR / "screenshot-inspector.png",
                width=1440,
                height=860,
                wait_seconds=2.0,
            )
        )
        print("Saved assets/screenshot-inspector.png")

        # 4. Screenshot Live Web Inspector Dashboard (Schema view for huge-response inspection)
        asyncio.run(
            capture_cdp_screenshot(
                cdp_port,
                f"http://127.0.0.1:{control_port}/",
                ASSETS_DIR / "screenshot-schema.png",
                width=1440,
                height=860,
                wait_seconds=1.8,
                click_selector='.tab[data-tab="schema"]',
            )
        )
        print("Saved assets/screenshot-schema.png")
    finally:
        ctrl.browser_chrome(action="close")
        ctrl.proxy_control(action="stop")


if __name__ == "__main__":
    main()
