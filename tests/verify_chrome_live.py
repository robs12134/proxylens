#!/usr/bin/env python3
"""
Live end-to-end verification in real Google Chrome (/usr/bin/google-chrome):
  1. Start proxy daemon & launch isolated proxied Chrome with SPKI Root CA trust
  2. Verify magic portal http://chls.pro/ssl in Chrome
  3. Open https://example.com BEFORE enabling SSL -> verify CONNECT passthrough logged
  4. Enable selective SSL Proxying on example.com & httpbin.org at runtime (no restart!)
     -> verify decrypted capture on disk, grep, response_dict.json & dot-path query
  5. Enable Map Local mocks -> reload in Chrome -> verify Chrome renders mocked HTML & JSON
  6. Enable Rewrite + Network Throttling (600ms latency) -> verify rewritten DOM & measured delay
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

from charles_mcp.config import AppPaths
from charles_mcp.controller import CharlesController


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="charles_chrome_e2e_"))
    paths = AppPaths(data_dir=tmp / "data", cache_dir=tmp / "cache").ensure()
    ctrl = CharlesController(paths)

    proxy_port = 18988
    control_port = 18989
    cdp_port = 19223

    try:
        print("1. Starting proxy daemon...")
        st = ctrl.proxy_control(action="start", host="127.0.0.1", port=proxy_port, control_port=control_port)
        assert st["running"] is True
        print(f"   Proxy running on 127.0.0.1:{proxy_port}, session_dir={st['active_session_dir']}")

        print("2. Launching isolated Google Chrome routed through proxy...")
        ch = ctrl.browser_chrome(
            action="launch",
            url="http://chls.pro/ssl",
            headless=True,
            cdp_port=cdp_port,
            clean_profile=True,
        )
        assert ch["running"] is True
        print(f"   Chrome launched: {ch.get('browser_version')} (pid={ch['pid']})")

        print("3. Verifying http://chls.pro/ssl onboarding portal in Chrome...")
        portal_res = ctrl.browser_chrome(action="navigate", url="http://chls.pro/ssl", wait_seconds=1.2)
        assert "Charles Proxy MCP" in (portal_res["page"].get("title") or "")
        print(f"   Portal title: {portal_res['page'].get('title')!r}")

        print("4. Opening https://example.com BEFORE enabling SSL proxying (expecting CONNECT passthrough)...")
        pre_ssl = ctrl.browser_chrome(action="navigate", url="https://example.com/", wait_seconds=2.5)
        assert "Example Domain" in (pre_ssl["page"].get("title") or "")
        time.sleep(0.4)
        connects = ctrl.traffic_sequence(method="CONNECT", host="example.com")
        assert connects["total_matching"] >= 1, f"Expected CONNECT passthrough for example.com, got: {connects}"
        assert connects["flows"][0]["ssl_intercepted"] is False
        print(f"   Verified CONNECT passthrough logged (count={connects['total_matching']}, ssl_intercepted=False)")

        print("5. Enabling selective SSL proxying LIVE for example.com & httpbin.org (no proxy restart)...")
        ctrl.ssl_proxying(action="add", pattern="example.com")
        ctrl.ssl_proxying(action="add", pattern="httpbin.org")

        # Navigate to httpbin.org/json (fresh connection) and example.com
        json_res = ctrl.browser_chrome(action="navigate", url="https://httpbin.org/json", wait_seconds=3.0)
        assert "slideshow" in (json_res["page"].get("textPreview") or "")
        time.sleep(0.4)

        grep_json = ctrl.traffic_grep(pattern="Yours Truly", scope="response_body", host="httpbin.org")
        assert grep_json["match_count"] >= 1, f"Expected decrypted httpbin.org/json in session dir, got: {grep_json}"
        httpbin_flow_id = grep_json["matches"][0]["flow_id"]
        q_title = ctrl.traffic_query_dict(flow_id=httpbin_flow_id, query="slideshow.title")
        assert q_title["result"] == "Sample Slide Show"
        print(f"   Decrypted https://httpbin.org/json captured! Grep hit={httpbin_flow_id}, dict query slideshow.title={q_title['result']!r}")

        print("6. Activating Map Local mocks for https://httpbin.org/json and https://example.com/...")
        ctrl.map_local(
            action="add",
            name="mock_httpbin_json",
            match={"host": "httpbin.org", "path": "/json"},
            inline_body={"mocked": True, "proxy": "charles-proxy-mcp", "status": "live-chrome-verified"},
            status_code=200,
        )
        ctrl.map_local(
            action="add",
            name="mock_example_html",
            match={"host": "example.com", "path": "/"},
            inline_body="<!doctype html><html><head><title>MOCKED BY CHARLES MCP</title></head><body><h1>Live Chrome Mock Success!</h1><p>TARGET_TOKEN_ORIGINAL</p></body></html>",
            content_type="text/html; charset=utf-8",
            status_code=200,
        )

        mock_json_nav = ctrl.browser_chrome(action="navigate", url="https://httpbin.org/json", wait_seconds=2.0)
        rendered_json = json.loads(mock_json_nav["page"]["textPreview"])
        assert rendered_json["mocked"] is True
        assert rendered_json["proxy"] == "charles-proxy-mcp"
        print(f"   Chrome rendered Map Local JSON mock: {rendered_json}")

        mock_html_nav = ctrl.browser_chrome(action="navigate", url="https://example.com/", wait_seconds=2.0)
        assert mock_html_nav["page"]["title"] == "MOCKED BY CHARLES MCP"
        assert "Live Chrome Mock Success!" in mock_html_nav["page"]["textPreview"]
        print(f"   Chrome rendered Map Local HTML mock: title={mock_html_nav['page']['title']!r}")

        print("7. Activating live Rewrite Rule + Network Throttling (600ms latency) on example.com...")
        ctrl.rewrite_rules(
            action="add",
            name="rewrite_banner",
            match={"host": "example.com", "path": "/"},
            actions=[
                {"phase": "response", "type": "add_header", "name": "X-Charles-Rewritten", "value": "true"},
                {"phase": "response", "type": "replace_body", "match": "TARGET_TOKEN_ORIGINAL", "replace": "REWRITTEN_AT_RUNTIME_IN_CHROME"},
            ],
        )
        ctrl.network_throttle(
            action="set",
            enabled=True,
            latency_ms=600,
            download_kbps=10000,
            upload_kbps=10000,
            only_selected_hosts=True,
            selected_hosts=["example.com"],
        )

        # Measure via browser fetch() inside Chrome for precise request timing!
        rw_nav = ctrl.browser_chrome(
            action="navigate",
            url="https://example.com/",
            wait_seconds=1.5,
            js_expression=(
                "(async () => {"
                "  const t0 = performance.now();"
                "  const r = await fetch('https://example.com/', {cache: 'no-store'});"
                "  const txt = await r.text();"
                "  return {ms: Math.round(performance.now() - t0), header: r.headers.get('x-charles-rewritten'), hasRewritten: txt.includes('REWRITTEN_AT_RUNTIME_IN_CHROME')};"
                "})()"
            ),
        )
        assert "REWRITTEN_AT_RUNTIME_IN_CHROME" in rw_nav["page"]["textPreview"]
        fetch_check = rw_nav["custom_js_result"]
        assert fetch_check["header"] == "true"
        assert fetch_check["hasRewritten"] is True
        assert fetch_check["ms"] >= 500, f"Expected throttled latency >= 500ms, got {fetch_check}"
        print(f"   Chrome verified Rewrite + Throttling: {fetch_check}")

        summary = ctrl.traffic_inspect(summary_only=True)
        print("\n=== ALL LIVE CHROME VERIFICATIONS PASSED ===")
        print(json.dumps(summary, indent=2))
    finally:
        ctrl.browser_chrome(action="close")
        ctrl.proxy_control(action="stop")


if __name__ == "__main__":
    main()
