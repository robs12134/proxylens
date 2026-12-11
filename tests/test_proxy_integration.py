"""End-to-end integration tests running the real mitmproxy daemon against local HTTP, HTTPS, and WebSocket servers."""

from __future__ import annotations

import asyncio
import datetime
import json
import socket
import ssl
import time
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from charles_mcp.config import AppPaths
from charles_mcp.controller import CharlesController


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _generate_self_signed_cert(cert_dir: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").IPv4Address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_p = cert_dir / "upstream.crt"
    key_p = cert_dir / "upstream.key"
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_p, key_p


async def _start_test_upstreams(tmp_path: Path) -> dict[str, Any]:
    app = web.Application()

    async def handle_echo(req: web.Request) -> web.Response:
        body = await req.text()
        resp = web.json_response(
            {
                "path": req.path,
                "query": dict(req.query),
                "headers": dict(req.headers),
                "body": body,
                "message": "ORIGINAL_UPSTREAM_VALUE",
            }
        )
        resp.set_cookie("session_id", "secret_cookie_123")
        resp.headers["ETag"] = '"v1"'
        return resp

    async def handle_ws(req: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(req)
        async for msg in ws:
            if msg.type == aiohttp.WSMsgType.TEXT:
                await ws.send_str(json.dumps({"echo": msg.data}))
                break
        await ws.close()
        return ws

    app.router.add_route("*", "/echo", handle_echo)
    app.router.add_route("*", "/api/{tail:.*}", handle_echo)
    app.router.add_get("/ws", handle_ws)

    runner = web.AppRunner(app)
    await runner.setup()

    http_port = _free_port()
    https_port = _free_port()
    site_http = web.TCPSite(runner, "127.0.0.1", http_port)
    await site_http.start()

    cert_p, key_p = _generate_self_signed_cert(tmp_path)
    ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_ctx.load_cert_chain(str(cert_p), str(key_p))
    site_https = web.TCPSite(runner, "127.0.0.1", https_port, ssl_context=ssl_ctx)
    await site_https.start()

    return {
        "runner": runner,
        "http_port": http_port,
        "https_port": https_port,
        "upstream_cert": cert_p,
    }


@pytest.mark.asyncio
async def test_full_charles_proxy_pipeline_end_to_end(tmp_path: Path) -> None:
    up = await _start_test_upstreams(tmp_path)
    paths = AppPaths(data_dir=tmp_path / "data", cache_dir=tmp_path / "cache").ensure()
    ctrl = CharlesController(paths)

    proxy_port = _free_port()
    control_port = _free_port()
    proxy_url = f"http://127.0.0.1:{proxy_port}"

    try:
        st = ctrl.proxy_control(action="start", host="127.0.0.1", port=proxy_port, control_port=control_port)
        assert st["running"] is True
        ca_pem = str(ctrl.ca.ca_cert_pem)

        async with httpx.AsyncClient(proxy=proxy_url, verify=ca_pem, timeout=10.0) as client:
            # 1. Magic onboarding portal http://chls.pro/ssl
            portal = await client.get("http://chls.pro/ssl")
            assert portal.status_code == 200
            assert "Charles Proxy MCP" in portal.text
            pem_dl = await client.get("http://chls.pro/ssl/charles-proxy-mcp-ca.pem")
            assert b"BEGIN CERTIFICATE" in pem_dl.content

            # 2. Selective SSL Proxying: BEFORE enabling SSL for 127.0.0.1 -> CONNECT passthrough!
            # Client trusts upstream's own self-signed cert (proving MITM did NOT happen!)
            async with httpx.AsyncClient(proxy=proxy_url, verify=str(up["upstream_cert"]), timeout=10.0) as passthrough_client:
                r_pass = await passthrough_client.get(f"https://127.0.0.1:{up['https_port']}/echo")
                assert r_pass.status_code == 200
                assert r_pass.json()["message"] == "ORIGINAL_UPSTREAM_VALUE"

            await asyncio.sleep(0.25)
            seq_pass = ctrl.traffic_sequence(method="CONNECT")
            assert seq_pass["total_matching"] >= 1
            assert seq_pass["flows"][0]["ssl_intercepted"] is False

            # 3. Enable SSL Proxying live for 127.0.0.1 (no restart!) + upstream self-signed tolerance
            ctrl.ssl_proxying(action="set_upstream_insecure", ssl_insecure_upstream=True)
            ctrl.ssl_proxying(action="add", pattern="127.0.0.1")

            r_dec = await client.get(f"https://127.0.0.1:{up['https_port']}/echo?hello=ssl")
            assert r_dec.status_code == 200
            assert r_dec.json()["query"]["hello"] == "ssl"

            await asyncio.sleep(0.2)
            grep_ssl = ctrl.traffic_grep(pattern="ORIGINAL_UPSTREAM_VALUE", scope="response_body")
            assert grep_ssl["match_count"] >= 1
            ssl_flow_id = grep_ssl["matches"][0]["flow_id"]
            assert ctrl.traffic_query_dict(flow_id=ssl_flow_id, query="query.hello")["result"] == "ssl"

            # 4. Map Local (inline JSON mock)
            ml = ctrl.map_local(
                action="add",
                name="mock_users",
                match={"host": "127.0.0.1", "path": "/api/mocked*"},
                inline_body={"mocked": True, "source": "charles-map-local"},
                status_code=201,
                headers={"X-Custom-Mock": "yes"},
            )
            r_mock = await client.get(f"http://127.0.0.1:{up['http_port']}/api/mocked/users")
            assert r_mock.status_code == 201
            assert r_mock.headers["X-Custom-Mock"] == "yes"
            assert r_mock.json()["source"] == "charles-map-local"
            ctrl.map_local(action="remove", rule_id=ml["id"])

            # 5. Map Remote (virtual domain -> local test upstream!)
            mr = ctrl.map_remote(
                action="add",
                name="virtual_to_local",
                match={"host": "virtual.local.test"},
                target={"scheme": "http", "host": "127.0.0.1", "port": up["http_port"]},
            )
            r_mr = await client.get("http://virtual.local.test/echo?mapped=true")
            assert r_mr.status_code == 200
            assert r_mr.json()["query"]["mapped"] == "true"
            ctrl.map_remote(action="remove", rule_id=mr["id"])

            # 6. Rewrite Rules (request header + query param + response header + body regex replace)
            rw = ctrl.rewrite_rules(
                action="add",
                match={"host": "127.0.0.1", "path": "/echo"},
                actions=[
                    {"phase": "request", "type": "add_header", "name": "X-Injected-Req", "value": "from-charles"},
                    {"phase": "request", "type": "add_query_param", "name": "rewritten", "value": "yes"},
                    {"phase": "response", "type": "add_header", "name": "X-Injected-Resp", "value": "ok"},
                    {"phase": "response", "type": "replace_body", "match": "ORIGINAL_UPSTREAM_VALUE", "replace": "REWRITTEN_BY_CHARLES"},
                ],
            )
            r_rw = await client.get(f"http://127.0.0.1:{up['http_port']}/echo")
            assert r_rw.headers["X-Injected-Resp"] == "ok"
            body_rw = r_rw.json()
            assert body_rw["headers"]["X-Injected-Req"] == "from-charles"
            assert body_rw["query"]["rewritten"] == "yes"
            assert body_rw["message"] == "REWRITTEN_BY_CHARLES"
            ctrl.rewrite_rules(action="remove", rule_id=rw["id"])

            # 7. Script Hook (Proxyman/Charles scripting parity)
            sc = ctrl.script_hooks(
                action="add",
                match={"host": "127.0.0.1", "path": "/api/scripted"},
                code=(
                    "def on_response(flow):\n"
                    "    data = json.loads(flow.response.get_text())\n"
                    "    data['script_hook_active'] = True\n"
                    "    flow.response.set_text(json.dumps(data))\n"
                ),
            )
            r_sc = await client.get(f"http://127.0.0.1:{up['http_port']}/api/scripted")
            assert r_sc.json()["script_hook_active"] is True
            ctrl.script_hooks(action="remove", rule_id=sc["id"])

            # 8. Breakpoints (live pause -> inspect pending -> mutate & resume!)
            bp = ctrl.breakpoints(
                action="add",
                match={"host": "127.0.0.1", "path": "/api/bp-test"},
                phase="request",
                timeout_seconds=10.0,
            )

            async def _resolve_bp() -> None:
                for _ in range(40):
                    pend = ctrl.breakpoints(action="pending")["pending"]
                    if pend:
                        ctrl.breakpoints(
                            action="resolve",
                            flow_id=pend[0]["flow_id"],
                            resolution="resume",
                            modified_headers={"X-Breakpoint-Edited": "live-mutation"},
                        )
                        return
                    await asyncio.sleep(0.05)

            res_bp, _ = await asyncio.gather(
                client.get(f"http://127.0.0.1:{up['http_port']}/api/bp-test"),
                _resolve_bp(),
            )
            assert res_bp.json()["headers"]["X-Breakpoint-Edited"] == "live-mutation"
            ctrl.breakpoints(action="remove", rule_id=bp["id"])

            # 9. Network Throttling (verify measurable latency)
            ctrl.network_throttle(action="set", enabled=True, latency_ms=350, download_kbps=10000, upload_kbps=10000)
            t0 = time.perf_counter()
            r_th = await client.get(f"http://127.0.0.1:{up['http_port']}/echo")
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert r_th.status_code == 200
            assert elapsed_ms >= 300.0
            ctrl.network_throttle(action="disable")

            # 10. Block List, No-Caching, Block Cookies & Mirror Tool
            ctrl.cache_and_cookies(action="set", no_caching_enabled=True, block_cookies_enabled=True)
            ctrl.mirror_tool(action="set", enabled=True, hosts=["127.0.0.1"])
            r_cc = await client.get(
                f"http://127.0.0.1:{up['http_port']}/echo",
                headers={"Cookie": "client_cookie=should_strip", "If-None-Match": '"v1"'},
            )
            assert "Set-Cookie" not in r_cc.headers
            assert "no-store" in r_cc.headers.get("Cache-Control", "")
            assert "Cookie" not in r_cc.json()["headers"]
            assert (ctrl.store.mirror_dir / "127.0.0.1" / "echo").is_file()
            ctrl.cache_and_cookies(action="set", no_caching_enabled=False, block_cookies_enabled=False)
            ctrl.mirror_tool(action="set", enabled=False)

            blk = ctrl.block_allow_list(action="block_add", match={"path": "/api/blocked"}, block_action="403")
            r_blk = await client.get(f"http://127.0.0.1:{up['http_port']}/api/blocked")
            assert r_blk.status_code == 403
            ctrl.block_allow_list(action="block_remove", rule_id=blk["id"])

            # 11. WebSocket frame capture
            async with aiohttp.ClientSession() as ws_sess:
                async with ws_sess.ws_connect(f"http://127.0.0.1:{up['http_port']}/ws", proxy=proxy_url) as ws:
                    await ws.send_str("hello-charles-ws")
                    reply = await ws.receive_str(timeout=5.0)
                    assert json.loads(reply)["echo"] == "hello-charles-ws"

            await asyncio.sleep(0.25)
            ws_grep = ctrl.traffic_grep(pattern="hello-charles-ws", scope="ws")
            assert ws_grep["match_count"] >= 1

        # 12. Repeat Advanced (concurrent replay + latency stats)
        rep = await __import__("charles_mcp.replay_har", fromlist=["compose_or_repeat"]).compose_or_repeat(
            store=ctrl.store,
            ca=ctrl.ca,
            proxy_url=proxy_url,
            method="GET",
            url=f"http://127.0.0.1:{up['http_port']}/echo",
            iterations=4,
            concurrency=2,
        )
        assert rep["succeeded"] == 4
        assert rep["status_counts"]["200"] == 4

        # Verify Structure View & Summary Stats
        struct = ctrl.traffic_structure()
        assert struct["host_count"] >= 1
        stats = ctrl.traffic_inspect(summary_only=True)
        assert stats["total_flows"] >= 8
    finally:
        ctrl.proxy_control(action="stop")
        await up["runner"].cleanup()
