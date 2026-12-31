"""Control API security guard tests (Host/Origin/Sec-Fetch-Site, Bearer auth, Content-Type, script_hooks refusal)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

from charles_mcp.config import AppPaths
from charles_mcp.daemon import ProxyDaemonApp, control_request_refusal


@pytest.mark.parametrize(
    "headers",
    [
        {"Host": "127.0.0.1:8889"},
        {"Host": "localhost:8889"},
        {"Host": "[::1]:8889"},
        {"Host": "192.168.1.20:8889"},
        {"Host": "127.0.0.1:8889", "Sec-Fetch-Site": "same-origin"},
        {"Host": "127.0.0.1:8889", "Sec-Fetch-Site": "none"},
        {"Host": "127.0.0.1:8889", "Origin": "http://127.0.0.1:8889", "Sec-Fetch-Site": "same-origin"},
    ],
)
def test_local_clients_and_the_inspector_page_pass(headers: dict[str, str]) -> None:
    assert control_request_refusal(headers) is None


@pytest.mark.parametrize(
    ("headers", "why"),
    [
        ({}, "forbidden host"),
        ({"Host": "rebind.example.com:8889"}, "forbidden host"),
        ({"Host": "127.0.0.1.example.com:8889"}, "forbidden host"),
        ({"Host": "127.0.0.1:8889", "Origin": "https://example.com"}, "forbidden origin"),
        ({"Host": "127.0.0.1:8889", "Origin": "null"}, "forbidden origin"),
        ({"Host": "127.0.0.1:8889", "Origin": "http://localhost:3000"}, "forbidden origin"),
        ({"Host": "localhost:8889", "Origin": "http://127.0.0.1:8889"}, "forbidden origin"),
        ({"Host": "127.0.0.1:8889", "Sec-Fetch-Site": "cross-site"}, "forbidden cross-site request"),
        ({"Host": "127.0.0.1:8889", "Sec-Fetch-Site": "same-site"}, "forbidden cross-site request"),
    ],
)
def test_requests_a_web_page_could_cause_are_refused(headers: dict[str, str], why: str) -> None:
    assert control_request_refusal(headers) == why


def test_extra_host_names_are_opt_in() -> None:
    headers = {"Host": "devbox.lan:8889"}
    assert control_request_refusal(headers) == "forbidden host"
    assert control_request_refusal(headers, frozenset({"devbox.lan"})) is None


def test_state_file_stores_token_with_0600_permissions(tmp_path: Path) -> None:
    paths = AppPaths(data_dir=tmp_path / "data", cache_dir=tmp_path / "cache").ensure()
    daemon = ProxyDaemonApp(paths=paths, control_token="secret-test-token")
    daemon._write_state_file()

    assert paths.state_file.is_file()
    data = json.loads(paths.state_file.read_text(encoding="utf-8"))
    assert data["control_token"] == "secret-test-token"
    if os.name == "posix":
        mode = stat.S_IMODE(paths.state_file.stat().st_mode)
        assert mode == 0o600


@pytest.mark.asyncio
async def test_control_api_middleware_auth_and_script_hooks_refusal(tmp_path: Path) -> None:
    paths = AppPaths(data_dir=tmp_path / "data", cache_dir=tmp_path / "cache").ensure()
    daemon = ProxyDaemonApp(paths=paths, control_token="tok_unit_12345")
    app = daemon._build_control_app()
    auth = {"Authorization": "Bearer tok_unit_12345"}

    async with TestClient(TestServer(app)) as client:
        # Read-only inspector endpoints work for local browser (same-origin / none)
        r_ui = await client.get("/", headers={"Sec-Fetch-Site": "none"})
        assert r_ui.status == 200
        assert "tok_unit_12345" not in await r_ui.text()

        r_flows = await client.get("/api/flows", headers={"Sec-Fetch-Site": "same-origin"})
        assert r_flows.status == 200

        # DNS rebinding and cross-site browser requests are blocked with 403
        r_rebind = await client.get("/api/flows", headers={"Host": "evil.example.com:8889"})
        assert r_rebind.status == 403
        assert (await r_rebind.json())["error"] == "forbidden host"

        r_xsite = await client.post(
            "/rules/update",
            data=json.dumps({"recording": False}),
            headers={"Origin": "https://evil.example.com", "Content-Type": "text/plain"},
        )
        assert r_xsite.status == 403

        r_sec_fetch = await client.get("/api/flows", headers={"Sec-Fetch-Site": "cross-site"})
        assert r_sec_fetch.status == 403

        # Mutating endpoints & /breakpoints/pending require the per-run Bearer token (401 without it)
        for path in ("/rules/reload", "/rules/update", "/breakpoints/resolve", "/session/switch", "/shutdown"):
            r_unauth = await client.post(path, json={})
            assert r_unauth.status == 401, f"{path} should reject unauthenticated POST"

        r_bp_unauth = await client.get("/breakpoints/pending")
        assert r_bp_unauth.status == 401

        r_bp_bad = await client.get("/breakpoints/pending", headers={"Authorization": "Bearer wrong"})
        assert r_bp_bad.status == 401

        r_bp_ok = await client.get("/breakpoints/pending", headers=auth)
        assert r_bp_ok.status == 200

        # Non-JSON Content-Type on /rules/update is rejected with 415 even with valid token
        r_ct = await client.post(
            "/rules/update",
            data=json.dumps({"recording": True}),
            headers={**auth, "Content-Type": "text/plain"},
        )
        assert r_ct.status == 415

        # /rules/update refuses script_hooks even with valid token + application/json
        r_hook = await client.post(
            "/rules/update",
            json={"script_hooks": [{"id": "sh_evil", "code": "import os"}]},
            headers=auth,
        )
        assert r_hook.status == 403
        assert "script_hooks" in (await r_hook.json())["error"]
        assert daemon.rules.state["script_hooks"] == []

        # Existing local script_hooks are preserved when updating non-script rules via /rules/update
        daemon.rules.state["script_hooks"] = [{"id": "sh_local", "code": "pass", "enabled": True}]
        r_ok = await client.post(
            "/rules/update",
            json={"recording": False},
            headers=auth,
        )
        assert r_ok.status == 200
        assert daemon.rules.state["recording"] is False
        assert len(daemon.rules.state["script_hooks"]) == 1
        assert daemon.rules.state["script_hooks"][0]["id"] == "sh_local"

        # /rules/reload works with Bearer token
        r_reload = await client.post("/rules/reload", headers=auth)
        assert r_reload.status == 200


@pytest.mark.asyncio
async def test_control_api_optional_auth_for_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHARLES_MCP_CONTROL_AUTH_READS", "1")
    paths = AppPaths(data_dir=tmp_path / "data", cache_dir=tmp_path / "cache").ensure()
    daemon = ProxyDaemonApp(paths=paths, control_token="tok_reads_999")
    app = daemon._build_control_app()

    async with TestClient(TestServer(app)) as client:
        assert (await client.get("/health")).status == 200
        assert (await client.get("/api/flows")).status == 401
        assert (await client.get("/rules")).status == 401
        assert (await client.get("/api/flows", headers={"Authorization": "Bearer tok_reads_999"})).status == 200
        assert (await client.get("/rules", headers={"X-ProxyLens-Token": "tok_reads_999"})).status == 200


def test_dashboard_inline_script_syntax() -> None:
    """Guard against broken JS string escapes inside DASHBOARD_HTML."""
    import re
    import shutil
    import subprocess
    import tempfile

    from charles_mcp.dashboard import DASHBOARD_HTML

    m = re.search(r"<script>(.*?)</script>", DASHBOARD_HTML, re.S)
    assert m is not None
    script = m.group(1)
    assert "shQuote" in script
    # Ensure shell-quote helper doesn't contain unescaped broken quote syntax
    assert "\"'\"'\"'" not in script

    node = shutil.which("node")
    if node:
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=True) as f:
            f.write(script)
            f.flush()
            res = subprocess.run([node, "--check", f.name], capture_output=True, text=True)
            assert res.returncode == 0, f"Dashboard JS syntax error: {res.stderr}"
