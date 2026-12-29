"""Unit tests for matchers, Root CA, mobile setups, dict/script converters, session store, HAR/cURL, and MCP server."""

from __future__ import annotations

import base64
import json
import plistlib
import subprocess
import sys
from pathlib import Path

import pytest

from charles_mcp.ca import CAManager
from charles_mcp.config import AppPaths, MatchSpec
from charles_mcp.controller import CharlesController
from charles_mcp.dict_converter import (
    body_to_text_and_dict,
    flatten_dict,
    infer_schema,
    parse_headers_metadata,
    query_dict,
    run_transform_script,
)
from charles_mcp.replay_har import export_curl, export_har, import_har, parse_curl
from charles_mcp.storage import SessionStore


def _make_paths(tmp_path: Path) -> AppPaths:
    return AppPaths(data_dir=tmp_path / "data", cache_dir=tmp_path / "cache").ensure()


def test_match_spec_wildcards_and_queries() -> None:
    spec = MatchSpec.from_dict(
        {"scheme": "https", "host": "*.example.com", "path": "/api/v1/*", "method": "GET,POST", "query": "env=prod"}
    )
    assert spec.matches(method="GET", url="https://api.example.com/api/v1/users?env=prod&page=1")
    assert spec.matches(method="POST", url="https://example.com/api/v1/items?env=prod")
    assert not spec.matches(method="DELETE", url="https://api.example.com/api/v1/users?env=prod")
    assert not spec.matches(method="GET", url="https://api.example.com/api/v1/users?env=dev")
    assert not spec.matches(method="GET", url="http://api.example.com/api/v1/users?env=prod")


def test_ca_manager_and_mobile_setup(tmp_path: Path) -> None:
    paths = _make_paths(tmp_path)
    ca = CAManager(paths)
    info = ca.ensure_ca()
    assert info["initialized"] is True
    assert len(info["spki_sha256_b64"]) == 44  # base64 of 32-byte SHA-256
    assert Path(info["cert_pem_path"]).is_file()
    assert Path(info["cert_crt_path"]).is_file()
    assert Path(info["ios_mobileconfig_path"]).is_file()

    # Validate Apple .mobileconfig XML plist structure
    profile = plistlib.loads(Path(info["ios_mobileconfig_path"]).read_bytes())
    assert profile["PayloadType"] == "Configuration"
    assert profile["PayloadContent"][0]["PayloadType"] == "com.apple.security.root"

    # Export formats
    exp_der = ca.export_cert(tmp_path / "exports" / "ca.cer", fmt="cer")
    assert Path(exp_der["exported_path"]).is_file()
    exp_android = ca.export_cert(tmp_path / "exports", fmt="android_hash")
    assert Path(exp_android["exported_path"]).name.endswith(".0")

    # Mobile setup outputs (without requiring connected device)
    ctrl = CharlesController(paths)
    android_info = ctrl.mobile_setup(action="android_setup", android_mode="adb_reverse", apply=False)
    assert android_info["device_proxy"] == "127.0.0.1:8888"
    assert "<certificates src=\"user\" />" in android_info["network_security_config_xml"]
    assert any("adb" in c and "reverse" in c for c in android_info["commands"])

    ios_sim = ctrl.mobile_setup(action="ios_simulator_setup", apply=False)
    assert any("xcrun simctl keychain" in c for c in ios_sim["commands"])

    ios_dev = ctrl.mobile_setup(action="ios_device_setup")
    assert "http://chls.pro/ssl/ios.mobileconfig" in ios_dev["portal_urls"]

    snippets = ctrl.mobile_setup(action="cli_snippets")
    assert "NODE_EXTRA_CA_CERTS" in snippets["shell_exports"]
    assert "--ignore-certificate-errors-spki-list=" in snippets["chrome_command"]


def test_dict_converter_formats_and_queries() -> None:
    # 1. JSON + schema + flatten + query
    payload = {
        "data": {
            "users": [
                {"id": 1, "email": "alice@example.com", "role": "admin"},
                {"id": 2, "email": "bob@example.com", "role": "dev"},
            ],
            "meta": {"total": 2, "secret_token": "tok_123"},
        }
    }
    text, parsed, fmt = body_to_text_and_dict(json.dumps(payload).encode("utf-8"), "application/json")
    assert fmt == "json"
    assert "\n" in (text or "")  # pretty-printed for grep!
    assert parsed == payload

    schema = infer_schema(parsed)
    assert schema["data"]["users"]["_array_len"] == 2
    assert query_dict(parsed, "data.users[0].email") == "alice@example.com"
    assert query_dict(parsed, "data.users[*].id") == [1, 2]
    assert query_dict(parsed, "**.secret_token") == ["tok_123"]
    flat = flatten_dict(parsed)
    assert flat["data.users[1].role"] == "dev"

    # 2. SSE stream
    sse_raw = b'id: 1\nevent: delta\ndata: {"token":"Hello"}\n\nid: 2\nevent: delta\ndata: {"token":" World"}\n\n'
    _, sse_dict, sse_fmt = body_to_text_and_dict(sse_raw, "text/event-stream")
    assert sse_fmt == "sse"
    assert sse_dict["event_count"] == 2
    assert sse_dict["events"][0]["data_json"]["token"] == "Hello"

    # 3. HTML with __NEXT_DATA__
    html_raw = b'<!doctype html><html><head><title>Demo App</title></head><body><h1>Hello</h1><script id="__NEXT_DATA__" type="application/json">{"page":"/home"}</script></body></html>'
    _, html_dict, html_fmt = body_to_text_and_dict(html_raw, "text/html")
    assert html_fmt == "html"
    assert html_dict["title"] == "Demo App"
    assert html_dict["inline_json_states"]["__NEXT_DATA__"]["page"] == "/home"

    # 4. XML & Form URL-encoded
    _, xml_dict, xml_fmt = body_to_text_and_dict(b"<root><item id='1'>ok</item></root>", "application/xml")
    assert xml_fmt == "xml"
    assert xml_dict["root"]["item"]["#text"] == "ok"

    _, form_dict, form_fmt = body_to_text_and_dict(b"user=alice&tag=a&tag=b", "application/x-www-form-urlencoded")
    assert form_fmt == "form_urlencoded"
    assert form_dict == {"user": "alice", "tag": ["a", "b"]}

    # 5. JWT header decoding
    hdr_b64 = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pay_b64 = base64.urlsafe_b64encode(b'{"sub":"u42","role":"tester"}').decode().rstrip("=")
    hdr_meta = parse_headers_metadata(
        [("Authorization", f"Bearer {hdr_b64}.{pay_b64}.sig"), ("Cookie", "sid=abc; theme=dark")],
        url_query="q=hello&limit=10",
    )
    assert hdr_meta["cookies"] == {"sid": "abc", "theme": "dark"}
    assert hdr_meta["query_params"] == {"q": "hello", "limit": "10"}
    assert hdr_meta["jwt_decoded"][0]["payload"]["sub"] == "u42"


def test_session_store_grep_diff_transform_and_har(tmp_path: Path) -> None:
    paths = _make_paths(tmp_path)
    store = SessionStore(paths)

    r1 = store.record_http_flow(
        method="GET",
        url="https://api.example.com/v1/items?page=1",
        request_headers=[("Host", "api.example.com"), ("Accept", "application/json")],
        request_body=b"",
        status_code=200,
        reason="OK",
        response_headers=[("Content-Type", "application/json"), ("X-Version", "1")],
        response_body=json.dumps({"items": [{"id": 10, "name": "Widget Alpha"}]}).encode("utf-8"),
        duration_ms=42.5,
        ssl_intercepted=True,
    )
    r2 = store.record_http_flow(
        method="GET",
        url="https://api.example.com/v1/items?page=2",
        request_headers=[("Host", "api.example.com"), ("Accept", "application/json")],
        request_body=b"",
        status_code=200,
        reason="OK",
        response_headers=[("Content-Type", "application/json"), ("X-Version", "2")],
        response_body=json.dumps({"items": [{"id": 20, "name": "Widget Beta"}]}).encode("utf-8"),
        duration_ms=55.0,
        ssl_intercepted=True,
    )

    # Verify directory artifacts & by_host symlink
    fdir1 = Path(r1["flow_dir"])
    assert (fdir1 / "response_body.txt").is_file()
    assert (fdir1 / "response_dict.json").is_file()
    assert (fdir1 / "response_schema.json").is_file()
    assert any((store.by_host_dir / "api.example.com").iterdir())

    # Grep
    grep_res = store.grep_session("Widget Beta", scope="response_body")
    assert grep_res["match_count"] == 1
    assert grep_res["matches"][0]["flow_id"] == r2["flow_id"]

    # Diff
    diff = store.diff_flows(r1["flow_id"], r2["flow_id"])
    assert diff["response_headers_diff"]["changed"]["X-Version"] == {"a": "1", "b": "2"}
    assert diff["response_body_diff"]["changed"]["items[0].name"] == {"a": "Widget Alpha", "b": "Widget Beta"}

    # Custom Python transform script across multiple flows
    ctrl = CharlesController(paths)
    transformed = ctrl.traffic_transform_script(
        script_code="def transform_all(flows):\n    return {f['meta']['query']: f['response_dict']['items'][0]['name'] for f in flows}\n",
        output_filename="items_map.json",
    )
    assert transformed["result"] == {"page=1": "Widget Alpha", "page=2": "Widget Beta"}
    assert Path(transformed["saved_path"]).is_file()

    # HAR export + import round-trip & cURL round-trip
    har_file = tmp_path / "capture.har"
    exp = export_har(store, har_file)
    assert exp["entry_count"] == 2

    imp = import_har(store, har_file, create_new_session=True)
    assert imp["imported_count"] == 2
    assert store.grep_session("Widget Alpha")["match_count"] == 1

    curl_cmd = export_curl(store, 1)
    parsed_curl = parse_curl(curl_cmd)
    assert parsed_curl["method"] == "GET"
    assert parsed_curl["url"] == "https://api.example.com/v1/items?page=1"


def test_mcp_stdio_server_handshake_and_tools_list(tmp_path: Path) -> None:
    proc = subprocess.Popen(
        [sys.executable, "-m", "charles_mcp.server", "--data-dir", str(tmp_path / "data"), "--cache-dir", str(tmp_path / "cache")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdin and proc.stdout
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}) + "\n")
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "network_throttle", "arguments": {"action": "presets"}}}) + "\n")
        proc.stdin.flush()

        r1 = json.loads(proc.stdout.readline())
        r2 = json.loads(proc.stdout.readline())
        r3 = json.loads(proc.stdout.readline())

        assert r1["result"]["serverInfo"]["name"] == "proxylens"
        tool_names = [t["name"] for t in r2["result"]["tools"]]
        assert len(tool_names) == 33
        for expected in (
            "proxy_control", "ssl_proxying", "map_local", "map_remote", "rewrite_rules",
            "breakpoints", "network_throttle", "traffic_grep", "traffic_to_dict",
            "traffic_transform_script", "browser_chrome", "mobile_setup",
            "protocol_listeners", "protocol_rules", "protocol_inspect_replay", "redaction",
        ):
            assert expected in tool_names

        assert r3["result"]["isError"] is False
        presets_payload = json.loads(r3["result"]["content"][0]["text"])
        assert "3g" in presets_payload["presets"]
    finally:
        proc.terminate()
        proc.wait(timeout=5)
