"""Unit and integration tests for ProxyLens's built-in secret & token redaction layer."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from charles_mcp.cli import main as cli_main
from charles_mcp.config import AppPaths
from charles_mcp.controller import CharlesController
from charles_mcp.dict_converter import infer_schema
from charles_mcp.redaction import (
    default_redaction_config,
    redact_dict,
    redact_headers,
    redact_inline_secrets,
    redact_url,
)
from charles_mcp.server import TOOLS
from charles_mcp.storage import SessionStore


def _make_sample_jwt() -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pay = base64.urlsafe_b64encode(b'{"sub":"user_999","email":"secret@example.com","exp":1999999999}').decode().rstrip("=")
    return f"{hdr}.{pay}.SuperSecretSignature123456"


def test_redact_headers_and_url() -> None:
    cfg = default_redaction_config()
    cfg["enabled"] = True
    jwt = _make_sample_jwt()
    stats: dict[str, int] = {}

    masked_headers = redact_headers(
        [
            ("Authorization", f"Bearer {jwt}"),
            ("Cookie", "session_id=raw_cookie_val; theme=dark"),
            ("Set-Cookie", "refresh_token=raw_refresh_val; HttpOnly; Secure"),
            ("X-Api-Key", "sk-live-supersecretkey1234567890"),
            ("Content-Type", "application/json"),
        ],
        cfg,
        stats,
    )
    hmap = dict(masked_headers)
    assert jwt not in hmap["Authorization"]
    assert hmap["Authorization"].startswith("Bearer [REDACTED:jwt:len=")
    assert "raw_cookie_val" not in hmap["Cookie"]
    assert "session_id=[REDACTED:cookie:len=" in hmap["Cookie"]
    assert "raw_refresh_val" not in hmap["Set-Cookie"]
    assert "HttpOnly" in hmap["Set-Cookie"]
    assert "sk-live-supersecretkey1234567890" not in hmap["X-Api-Key"]
    assert hmap["Content-Type"] == "application/json"
    assert stats["headers_redacted"] == 4

    url = "https://api.example.com/v2/cart?api_key=my_secret_key_99&page=2&sort=asc"
    masked_url = redact_url(url, cfg, stats)
    assert "my_secret_key_99" not in masked_url
    assert "api_key=%5BREDACTED%3Astr%3Alen%3D16%5D" in masked_url
    assert "page=2" in masked_url
    assert "sort=asc" in masked_url


def test_redact_dict_preserves_paths_types_and_schema() -> None:
    cfg = default_redaction_config()
    cfg["enabled"] = True
    jwt = _make_sample_jwt()
    payload = {
        "user": {"id": 42, "name": "Robin"},
        "auth": {
            "access_token": jwt,
            "refresh_token": "rt_very_secret_value_12345",
            "expires_in": 3600,
        },
        "nested": {"password": "hunter2_password", "note": f"Bearer {jwt} and ghp_1234567890abcdefghij123456"},
    }
    stats: dict[str, int] = {}
    masked = redact_dict(payload, cfg, stats)

    # Paths & non-sensitive fields stay intact
    assert masked["user"] == {"id": 42, "name": "Robin"}
    assert masked["auth"]["expires_in"] == 3600
    assert masked["auth"]["access_token"] == f"[REDACTED:jwt:len={len(jwt)}]"
    assert masked["auth"]["refresh_token"] == "[REDACTED:str:len=26]"
    assert masked["nested"]["password"] == "[REDACTED:str:len=16]"
    assert jwt not in masked["nested"]["note"]
    assert "ghp_1234567890abcdefghij123456" not in masked["nested"]["note"]

    # Schema preserves path, type & length without leaking any secret prefix
    schema = infer_schema(masked)
    assert schema["auth"]["access_token"] == f"string(redacted, type=jwt, len={len(jwt)})"
    assert schema["auth"]["refresh_token"] == "string(redacted, type=str, len=26)"
    assert schema["nested"]["password"] == "string(redacted, type=str, len=16)"
    assert schema["user"]["id"] == "integer"


def test_session_store_persists_zero_raw_secrets(tmp_path: Path) -> None:
    paths = AppPaths(data_dir=tmp_path / "data", cache_dir=tmp_path / "cache").ensure()
    store = SessionStore(paths)
    jwt = _make_sample_jwt()
    api_key = "sk-proj-UltraSecretApiKey9876543210"
    raw_password = "MyTopSecretPassword!42"
    raw_cookie = "cookie_secret_xyz987"

    cfg = default_redaction_config()
    cfg["enabled"] = True

    row = store.record_http_flow(
        method="POST",
        url=f"https://api.example.com/v1/login?api_key={api_key}&region=in",
        request_headers=[
            ("Authorization", f"Bearer {jwt}"),
            ("Cookie", f"sid={raw_cookie}"),
            ("Content-Type", "application/json"),
        ],
        request_body=json.dumps({"email": "dev@example.com", "password": raw_password}).encode("utf-8"),
        status_code=200,
        reason="OK",
        response_headers=[
            ("Content-Type", "application/json"),
            ("Set-Cookie", f"sid={raw_cookie}; HttpOnly"),
        ],
        response_body=json.dumps({"data": {"access_token": jwt, "ok": True}}).encode("utf-8"),
        redaction_config=cfg,
    )

    flow_dir = Path(row["flow_dir"])
    assert row["redacted"] is True
    assert api_key not in row["url"]

    # Every single persisted file in the flow directory must contain ZERO raw secrets
    for fpath in flow_dir.iterdir():
        if fpath.is_file():
            content = fpath.read_text(encoding="utf-8", errors="replace")
            for secret in (jwt, api_key, raw_password, raw_cookie):
                assert secret not in content, f"Leaked secret in {fpath.name}"

    meta = json.loads((flow_dir / "meta.json").read_text(encoding="utf-8"))
    assert meta["redacted"] is True
    assert meta["redaction_stats"]["headers_redacted"] >= 3
    assert meta["redaction_stats"]["fields_redacted"] >= 2

    # JWT header & safe exp claim stay inspectable while PII claims are masked
    req_hdrs = json.loads((flow_dir / "request_headers.json").read_text(encoding="utf-8"))
    assert req_hdrs["jwt_decoded"][0]["header"]["alg"] == "HS256"
    assert req_hdrs["jwt_decoded"][0]["payload"]["exp"] == 1999999999
    assert "secret@example.com" not in json.dumps(req_hdrs)


def test_controller_cli_and_mcp_tool_redaction(tmp_path: Path, capsys) -> None:
    assert any(t["name"] == "redaction" for t in TOOLS)
    data_dir = tmp_path / "data"
    ctrl = CharlesController(AppPaths(data_dir=data_dir, cache_dir=tmp_path / "cache"))

    st = ctrl.redaction(action="status")
    assert st["redaction"]["enabled"] is True

    cli_main(["--data-dir", str(data_dir), "redact", "add-key", "*custom_pin*"])
    out = json.loads(capsys.readouterr().out)
    assert "*custom_pin*" in out["redaction"]["mask_key_patterns"]

    cli_main(["--data-dir", str(data_dir), "redact", "disable"])
    out = json.loads(capsys.readouterr().out)
    assert out["redaction"]["enabled"] is False

    cli_main(["--data-dir", str(data_dir), "redact", "enable"])
    out = json.loads(capsys.readouterr().out)
    assert out["redaction"]["enabled"] is True

    assert "[REDACTED:secret:len=" in redact_inline_secrets("key=AKIAIOSFODNN7EXAMPLE")
