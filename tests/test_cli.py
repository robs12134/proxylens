"""Unit tests for the standalone `proxylens` CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from charles_mcp import __version__
from charles_mcp.cli import main as cli_main


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli_main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_cli_doctor_and_status(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cli_main(["--data-dir", str(tmp_path), "doctor"])
    data = json.loads(capsys.readouterr().out)
    assert data["proxylens_version"] == __version__
    assert data["data_dir"] == str(tmp_path)
    assert "ports" in data
    assert "binaries" in data


def test_cli_mock_and_throttle_roundtrip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cli_main([
        "--data-dir",
        str(tmp_path),
        "mock",
        "add",
        "--name",
        "pricing",
        "--host",
        "api.example.com",
        "--path",
        "/v1/pricing",
        "--body",
        '{"plan":"pro"}',
        "--status",
        "200",
    ])
    added = json.loads(capsys.readouterr().out)
    assert added["name"] == "pricing"
    assert added["inline_body"] == {"plan": "pro"}

    cli_main(["--data-dir", str(tmp_path), "mock", "list"])
    listed = json.loads(capsys.readouterr().out)
    assert len(listed["rules"]) == 1

    cli_main(["--data-dir", str(tmp_path), "throttle", "set", "--preset", "3g"])
    th = json.loads(capsys.readouterr().out)
    assert th["enabled"] is True
    assert th["preset"] == "3g"

    cli_main(["--data-dir", str(tmp_path), "throttle", "disable"])
    th_off = json.loads(capsys.readouterr().out)
    assert th_off["enabled"] is False


def test_cli_flows_and_inspect_empty(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cli_main(["--data-dir", str(tmp_path), "flows"])
    assert "No captured flows" in capsys.readouterr().out

    cli_main(["--data-dir", str(tmp_path), "inspect"])
    summary = json.loads(capsys.readouterr().out)
    assert isinstance(summary, dict)


def test_cli_setup_generates_client_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cli_main(["--data-dir", str(tmp_path), "setup", "claude-code", "--use-uvx"])
    out = json.loads(capsys.readouterr().out)
    assert out["client"] == "claude-code"
    assert out["written"] is False
    assert "claude mcp add proxylens" in out["cli_command"]
    assert out["config_snippet"]["mcpServers"]["proxylens"]["command"] == "uvx"


def test_cli_export_openapi_from_har_session(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    har_file = tmp_path / "sample.har"
    har_file.write_text(
        json.dumps(
            {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://api.example.com/v1/users/42?expand=roles",
                                "headers": [{"name": "Accept", "value": "application/json"}],
                            },
                            "response": {
                                "status": 200,
                                "headers": [{"name": "Content-Type", "value": "application/json"}],
                                "content": {"mimeType": "application/json", "text": '{"id": 42, "name": "Robin"}'},
                            },
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    cli_main(["--data-dir", str(tmp_path), "har-import", str(har_file)])
    capsys.readouterr()

    out_spec = tmp_path / "openapi.json"
    cli_main(["--data-dir", str(tmp_path), "export-openapi", "--host", "api.example.com", "-o", str(out_spec)])
    res = json.loads(capsys.readouterr().out)
    assert res["flows_processed"] == 1
    assert res["endpoints"] == 1
    spec = json.loads(out_spec.read_text(encoding="utf-8"))
    assert spec["openapi"] == "3.1.0"
    assert "/v1/users/{id}" in spec["paths"]
    get_op = spec["paths"]["/v1/users/{id}"]["get"]
    param_names = {(p["in"], p["name"]) for p in get_op["parameters"]}
    assert ("path", "id") in param_names
    assert ("query", "expand") in param_names
    assert get_op["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["name"]["type"] == "string"
