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
