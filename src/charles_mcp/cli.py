#!/usr/bin/env python3
"""Standalone CLI (`proxylens`) for controlling the proxy, inspecting traffic, mocking, throttling, mobile QA, and MCP setup."""

from __future__ import annotations

import argparse
import json
import shutil
import socket
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .config import AppPaths
from .controller import CharlesController


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.35):
            return True
    except OSError:
        return False


def _print_flows_table(result: dict[str, Any]) -> None:
    flows = result.get("flows") or result.get("items") or []
    if not flows:
        print("No captured flows in the active session.")
        return
    print(f"{'ID':<6} {'METHOD':<7} {'STATUS':<6} {'MS':>6}  {'HOST & PATH'}")
    print("-" * 78)
    for f in flows:
        fid = str(f.get("id", f.get("flow_id", "")))[:5]
        method = str(f.get("method", ""))[:6]
        status = str(f.get("status_code", f.get("status", "-")))[:5]
        dur = f.get("duration_ms")
        dur_s = f"{int(dur)}" if isinstance(dur, (int, float)) else "-"
        url = str(f.get("url") or f"{f.get('host', '')}{f.get('path', '')}")
        if len(url) > 88:
            url = url[:85] + "..."
        print(f"{fid:<6} {method:<7} {status:<6} {dur_s:>6}  {url}")


def _doctor(ctrl: CharlesController, paths: AppPaths) -> dict[str, Any]:
    daemon = ctrl.proxy_control(action="status")
    ca_exists = ctrl.ca.ca_cert_pem.is_file()
    mitm_bin = shutil.which("mitmdump") or shutil.which("mitmproxy")
    chrome_bin = (
        shutil.which("google-chrome")
        or shutil.which("google-chrome-stable")
        or shutil.which("chromium")
        or shutil.which("chromium-browser")
    )
    adb_bin = shutil.which("adb")
    return {
        "proxylens_version": __version__,
        "python": sys.version.split()[0],
        "data_dir": str(paths.data_dir),
        "ca_certificate_ready": ca_exists,
        "ca_cert_path": str(ctrl.ca.ca_cert_pem),
        "binaries": {
            "mitmproxy": mitm_bin,
            "chrome": chrome_bin,
            "adb": adb_bin,
        },
        "ports": {
            "proxy_8888_listening": _port_open("127.0.0.1", 8888),
            "inspector_8889_listening": _port_open("127.0.0.1", 8889),
        },
        "daemon": daemon,
        "web_inspector_url": "http://127.0.0.1:8889/",
    }


def _build_mcp_entry(paths: AppPaths, port: int, control_port: int, use_uvx: bool) -> dict[str, Any]:
    env = {
        "CHARLES_MCP_DATA_DIR": str(paths.data_dir),
        "CHARLES_MCP_PORT": str(port),
        "CHARLES_MCP_CONTROL_PORT": str(control_port),
    }
    if use_uvx:
        return {"command": "uvx", "args": ["--from", "proxylens", "proxylens-mcp"], "env": env}
    return {"command": sys.executable, "args": ["-m", "charles_mcp.server"], "env": env}


def _client_config_path(client: str) -> Path | None:
    home = Path.home()
    mapping = {
        "claude-code": home / ".claude.json",
        "claude-desktop": home / ".config" / "Claude" / "claude_desktop_config.json",
        "cursor": home / ".cursor" / "mcp.json",
        "windsurf": home / ".codeium" / "windsurf" / "mcp_config.json",
        "antigravity": home / ".gemini" / "config" / "mcp_config.json",
        "codex": None,
    }
    return mapping.get(client)


def _setup_client(
    client: str,
    paths: AppPaths,
    port: int,
    control_port: int,
    use_uvx: bool,
    write: bool,
) -> dict[str, Any]:
    entry = _build_mcp_entry(paths, port, control_port, use_uvx)
    snippet = {"mcpServers": {"proxylens": entry}}
    cli_command = (
        f"claude mcp add proxylens -- uvx --from proxylens proxylens-mcp"
        if client == "claude-code" and use_uvx
        else f"claude mcp add proxylens -- {sys.executable} -m charles_mcp.server"
        if client == "claude-code"
        else None
    )
    target = _client_config_path(client)
    written = False
    if write:
        if target is None:
            raise ValueError(f"--write is not supported for '{client}'. Copy the snippet or CLI command instead.")
        target.parent.mkdir(parents=True, exist_ok=True)
        existing = json.loads(target.read_text(encoding="utf-8")) if target.is_file() else {}
        existing.setdefault("mcpServers", {})
        existing["mcpServers"]["proxylens"] = entry
        target.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
        written = True
    return {
        "client": client,
        "config_path": str(target) if target else None,
        "written": written,
        "cli_command": cli_command,
        "config_snippet": snippet,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proxylens",
        description="ProxyLens — AI-native multi-protocol debugging proxy CLI, Live Web Inspector & MCP server",
    )
    parser.add_argument("--version", action="version", version=f"proxylens {__version__}")
    parser.add_argument("--data-dir", default=None, help="Custom data directory for CA, rules, and sessions")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # MCP server launcher
    sub.add_parser("mcp", help="Run the ProxyLens MCP stdio server (same as proxylens-mcp)")

    # Daemon lifecycle
    p_start = sub.add_parser("start", help="Start proxy daemon + Live Web Inspector")
    p_start.add_argument("--host", default="127.0.0.1")
    p_start.add_argument("--port", type=int, default=8888)
    p_start.add_argument("--control-port", type=int, default=8889)

    sub.add_parser("stop", help="Stop proxy daemon")
    sub.add_parser("status", help="Show proxy & session status")
    sub.add_parser("doctor", help="Check environment, ports, CA certificate, Chrome/ADB, and daemon health")

    # Traffic inspection
    p_flows = sub.add_parser("flows", help="List captured HTTP/HTTPS flows in the active session")
    p_flows.add_argument("--host", default=None)
    p_flows.add_argument("--method", default=None)
    p_flows.add_argument("--status", type=int, default=None)
    p_flows.add_argument("--limit", type=int, default=30)
    p_flows.add_argument("--json", dest="as_json", action="store_true", help="Output raw JSON instead of table")

    p_inspect = sub.add_parser("inspect", help="Inspect a captured flow (or session summary if omitted)")
    p_inspect.add_argument("flow_id", nargs="?", default=None)
    p_inspect.add_argument("--target", default="response", choices=["response", "request"])
    p_inspect.add_argument("--max-lines", type=int, default=80)

    p_diff = sub.add_parser("diff", help="Diff headers and normalized dicts between two flows")
    p_diff.add_argument("flow_a")
    p_diff.add_argument("flow_b")

    # SSL
    p_ssl = sub.add_parser("ssl", help="Manage selective SSL proxying")
    p_ssl.add_argument("action", choices=["status", "add", "remove", "mode"])
    p_ssl.add_argument("value", nargs="?")

    # Grep & Dict
    p_grep = sub.add_parser("grep", help="Grep captured traffic in active session")
    p_grep.add_argument("pattern")
    p_grep.add_argument("--scope", default="all")
    p_grep.add_argument("--host", default=None)

    p_dict = sub.add_parser("to-dict", help="Convert a flow payload to dictionary or schema")
    p_dict.add_argument("flow_id")
    p_dict.add_argument("--target", default="response", choices=["response", "request", "full"])
    p_dict.add_argument("--flatten", action="store_true")
    p_dict.add_argument("--schema-only", action="store_true")
    p_dict.add_argument("--query", default=None)

    # Mocking (Map Local)
    p_mock = sub.add_parser("mock", help="Manage Map Local mock rules")
    p_mock.add_argument("action", choices=["list", "add", "remove", "clear"])
    p_mock.add_argument("--id", dest="rule_id", default=None)
    p_mock.add_argument("--name", default=None)
    p_mock.add_argument("--host", default=None)
    p_mock.add_argument("--path", default=None)
    p_mock.add_argument("--file", dest="local_file", default=None)
    p_mock.add_argument("--dir", dest="local_dir", default=None)
    p_mock.add_argument("--body", default=None, help="Inline JSON or text response body")
    p_mock.add_argument("--status", dest="status_code", type=int, default=200)

    # Network throttling
    p_throttle = sub.add_parser("throttle", help="Manage network throttling presets & chaos settings")
    p_throttle.add_argument("action", choices=["status", "presets", "set", "disable"])
    p_throttle.add_argument("--preset", default=None, help="e.g. 3g, 3g_slow, 4g_lte, wifi_lossy, offline")
    p_throttle.add_argument("--latency-ms", type=int, default=None)
    p_throttle.add_argument("--download-kbps", type=float, default=None)
    p_throttle.add_argument("--upload-kbps", type=float, default=None)

    # Isolated Chrome launcher
    p_chrome = sub.add_parser("chrome", help="Launch or control isolated proxied Google Chrome")
    p_chrome.add_argument("action", choices=["launch", "status", "close"])
    p_chrome.add_argument("--url", default="http://proxylens.local/ssl")
    p_chrome.add_argument("--headless", action="store_true")

    # HAR import & OpenAPI export
    p_har = sub.add_parser("har-import", help="Import external HAR file into session directory")
    p_har.add_argument("har_path")
    p_har.add_argument("--new-session", action="store_true")

    p_oapi = sub.add_parser("export-openapi", help="Synthesize an OpenAPI 3.1 JSON spec from captured HTTP/HTTPS traffic")
    p_oapi.add_argument("--host", default=None, help="Filter endpoints to a specific host")
    p_oapi.add_argument("--output", "-o", default=None, help="Output file path (default: <session>/openapi.json)")

    # Mobile QA
    p_mob = sub.add_parser("mobile", help="Mobile emulator/simulator/device setup")
    p_mob.add_argument(
        "action",
        choices=["detect", "android_setup", "android_reset", "ios_simulator_setup", "ios_device_setup", "cli_snippets"],
    )
    p_mob.add_argument("--mode", default="adb_reverse")

    # Multi-protocol listeners
    p_proto = sub.add_parser("protocols", help="Manage multi-protocol listeners (MQTT, Redis, CoAP, DNS, SOCKS5, TCP/UDP)")
    p_proto.add_argument("action", choices=["status", "add", "remove", "enable_socks5", "disable_socks5", "enable_dns", "disable_dns"])
    p_proto.add_argument("--protocol", default="mqtt")
    p_proto.add_argument("--local-port", type=int, default=None)
    p_proto.add_argument("--target-host", default=None)
    p_proto.add_argument("--target-port", type=int, default=None)
    p_proto.add_argument("--port", type=int, default=None)
    p_proto.add_argument("--id", dest="rule_id", default=None)

    # MCP client setup helper
    p_setup = sub.add_parser("setup", help="Generate or write MCP configuration for Claude Code, Cursor, Windsurf, etc.")
    p_setup.add_argument("client", choices=["claude-code", "claude-desktop", "cursor", "windsurf", "antigravity", "codex"])
    p_setup.add_argument("--port", type=int, default=8888)
    p_setup.add_argument("--control-port", type=int, default=8889)
    p_setup.add_argument("--use-uvx", action="store_true", help="Use `uvx --from proxylens proxylens-mcp` in config")
    p_setup.add_argument("--write", action="store_true", help="Write the MCP entry directly into the client config file")

    # Secret & token redaction
    p_redact = sub.add_parser("redact", help="Configure automatic secret/token redaction on captured traffic")
    p_redact.add_argument("action", choices=["status", "enable", "disable", "add-key", "add-header", "add-query", "reset"])
    p_redact.add_argument("pattern", nargs="?", default=None, help="Key glob, header name, or query param to mask")

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "mcp":
        from .server import main as run_mcp_server

        run_mcp_server()
        return

    paths = AppPaths(data_dir=Path(args.data_dir).expanduser()) if args.data_dir else AppPaths()
    ctrl = CharlesController(paths)

    if args.cmd == "start":
        _print(ctrl.proxy_control(action="start", host=args.host, port=args.port, control_port=args.control_port))
    elif args.cmd == "stop":
        _print(ctrl.proxy_control(action="stop"))
    elif args.cmd == "status":
        _print(ctrl.proxy_control(action="status"))
    elif args.cmd == "doctor":
        _print(_doctor(ctrl, paths))
    elif args.cmd == "flows":
        res = ctrl.traffic_sequence(host=args.host, method=args.method, status=args.status, limit=args.limit)
        if args.as_json:
            _print(res)
        else:
            _print_flows_table(res)
    elif args.cmd == "inspect":
        _print(
            ctrl.traffic_inspect(
                flow_id=args.flow_id,
                summary_only=args.flow_id is None,
                body_target=args.target,
                body_max_lines=args.max_lines,
            )
        )
    elif args.cmd == "diff":
        _print(ctrl.traffic_diff(flow_a=args.flow_a, flow_b=args.flow_b))
    elif args.cmd == "ssl":
        if args.action == "status":
            _print(ctrl.ssl_proxying(action="status"))
        elif args.action == "mode":
            _print(ctrl.ssl_proxying(action="set_mode", mode=args.value or "selective"))
        elif args.action == "add":
            _print(ctrl.ssl_proxying(action="add", pattern=args.value))
        elif args.action == "remove":
            _print(ctrl.ssl_proxying(action="remove", pattern=args.value))
    elif args.cmd == "grep":
        _print(ctrl.traffic_grep(pattern=args.pattern, scope=args.scope, host=args.host))
    elif args.cmd == "to-dict":
        if args.query:
            _print(ctrl.traffic_query_dict(flow_id=args.flow_id, query=args.query, target=args.target))
        else:
            _print(ctrl.traffic_to_dict(flow_id=args.flow_id, target=args.target, flatten=args.flatten, schema_only=args.schema_only))
    elif args.cmd == "mock":
        if args.action == "add":
            match: dict[str, Any] = {}
            if args.host:
                match["host"] = args.host
            if args.path:
                match["path"] = args.path
            inline_body: Any = None
            if args.body is not None:
                try:
                    inline_body = json.loads(args.body)
                except json.JSONDecodeError:
                    inline_body = args.body
            _print(
                ctrl.map_local(
                    action="add",
                    name=args.name,
                    match=match,
                    local_file=args.local_file,
                    local_dir=args.local_dir,
                    inline_body=inline_body,
                    status_code=args.status_code,
                )
            )
        else:
            _print(ctrl.map_local(action=args.action, rule_id=args.rule_id))
    elif args.cmd == "throttle":
        if args.action == "set":
            _print(
                ctrl.network_throttle(
                    action="set",
                    enabled=True,
                    preset=args.preset,
                    latency_ms=args.latency_ms,
                    download_kbps=args.download_kbps,
                    upload_kbps=args.upload_kbps,
                )
            )
        else:
            _print(ctrl.network_throttle(action=args.action))
    elif args.cmd == "chrome":
        _print(ctrl.browser_chrome(action=args.action, url=args.url, headless=args.headless))
    elif args.cmd == "har-import":
        _print(ctrl.import_export(action="import_har", path=args.har_path, create_new_session=args.new_session))
    elif args.cmd == "export-openapi":
        _print(ctrl.import_export(action="export_openapi", path=args.output, host=args.host))
    elif args.cmd == "mobile":
        _print(ctrl.mobile_setup(action=args.action, android_mode=args.mode))
    elif args.cmd == "protocols":
        _print(
            ctrl.protocol_listeners(
                action=args.action,
                protocol=args.protocol,
                local_port=args.local_port,
                target_host=args.target_host,
                target_port=args.target_port,
                port=args.port,
                rule_id=args.rule_id,
            )
        )
    elif args.cmd == "setup":
        _print(
            _setup_client(
                client=args.client,
                paths=paths,
                port=args.port,
                control_port=args.control_port,
                use_uvx=args.use_uvx,
                write=args.write,
            )
        )
    elif args.cmd == "redact":
        if args.action in ("status", "enable", "disable", "reset"):
            _print(ctrl.redaction(action=args.action))
        elif args.action == "add-key":
            _print(ctrl.redaction(action="add", add_key_patterns=[args.pattern] if args.pattern else []))
        elif args.action == "add-header":
            _print(ctrl.redaction(action="add", add_headers=[args.pattern] if args.pattern else []))
        elif args.action == "add-query":
            _print(ctrl.redaction(action="add", add_query_params=[args.pattern] if args.pattern else []))


if __name__ == "__main__":
    main()
