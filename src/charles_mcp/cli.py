#!/usr/bin/env python3
"""Companion CLI (`charles-mcp`) for controlling the proxy, grepping captures, converting dicts, and mobile setup."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .config import AppPaths
from .controller import CharlesController


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def main() -> None:
    parser = argparse.ArgumentParser(prog="charles-mcp", description="Charles Proxy MCP CLI")
    parser.add_argument("--data-dir", default=None)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_start = sub.add_parser("start", help="Start proxy daemon")
    p_start.add_argument("--host", default="127.0.0.1")
    p_start.add_argument("--port", type=int, default=8888)
    p_start.add_argument("--control-port", type=int, default=8889)

    sub.add_parser("stop", help="Stop proxy daemon")
    sub.add_parser("status", help="Show proxy & session status")

    p_ssl = sub.add_parser("ssl", help="Manage selective SSL proxying")
    p_ssl.add_argument("action", choices=["status", "add", "remove", "mode"])
    p_ssl.add_argument("value", nargs="?")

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

    p_har = sub.add_parser("har-import", help="Import external HAR file into session directory")
    p_har.add_argument("har_path")
    p_har.add_argument("--new-session", action="store_true")

    p_mob = sub.add_parser("mobile", help="Mobile emulator/simulator/device setup")
    p_mob.add_argument("action", choices=["detect", "android_setup", "android_reset", "ios_simulator_setup", "ios_device_setup", "cli_snippets"])
    p_mob.add_argument("--mode", default="adb_reverse")

    p_proto = sub.add_parser("protocols", help="Manage multi-protocol listeners (MQTT, Redis, CoAP, DNS, SOCKS5, TCP/UDP)")
    p_proto.add_argument("action", choices=["status", "add", "remove", "enable_socks5", "disable_socks5", "enable_dns", "disable_dns"])
    p_proto.add_argument("--protocol", default="mqtt")
    p_proto.add_argument("--local-port", type=int, default=None)
    p_proto.add_argument("--target-host", default=None)
    p_proto.add_argument("--target-port", type=int, default=None)
    p_proto.add_argument("--port", type=int, default=None)
    p_proto.add_argument("--id", dest="rule_id", default=None)

    args = parser.parse_args()
    paths = AppPaths(data_dir=Path(args.data_dir).expanduser()) if args.data_dir else AppPaths()
    ctrl = CharlesController(paths)

    if args.cmd == "start":
        _print(ctrl.proxy_control(action="start", host=args.host, port=args.port, control_port=args.control_port))
    elif args.cmd == "stop":
        _print(ctrl.proxy_control(action="stop"))
    elif args.cmd == "status":
        _print(ctrl.proxy_control(action="status"))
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
    elif args.cmd == "har-import":
        _print(ctrl.import_export(action="import_har", path=args.har_path, create_new_session=args.new_session))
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


if __name__ == "__main__":
    main()
