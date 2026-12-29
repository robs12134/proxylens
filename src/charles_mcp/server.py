#!/usr/bin/env python3
"""
MCP Stdio JSON-RPC 2.0 Server for charles-proxy-mcp.

Exposes 29 Charles Proxy & Proxyman equivalent tools over newline-delimited stdin/stdout.
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path
from typing import Any

from . import __version__
from .config import AppPaths
from .controller import CharlesController


SERVER_INFO = {
    "name": "proxylens",
    "version": __version__,
}

SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}

MATCH_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": "URL & request matcher (supports wildcards like '*.example.com' and '/api/*').",
    "properties": {
        "url_pattern": {"type": "string", "description": "Full URL glob pattern, e.g. 'https://example.com/api/*'"},
        "url_regex": {"type": "string", "description": "Regex matched against full URL"},
        "scheme": {"type": "string", "description": "'http', 'https', or '*'"},
        "host": {"type": "string", "description": "Host glob, e.g. 'api.example.com' or '*.example.com'"},
        "port": {"type": "string", "description": "Port or '*'"},
        "path": {"type": "string", "description": "Path glob (e.g. '/v1/users*') or 'regex:^/v[0-9]+/'"},
        "query": {"type": "string", "description": "Query string glob or key=value match"},
        "method": {"type": "string", "description": "HTTP method or comma-separated list, e.g. 'GET,POST'"},
    },
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "proxy_control",
        "description": "Start, stop, restart, inspect status, or configure the local Charles debugging proxy daemon (port, recording on/off, max capture body bytes).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "start", "stop", "restart", "configure"], "default": "status"},
                "host": {"type": "string", "default": "127.0.0.1", "description": "Bind address ('127.0.0.1' default; '0.0.0.0' for LAN mobile testing)."},
                "port": {"type": "integer", "default": 8888, "description": "Proxy listening port."},
                "control_port": {"type": "integer", "default": 8889, "description": "Localhost control API port."},
                "recording": {"type": "boolean", "description": "Enable/disable saving captured flows to disk."},
                "max_body_bytes": {"type": "integer", "description": "Max captured body size in bytes per flow."},
            },
        },
    },
    {
        "name": "ca_certificate",
        "description": "Inspect, regenerate, export Root CA certificates (.pem, .crt, .cer, Android hash, iOS .mobileconfig), get Chrome SPKI SHA-256 hash, or get shell/curl/Node/Python setup snippets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "regenerate", "export", "env_snippets"], "default": "status"},
                "dest_path": {"type": "string", "description": "Destination file path for action='export'."},
                "fmt": {"type": "string", "enum": ["pem", "crt", "der", "cer", "mobileconfig", "android_hash"], "default": "pem"},
            },
        },
    },
    {
        "name": "ssl_proxying",
        "description": "Charles SSL Proxying Settings: enable/disable HTTPS decryption selectively per host/endpoint wildcard (live without proxy restart!), toggle 'selective'/'all'/'off' mode, manage exclude list, upstream insecure tolerance, or mTLS client certs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["status", "set_mode", "add", "remove", "clear", "set_upstream_insecure", "add_client_cert"],
                    "default": "status",
                },
                "mode": {"type": "string", "enum": ["selective", "all", "off"], "description": "selective (default Charles behavior), all, or off."},
                "pattern": {"type": "string", "description": "Host/endpoint pattern like 'example.com:443', '*.api.myapp.com', or 'https://example.com'."},
                "port": {"type": "string", "description": "Optional port filter (default '*')."},
                "list_type": {"type": "string", "enum": ["include", "exclude"], "default": "include"},
                "ssl_insecure_upstream": {"type": "boolean", "description": "Allow self-signed upstream certificates (useful for localhost/staging)."},
                "client_cert_host": {"type": "string"},
                "client_cert_path": {"type": "string"},
            },
        },
    },
    {
        "name": "browser_chrome",
        "description": "Launch, inspect, navigate, evaluate JS, or close an isolated Google Chrome instance pre-configured to route through the proxy and trust its Root CA via SPKI hash.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "launch", "navigate", "close"], "default": "status"},
                "url": {"type": "string", "default": "http://chls.pro/ssl", "description": "URL to open on launch or navigate."},
                "headless": {"type": "boolean", "default": False},
                "cdp_port": {"type": "integer", "default": 9223},
                "proxy_localhost": {"type": "boolean", "default": True, "description": "Also route localhost/127.0.0.1 traffic through proxy."},
                "clean_profile": {"type": "boolean", "default": False},
                "wait_seconds": {"type": "number", "default": 2.0},
                "js_expression": {"type": "string", "description": "Optional JS expression evaluated in page after navigation."},
            },
        },
    },
    {
        "name": "mobile_setup",
        "description": "Detect and configure mobile simulators, emulators, and physical devices: Android Emulator/USB ADB proxy + CA push + network_security_config.xml, iOS Simulator (xcrun simctl keychain), iOS physical device (.mobileconfig + LAN Wi-Fi proxy), and CLI snippets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["detect", "android_setup", "android_reset", "ios_simulator_setup", "ios_device_setup", "cli_snippets"],
                    "default": "detect",
                },
                "serial": {"type": "string", "description": "Optional Android ADB device serial."},
                "android_mode": {"type": "string", "enum": ["adb_reverse", "emulator_loopback", "lan"], "default": "adb_reverse"},
                "ios_udid": {"type": "string", "default": "booted", "description": "iOS Simulator UDID or 'booted'."},
                "lan_ip": {"type": "string", "description": "Override detected LAN IP."},
                "apply": {"type": "boolean", "default": True, "description": "Execute adb/xcrun commands automatically if available."},
                "push_cert": {"type": "boolean", "default": True, "description": "Push Root CA .crt to Android /sdcard/Download/."},
            },
        },
    },
    {
        "name": "network_routing",
        "description": "Manage Charles Reverse Proxies (local port -> remote target), External/Upstream Proxy chaining, and client IP Access Control List (ACL).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "reverse_add", "reverse_remove", "upstream_set", "acl_set"], "default": "status"},
                "local_port": {"type": "integer"},
                "target_url": {"type": "string", "description": "Reverse proxy target, e.g. 'https://api.example.com'."},
                "rule_id": {"type": "string"},
                "upstream_enabled": {"type": "boolean"},
                "upstream_url": {"type": "string", "description": "Upstream proxy URL, e.g. 'http://127.0.0.1:3128'."},
                "acl_enabled": {"type": "boolean"},
                "allowed_ips": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "session_manage",
        "description": "Create, list, switch, clear, or delete filesystem traffic capture sessions (supports custom workspace capture paths) and annotate/tag captured flows.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "new", "switch", "clear", "delete", "annotate"], "default": "list"},
                "name": {"type": "string", "default": "session"},
                "session_id": {"type": "string", "description": "Session ID or absolute session directory path."},
                "custom_dir": {"type": "string", "description": "Optional custom parent directory (e.g. './.charles-mcp/sessions')."},
                "flow_id": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "notes": {"type": "string"},
            },
        },
    },
    {
        "name": "focus_and_filter",
        "description": "Manage Charles Focused Hosts list and Recording Include/Exclude filters to keep sessions clean of noisy domains.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "focus_add", "focus_remove", "focus_clear", "recording_filter_set"], "default": "status"},
                "host": {"type": "string"},
                "include_hosts": {"type": "array", "items": {"type": "string"}},
                "exclude_hosts": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "traffic_sequence",
        "description": "Charles Sequence View: list captured HTTP/HTTPS/CONNECT flows chronologically with rich filtering and pagination.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "url_regex": {"type": "string"},
                "method": {"type": "string"},
                "status": {"type": "integer"},
                "status_min": {"type": "integer"},
                "status_max": {"type": "integer"},
                "mime": {"type": "string"},
                "ssl_only": {"type": "boolean"},
                "modified_only": {"type": "boolean", "default": False},
                "focused_only": {"type": "boolean", "default": False},
                "min_duration_ms": {"type": "number"},
                "limit": {"type": "integer", "default": 50},
                "offset": {"type": "integer", "default": 0},
                "reverse": {"type": "boolean", "default": True, "description": "Newest first when true."},
            },
        },
    },
    {
        "name": "traffic_structure",
        "description": "Charles Structure View: browse captured traffic grouped hierarchically by origin -> path with counts, error rates, bytes, and p95 latency.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "focused_only": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "traffic_inspect",
        "description": "Inspect a single captured flow (timings, TLS info, headers, applied rules, file paths on disk, response schema, line-ranged body preview) or get session Summary statistics.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "flow_id": {"type": "string", "description": "Flow ID or sequence number (omit or set summary_only=true for session summary stats)."},
                "summary_only": {"type": "boolean", "default": False},
                "include_headers": {"type": "boolean", "default": True},
                "include_schema": {"type": "boolean", "default": True},
                "body_target": {"type": "string", "enum": ["response", "request"], "default": "response"},
                "body_start_line": {"type": "integer", "default": 1},
                "body_max_lines": {"type": "integer", "default": 80},
            },
        },
    },
    {
        "name": "traffic_grep",
        "description": "Fast regex or literal grep across decompressed, pretty-printed request/response bodies, headers, and WebSocket frames in the session directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Regex or literal search pattern."},
                "regex": {"type": "boolean", "default": True},
                "case_sensitive": {"type": "boolean", "default": False},
                "scope": {"type": "string", "enum": ["all", "headers", "request", "response", "response_body", "request_body", "ws"], "default": "all"},
                "host": {"type": "string"},
                "context_lines": {"type": "integer", "default": 2},
                "max_matches": {"type": "integer", "default": 50},
            },
            "required": ["pattern"],
        },
    },
    {
        "name": "traffic_diff",
        "description": "Compare two captured flows side-by-side: URL/status, request headers, response headers, and structural dictionary/text body diff.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "flow_a": {"type": "string"},
                "flow_b": {"type": "string"},
            },
            "required": ["flow_a", "flow_b"],
        },
    },
    {
        "name": "traffic_stream_frames",
        "description": "Inspect captured WebSocket frames or Server-Sent Events (SSE) chunks for a streaming flow.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "flow_id": {"type": "string"},
                "kind": {"type": "string", "enum": ["auto", "ws", "sse"], "default": "auto"},
                "offset": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 50},
            },
            "required": ["flow_id"],
        },
    },
    {
        "name": "traffic_to_dict",
        "description": "Convert a captured request/response (JSON, NDJSON, GraphQL, SSE, form, multipart, XML, HTML, JWT/headers) into a clean Python/JSON dictionary, flattened key-map, or compact type schema.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "flow_id": {"type": "string"},
                "target": {"type": "string", "enum": ["response", "request", "full"], "default": "response"},
                "flatten": {"type": "boolean", "default": False, "description": "Flatten nested dicts/lists into dot/bracket paths."},
                "schema_only": {"type": "boolean", "default": False, "description": "Return only compact key-path/type schema (great for huge payloads)."},
                "save_to_file": {"type": "string", "description": "Optional path to write the resulting dictionary JSON."},
            },
            "required": ["flow_id"],
        },
    },
    {
        "name": "traffic_query_dict",
        "description": "Query large captured response/request dictionaries using dot-paths, slices, wildcards, and recursive key search (e.g. 'data.users[0:5].email' or '**.token').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "flow_id": {"type": "string"},
                "query": {"type": "string", "description": "Dot/bracket query path, e.g. 'data.items[0:3].id' or '**.title'."},
                "target": {"type": "string", "enum": ["response", "request", "headers", "request_headers"], "default": "response"},
            },
            "required": ["flow_id", "query"],
        },
    },
    {
        "name": "traffic_transform_script",
        "description": "Run a custom Python conversion/extraction script (`def transform(flow)` or `def transform_all(flows)`) over one or multiple captured flows and optionally save output to transforms/.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "script_code": {"type": "string", "description": "Inline Python code defining `transform(flow)` or `transform_all(flows)` or an expression."},
                "script_path": {"type": "string", "description": "Path to a Python script file."},
                "flow_ids": {"type": "array", "items": {"type": "string"}},
                "host": {"type": "string"},
                "url_regex": {"type": "string"},
                "output_filename": {"type": "string", "description": "Save output JSON under session's transforms/<output_filename>."},
                "limit": {"type": "integer", "default": 100},
            },
        },
    },
    {
        "name": "map_local",
        "description": "Charles Map Local: mock matching URLs with a local file, local directory tree, or inline JSON/HTML/text payload (with custom status code, CORS headers, and optional latency).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "add", "update", "remove", "toggle", "clear"], "default": "list"},
                "rule_id": {"type": "string"},
                "name": {"type": "string"},
                "match": MATCH_SCHEMA,
                "local_file": {"type": "string"},
                "local_dir": {"type": "string"},
                "strip_path_prefix": {"type": "string"},
                "inline_body": {"description": "Inline JSON object/array or HTML/text string to return."},
                "status_code": {"type": "integer", "default": 200},
                "content_type": {"type": "string"},
                "headers": {"type": "object"},
                "cors": {"type": "boolean", "default": True},
                "delay_ms": {"type": "integer", "default": 0},
                "enabled": {"type": "boolean"},
            },
        },
    },
    {
        "name": "map_remote",
        "description": "Charles Map Remote: redirect matching requests to another scheme/host/port/path (e.g. prod API -> http://127.0.0.1:3000).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "add", "remove", "toggle", "clear"], "default": "list"},
                "rule_id": {"type": "string"},
                "name": {"type": "string"},
                "match": MATCH_SCHEMA,
                "target": {
                    "type": "object",
                    "properties": {
                        "scheme": {"type": "string"},
                        "host": {"type": "string"},
                        "port": {"type": "integer"},
                        "path": {"type": "string"},
                        "path_prefix_match": {"type": "string"},
                        "path_prefix_replace": {"type": "string"},
                        "rewrite_host_header": {"type": "boolean", "default": True},
                    },
                },
                "enabled": {"type": "boolean"},
            },
        },
    },
    {
        "name": "rewrite_rules",
        "description": "Charles Rewrite Tool: modify request/response headers, URL, query params, HTTP status code, or string/regex body replacements live at runtime.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "add", "remove", "toggle", "clear"], "default": "list"},
                "rule_id": {"type": "string"},
                "name": {"type": "string"},
                "match": MATCH_SCHEMA,
                "actions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "phase": {"type": "string", "enum": ["request", "response", "both"]},
                            "type": {
                                "type": "string",
                                "enum": [
                                    "add_header",
                                    "modify_header",
                                    "remove_header",
                                    "modify_url",
                                    "add_query_param",
                                    "modify_query_param",
                                    "remove_query_param",
                                    "modify_status",
                                    "replace_body",
                                ],
                            },
                            "name": {"type": "string"},
                            "value": {"type": "string"},
                            "match": {"type": "string"},
                            "match_value": {"type": "string"},
                            "replace": {"type": "string"},
                            "regex": {"type": "boolean"},
                            "status_code": {"type": "integer"},
                            "reason": {"type": "string"},
                        },
                        "required": ["type"],
                    },
                },
                "enabled": {"type": "boolean"},
            },
        },
    },
    {
        "name": "breakpoints",
        "description": "Charles Breakpoints: pause matching live in-flight requests or responses, list pending paused flows, and resume with edited headers/status/body or abort.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "pending", "add", "remove", "clear", "resolve", "resolve_all"], "default": "list"},
                "rule_id": {"type": "string"},
                "match": MATCH_SCHEMA,
                "phase": {"type": "string", "enum": ["request", "response", "both"], "default": "both"},
                "timeout_seconds": {"type": "number", "default": 30.0},
                "timeout_action": {"type": "string", "enum": ["resume", "abort"], "default": "resume"},
                "flow_id": {"type": "string", "description": "Pending breakpoint flow_id for action='resolve'."},
                "resolution": {"type": "string", "enum": ["resume", "abort", "respond"], "default": "resume"},
                "modified_method": {"type": "string"},
                "modified_url": {"type": "string"},
                "modified_headers": {"type": "object"},
                "modified_status": {"type": "integer"},
                "modified_body": {},
                "enabled": {"type": "boolean"},
            },
        },
    },
    {
        "name": "script_hooks",
        "description": "Proxyman/Charles Scripting Tool: attach live Python hooks (`on_request(flow)` / `on_response(flow)`) to matching URLs for dynamic/stateful mocking.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "add", "remove", "toggle", "clear"], "default": "list"},
                "rule_id": {"type": "string"},
                "name": {"type": "string"},
                "match": MATCH_SCHEMA,
                "code": {"type": "string"},
                "script_path": {"type": "string"},
                "enabled": {"type": "boolean"},
            },
        },
    },
    {
        "name": "network_throttle",
        "description": "Charles Network Throttling: simulate 3G/4G/56k/ADSL/lossy Wi-Fi/offline or custom upload/download kbps, latency, jitter, and fault injection — globally or only for selected hosts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "presets", "set", "disable"], "default": "status"},
                "enabled": {"type": "boolean"},
                "preset": {"type": "string", "description": "One of: 56k_modem, 256k_isdn, 512k_adsl, 2m_adsl, 8m_adsl, 3g_slow, 3g, 4g_lte, wifi_good, wifi_lossy, offline."},
                "download_kbps": {"type": "number"},
                "upload_kbps": {"type": "number"},
                "latency_ms": {"type": "integer"},
                "jitter_ms": {"type": "integer"},
                "error_rate_percent": {"type": "number"},
                "only_selected_hosts": {"type": "boolean"},
                "selected_hosts": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "block_allow_list",
        "description": "Charles Block List & Allow List: block matching URLs/domains (drop connection, 403, or 404) or restrict traffic to an explicit allow list.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "block_add", "block_remove", "block_clear", "allow_set"], "default": "list"},
                "rule_id": {"type": "string"},
                "match": MATCH_SCHEMA,
                "block_action": {"type": "string", "enum": ["drop", "403", "404"], "default": "403"},
                "allow_enabled": {"type": "boolean"},
                "allow_hosts": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "dns_spoof",
        "description": "Charles DNS Spoofing: map hostnames to custom IPs/ports inside the proxy without editing /etc/hosts or needing root.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "add", "remove", "clear"], "default": "list"},
                "rule_id": {"type": "string"},
                "host": {"type": "string", "description": "Host or wildcard, e.g. 'app.example.com'."},
                "target_ip": {"type": "string", "description": "Target IP, e.g. '127.0.0.1'."},
                "target_port": {"type": "integer"},
            },
        },
    },
    {
        "name": "cache_and_cookies",
        "description": "Charles No Caching & Block Cookies tools: disable HTTP caching and/or strip Cookie & Set-Cookie headers globally or for selected hosts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "set"], "default": "status"},
                "no_caching_enabled": {"type": "boolean"},
                "no_caching_hosts": {"type": "array", "items": {"type": "string"}},
                "block_cookies_enabled": {"type": "boolean"},
                "block_request_cookies": {"type": "boolean"},
                "block_response_set_cookie": {"type": "boolean"},
                "block_cookies_hosts": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "mirror_tool",
        "description": "Charles Mirror Tool: automatically save live responses from matching hosts into a local URL-mirrored folder hierarchy ready for offline inspection or Map Local.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "set"], "default": "status"},
                "enabled": {"type": "boolean"},
                "save_dir": {"type": "string"},
                "hosts": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "request_compose_repeat",
        "description": "Charles Compose, Repeat, and Repeat Advanced: craft a new request, edit & replay a captured flow, or run concurrent burst load tests with p50/p95/p99 latency stats.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "flow_id": {"type": "string", "description": "Optional captured flow ID to clone/repeat."},
                "method": {"type": "string"},
                "url": {"type": "string"},
                "headers": {"type": "object"},
                "query_params": {"type": "object"},
                "body": {},
                "via_proxy": {"type": "boolean", "default": True},
                "iterations": {"type": "integer", "default": 1},
                "concurrency": {"type": "integer", "default": 1},
                "delay_ms": {"type": "integer", "default": 0},
                "timeout": {"type": "number", "default": 30.0},
            },
        },
    },
    {
        "name": "import_export",
        "description": "Export/Import HAR 1.2 (turns any .har into a grep/dict session directory), export/parse cURL, generate Python/JS code snippets, and export/import/reset full Rule Profiles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["export_har", "import_har", "export_openapi", "export_curl", "parse_curl", "export_code", "export_rules", "import_rules", "reset_rules"],
                },
                "path": {"type": "string"},
                "flow_id": {"type": "string"},
                "flow_ids": {"type": "array", "items": {"type": "string"}},
                "host": {"type": "string"},
                "curl_command": {"type": "string"},
                "language": {"type": "string", "enum": ["python", "javascript"], "default": "python"},
                "create_new_session": {"type": "boolean", "default": False},
                "replace_rules": {"type": "boolean", "default": True},
            },
            "required": ["action"],
        },
    },
    {
        "name": "protocol_listeners",
        "description": "Manage multi-protocol proxy listeners alongside HTTP/HTTPS: enable/disable SOCKS5 proxy, DNS Proxy (with live DNS spoofing), and reverse TCP/TLS/UDP listeners for MQTT/MQTTS, Redis (RESP), CoAP, STOMP, or custom binary protocols.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["status", "add", "remove", "enable_socks5", "disable_socks5", "enable_dns", "disable_dns"],
                    "default": "status",
                },
                "rule_id": {"type": "string"},
                "name": {"type": "string"},
                "protocol": {"type": "string", "enum": ["mqtt", "mqtts", "redis", "coap", "stomp", "tcp", "tls", "udp"], "default": "mqtt"},
                "local_port": {"type": "integer", "description": "Local listen port for the service listener (e.g. 18830 for MQTT)."},
                "target_host": {"type": "string", "description": "Upstream broker/server host (e.g. '127.0.0.1' or 'broker.hivemq.com')."},
                "target_port": {"type": "integer", "description": "Upstream broker/server port (e.g. 1883, 8883, 6379, 5683)."},
                "tls": {"type": "boolean", "default": False},
                "port": {"type": "integer", "description": "Port for SOCKS5 (default 1080) or DNS Proxy (default 5353)."},
            },
        },
    },
    {
        "name": "protocol_rules",
        "description": "Live interception rules for non-HTTP protocols: rewrite or drop MQTT PUBLISH messages by topic wildcard (+/#), mutate/drop Socket.IO/WebSocket/STOMP/GraphQL-WS frames, or inject latency into TCP/UDP/MQTT/Redis/CoAP streams.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "add", "remove", "toggle", "clear"], "default": "list"},
                "rule_id": {"type": "string"},
                "name": {"type": "string"},
                "protocol": {"type": "string", "default": "*", "description": "'mqtt', 'mqtt-ws', 'socket.io', 'ws', 'graphql-ws', 'stomp', 'redis', 'coap', 'tcp', 'udp', or '*'."},
                "direction": {"type": "string", "enum": ["both", "client->server", "server->client"], "default": "both"},
                "topic": {"type": "string", "description": "MQTT topic wildcard filter, e.g. 'sensors/+/temperature' or 'chat/#'."},
                "event": {"type": "string", "description": "Socket.IO event name, GraphQL-WS message_type, or STOMP command."},
                "match_text": {"type": "string"},
                "replace_text": {"type": "string"},
                "replace_payload": {"description": "Full replacement JSON object or string payload."},
                "regex": {"type": "boolean", "default": False},
                "rule_action": {"type": "string", "enum": ["rewrite", "drop", "delay"], "default": "rewrite"},
                "delay_ms": {"type": "integer", "default": 0},
                "enabled": {"type": "boolean"},
            },
        },
    },
    {
        "name": "protocol_inspect_replay",
        "description": "Inspect or grep decoded multi-protocol frames (MQTT, Socket.IO, GraphQL-WS, SignalR, STOMP, Redis, CoAP, TCP, UDP) and inject/replay live MQTT PUBLISH packets, TCP/UDP probes, or DNS queries through ProxyLens.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list_frames", "grep_frames", "mqtt_publish", "tcp_send", "udp_send", "dns_query"],
                    "default": "list_frames",
                },
                "flow_id": {"type": "string"},
                "protocol": {"type": "string"},
                "topic": {"type": "string", "description": "MQTT topic filter (list/grep) or publish topic (mqtt_publish)."},
                "event": {"type": "string"},
                "direction": {"type": "string", "enum": ["client->server", "server->client"]},
                "pattern": {"type": "string"},
                "host": {"type": "string", "default": "127.0.0.1"},
                "port": {"type": "integer"},
                "payload": {},
                "qos": {"type": "integer", "default": 0},
                "retain": {"type": "boolean", "default": False},
                "client_id": {"type": "string", "default": "proxylens-publisher"},
                "qname": {"type": "string", "description": "Domain name for action='dns_query'."},
                "qtype": {"type": "string", "default": "A"},
                "coap_path": {"type": "string", "description": "URI path for CoAP UDP probe, e.g. '/sensors/temp'."},
                "timeout": {"type": "number", "default": 5.0},
                "limit": {"type": "integer", "default": 50},
            },
        },
    },
    {
        "name": "redaction",
        "description": "Configure automatic secret & token redaction for persisted captures, headers, cookies, query params, and JSON schemas (enabled by default; preserves key paths, types & byte lengths while hiding raw secrets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["status", "enable", "disable", "configure", "add", "reset"],
                    "default": "status",
                },
                "enabled": {"type": "boolean"},
                "mask_headers": {"type": "array", "items": {"type": "string"}},
                "mask_key_patterns": {"type": "array", "items": {"type": "string"}},
                "mask_query_params": {"type": "array", "items": {"type": "string"}},
                "add_headers": {"type": "array", "items": {"type": "string"}},
                "add_key_patterns": {"type": "array", "items": {"type": "string"}},
                "add_query_params": {"type": "array", "items": {"type": "string"}},
                "mask_value_patterns": {"type": "boolean"},
                "redact_raw_files": {"type": "boolean"},
                "preserve_jwt_claims": {"type": "boolean"},
            },
        },
    },
]


def _dispatch_tool(controller: CharlesController, name: str, args: dict[str, Any]) -> Any:
    if not hasattr(controller, name) or name.startswith("_"):
        raise ValueError(f"Unknown tool: {name}")
    fn = getattr(controller, name)
    return fn(**args)


def _send(msg: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg, ensure_ascii=False, default=str) + "\n")
    sys.stdout.flush()


def handle_message(controller: CharlesController, msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "initialize":
        req_ver = params.get("protocolVersion", "2024-11-05")
        ver = req_ver if req_ver in SUPPORTED_PROTOCOL_VERSIONS else "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": ver,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments") or {}
        try:
            result = _dispatch_tool(controller, tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(result, indent=2, ensure_ascii=False, default=str),
                        }
                    ],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {"error": str(exc), "tool": tool_name, "traceback": traceback.format_exc()[-1000:]},
                                indent=2,
                            ),
                        }
                    ],
                    "isError": True,
                },
            }

    if msg_id is not None:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description="charles-proxy-mcp MCP stdio server")
    parser.add_argument("--data-dir", default=None, help="Override data directory")
    parser.add_argument("--cache-dir", default=None, help="Override cache directory")
    args = parser.parse_args()

    paths = AppPaths(
        data_dir=Path(args.data_dir).expanduser() if args.data_dir else AppPaths().data_dir,
        cache_dir=Path(args.cache_dir).expanduser() if args.cache_dir else AppPaths().cache_dir,
    )
    controller = CharlesController(paths)

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}})
            continue
        resp = handle_message(controller, msg)
        if resp is not None:
            _send(resp)


if __name__ == "__main__":
    main()
