---
name: proxylens
description: >-
  ProxyLens HTTP/HTTPS/HTTP2/WebSocket debugging proxy MCP workflow for inspecting,
  grepping, converting responses to dictionaries, mocking, rewriting, throttling,
  and replaying traffic across Google Chrome, CLI apps, Android Emulators/Devices,
  and iOS Simulators/Devices.
---

# ProxyLens — Agent Debugging Protocol

**ProxyLens** is an AI-native local debugging proxy with full Charles Proxy & Proxyman parity, a live Web Inspector (`http://127.0.0.1:8889/`), and a filesystem-first session store built for inspecting arbitrarily large payloads without overflowing context windows.

---

## 1. Standard Setup Workflow (Chrome / Web Debugging)

1. **Start Proxy:** `proxy_control(action="start", port=8888)` (Live Web Inspector at `http://127.0.0.1:8889/`)
2. **Start a Clean Session:** `session_manage(action="new", name="my-debug-run")`
3. **Configure Selective SSL Proxying:**
   - Default mode is `selective`: non-listed HTTPS domains pass through cleanly as encrypted `CONNECT` tunnels.
   - Enable HTTPS decryption for specific endpoints live (auto-flushes stale passthrough sockets with zero restart):
     `ssl_proxying(action="add", pattern="api.example.com:443")` or `pattern="*.example.com"`
   - Or decrypt everything except excluded hosts: `ssl_proxying(action="set_mode", mode="all")`
4. **Launch Isolated Proxied Chrome:**
   `browser_chrome(action="launch", url="http://proxylens.local/ssl")`
   - Automatically configures `--proxy-server`, `--ignore-certificate-errors-spki-list=<CA_SPKI>`, `--disable-quic`, and an isolated `--user-data-dir`.

---

## 2. Inspecting Large Captures Without Context Overflow

Every captured flow is written to `<session_dir>/flows/<seq>_<METHOD>_<host>_<path>/`:
- `response_body.txt` — Decompressed (`gzip`/`br`/`zstd`) & multi-line pretty-printed (grep-ready!)
- `response_dict.json` — Normalized dictionary (JSON, NDJSON, GraphQL, SSE, Form, Multipart, XML, HTML)
- `response_schema.json` — Compact key-path/type/array-length map (inspect first on multi-MB payloads!)
- `by_host/<domain>/` — Structure View symlinks on disk

Workflow: `traffic_structure()` -> `traffic_grep(pattern="...")` -> `traffic_to_dict(flow_id=..., schema_only=True)` -> `traffic_query_dict(flow_id=..., query="data.items[0:5].id")` or `traffic_transform_script(...)`.

---

## 3. Live Mocking, Rewrites, Breakpoints & Throttling

All rules update live with zero proxy restarts:
- **Map Local:** `map_local(action="add", match={"host": "api.example.com", "path": "/v1/user"}, inline_body={...}, status_code=200)`
- **Map Remote:** `map_remote(action="add", match={"host": "api.prod.com"}, target={"scheme": "http", "host": "127.0.0.1", "port": 3000})`
- **Rewrite:** `rewrite_rules(action="add", match={...}, actions=[{"phase": "response", "type": "replace_body", ...}])`
- **Breakpoints:** `breakpoints(action="add", ...)` -> `breakpoints(action="pending")` -> `breakpoints(action="resolve", flow_id=..., resolution="resume", modified_body=...)`
- **Throttling:** `network_throttle(action="set", preset="3g", only_selected_hosts=True, selected_hosts=["api.example.com"])`
- **Other Tools:** `script_hooks`, `block_allow_list`, `dns_spoof`, `cache_and_cookies`, `mirror_tool`, `network_routing`, `request_compose_repeat`, `import_export`.

---

## 4. Mobile Simulator, Emulator & Physical Device Setup

- **Detect environment:** `mobile_setup(action="detect")`
- **Android Emulator / ADB:** `mobile_setup(action="android_setup", android_mode="adb_reverse")` (`adb reverse`, global `http_proxy`, pushes `.crt`, outputs `network_security_config.xml`). Reset via `mobile_setup(action="android_reset")`.
- **iOS Simulator (macOS):** `mobile_setup(action="ios_simulator_setup")` (`xcrun simctl keychain booted add-root-cert`).
- **iOS Physical Device:** `mobile_setup(action="ios_device_setup")` (serves `.mobileconfig` at `http://proxylens.local/ssl/ios.mobileconfig` / `http://chls.pro/ssl/ios.mobileconfig`).
- **CLI / SDK Env Snippets:** `mobile_setup(action="cli_snippets")`.

---

## 5. Multi-Protocol Debugging (MQTT, gRPC, Socket.IO, DNS, CoAP, Redis, SOCKS5)

- **Listeners (`protocol_listeners`):**
  - MQTT / MQTTS: `protocol_listeners(action="add", protocol="mqtt", local_port=18830, target_host="127.0.0.1", target_port=1883)` (or `protocol="mqtts"` for TLS)
  - Redis / CoAP / Custom TCP/UDP: `protocol="redis" | "coap" | "stomp" | "tcp" | "tls" | "udp"`
  - DNS Proxy (honors live `dns_spoof`): `protocol_listeners(action="enable_dns", port=5353)`
  - SOCKS5 Proxy: `protocol_listeners(action="enable_socks5", port=1080)`
- **Live Protocol Rules (`protocol_rules`):**
  - Rewrite or drop MQTT `PUBLISH` by topic wildcard (`sensors/+/temp`, `chat/#`), or mutate/drop Socket.IO/WS/STOMP/GraphQL-WS/TCP/UDP frames in-flight.
- **Inspect & Replay (`protocol_inspect_replay`):**
  - Query decoded frames (`list_frames`, `grep_frames` with `protocol`, `topic`, `event`) or inject live `mqtt_publish`, `tcp_send`, `udp_send` (CoAP), or `dns_query`.
- **Automatic Decoders (Zero Config):** gRPC / gRPC-Web Protobuf wire decoding, Socket.IO, SignalR, GraphQL-WS, STOMP, MQTT-over-WS, and JSON-RPC 2.0 / MCP are decoded automatically on captured HTTP/WS flows.
