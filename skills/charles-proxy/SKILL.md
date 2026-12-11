---
name: charles-proxy
description: >-
  Full Charles Proxy & Proxyman equivalent MCP debugging workflow for inspecting,
  grepping, mocking, rewriting, throttling, and replaying HTTP/HTTPS/WebSocket traffic
  across Google Chrome, CLI apps, Android Emulators/Devices, and iOS Simulators/Devices.
---

# Charles Proxy MCP — Agent Debugging Protocol

`charles-proxy` provides a local HTTP/HTTPS/HTTP2/WebSocket debugging proxy with full **Charles Proxy + Proxyman** parity and a **filesystem-first session store** so you can handle multi-megabyte responses cleanly without blowing up context.

---

## 1. Standard Setup Workflow (Chrome / Web Debugging)

1. **Start Proxy:**
   `proxy_control(action="start", port=8888)`
2. **Start a Clean Session (optional workspace dir):**
   `session_manage(action="new", name="my-debug-run")`
3. **Configure Selective SSL Proxying (Charles behavior):**
   - By default `ssl_proxying` runs in `selective` mode: non-listed HTTPS domains pass through as safe encrypted `CONNECT` tunnels.
   - Enable decryption for specific endpoints live (no restart needed):
     `ssl_proxying(action="add", pattern="api.example.com:443")` or `pattern="*.example.com"`
   - Or decrypt everything except pinned hosts:
     `ssl_proxying(action="set_mode", mode="all")`
4. **Launch Isolated Proxied Chrome:**
   `browser_chrome(action="launch", url="http://chls.pro/ssl")`
   - Automatically passes `--proxy-server`, `--ignore-certificate-errors-spki-list=<CA_SPKI>`, `--disable-quic`, and an isolated `--user-data-dir`.
   - Navigate & inspect rendered DOM via `browser_chrome(action="navigate", url="https://...")`.

---

## 2. Inspecting Large Captures Without Context Overflow

Every captured flow is persisted on disk under `<session_dir>/flows/<seq>_<METHOD>_<host>_<path>/`:
- `response_body.txt` — **Decompressed & multi-line pretty-printed** (ideal for `traffic_grep` or shell `grep`/`rg`)
- `response_dict.json` — Parsed Python/JSON dictionary (supports JSON, NDJSON, GraphQL, SSE, Form, Multipart, XML, HTML)
- `response_schema.json` — Compact key-path/type/array-length map (read this first on multi-MB responses!)
- `by_host/<domain>/` — Charles Structure View symlinks on disk

**Best workflow for huge responses:**
1. Browse with `traffic_structure()` or `traffic_sequence(host="...")`.
2. Search across all bodies/headers with `traffic_grep(pattern="...", scope="response_body")`.
3. Inspect shape with `traffic_to_dict(flow_id="...", schema_only=True)`.
4. Extract exact fields with `traffic_query_dict(flow_id="...", query="data.items[0:5].id")` or aggregate across flows with `traffic_transform_script(script_code="def transform(f): ...")`.

---

## 3. Runtime Mocking, Rewrites, Breakpoints & Throttling

All rules take effect **instantly without restarting the proxy**:
- **Map Local:** `map_local(action="add", match={"host": "api.example.com", "path": "/v1/user"}, inline_body={"id": 1, "role": "admin"}, status_code=200)` (or `local_file` / `local_dir`).
- **Map Remote:** `map_remote(action="add", match={"host": "api.prod.com"}, target={"scheme": "http", "host": "127.0.0.1", "port": 3000})`.
- **Rewrite:** `rewrite_rules(action="add", match={"host": "example.com"}, actions=[{"phase": "response", "type": "add_header", "name": "X-Debug", "value": "1"}, {"phase": "response", "type": "replace_body", "match": "Old", "replace": "New"}])`.
- **Breakpoints:** `breakpoints(action="add", match={"path": "/checkout"}, phase="request", timeout_seconds=30)` -> inspect via `breakpoints(action="pending")` -> mutate & release via `breakpoints(action="resolve", flow_id="...", resolution="resume", modified_body=...)`.
- **Throttling:** `network_throttle(action="set", preset="3g", only_selected_hosts=True, selected_hosts=["api.example.com"])`.
- **Other Charles Tools:** `script_hooks`, `block_allow_list`, `dns_spoof`, `cache_and_cookies`, `mirror_tool`, `network_routing` (Reverse Proxy / Upstream / ACL), `request_compose_repeat` (Compose / Repeat / Load test), `import_export` (HAR 1.2 / cURL / Code / Rule Profiles).

---

## 4. Mobile Simulator, Emulator & Physical Device Setup

Use `mobile_setup`:
- **Detect environment & connected devices:** `mobile_setup(action="detect")`
- **Android Emulator / USB Device:** `mobile_setup(action="android_setup", android_mode="adb_reverse")` (runs `adb reverse`, sets global `http_proxy`, pushes `.crt`, returns `network_security_config.xml`). Clean up with `mobile_setup(action="android_reset")`.
- **iOS Simulator (macOS):** `mobile_setup(action="ios_simulator_setup")` (installs CA via `xcrun simctl keychain booted add-root-cert`).
- **iOS Physical Device (LAN):** `mobile_setup(action="ios_device_setup")` (generates `.mobileconfig` served at `http://chls.pro/ssl/ios.mobileconfig` + LAN Wi-Fi proxy instructions).
- **CLI / SDK Env Vars:** `mobile_setup(action="cli_snippets")` (`HTTP_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `curl`).
