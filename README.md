<p align="center">
  <img src="assets/banner.jpg" alt="ProxyLens — AI-Native HTTP/HTTPS/WebSocket Debugging Proxy for MCP" width="100%" />
</p>

<p align="center">
  <strong>Enterprise-grade HTTP/HTTPS/HTTP2/WebSocket debugging proxy for AI agents and engineering teams — with full Charles Proxy &amp; Proxyman parity, live Web Inspector, filesystem-first grep/dict capture, and automated Chrome &amp; mobile QA setup.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/Protocol-MCP%20Stdio%20(29%20Tools)-6366f1?style=flat-square" alt="MCP Stdio 29 Tools" />
  <img src="https://img.shields.io/badge/Transport-HTTP%2F2%20%7C%20TLS%201.3%20%7C%20WS%20%7C%20SSE-0891b2?style=flat-square" alt="HTTP/2 TLS 1.3 WebSockets SSE" />
  <img src="https://img.shields.io/badge/Clients-Chrome%20%7C%20Android%20%7C%20iOS-10b981?style=flat-square" alt="Chrome Android iOS" />
  <img src="https://img.shields.io/badge/UI-Live%20Web%20Inspector-a855f7?style=flat-square" alt="Live Web Inspector" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square" alt="MIT License" /></a>
</p>

---

## Why ProxyLens?

Modern engineering teams and AI coding agents need to inspect encrypted APIs, mock production endpoints, inject headers, simulate poor mobile networks, and query multi-megabyte payloads without clicking through desktop GUIs or overflowing LLM context windows.

**ProxyLens** bridges that gap by combining a production-grade `mitmproxy` HTTP/2 + TLS 1.3 engine, a **29-tool MCP control plane**, a **live dark-mode Web Inspector**, and a **grep- & dictionary-ready filesystem capture store**:

| Capability | Browser DevTools | Charles / Proxyman GUI | Raw `mitmproxy` | **ProxyLens** |
| :--- | :---: | :---: | :---: | :---: |
| Native MCP tools for AI agents (29 tools) | — | — | — | **Built-in** |
| Selective SSL Proxying + auto-flush stale sockets | — | Manual flush | Scripted | **Live (Zero Restart)** |
| Map Local / Map Remote / Rewrite / Breakpoints | Limited | GUI only | Custom scripts | **Live Hot-Reload** |
| Filesystem capture (`flows/`, `by_host/`, pretty `grep`) | — | Binary `.chls` | Binary dump | **Grep & `jq` Native** |
| Auto Response-to-Dict + Compact Schema (multi-MB safe) | — | — | — | **JSON / GraphQL / SSE / HTML / JWT** |
| Built-in Live Web Inspector UI (`:8889`) | Tab only | Desktop app | Web UI | **Zero-Setup Embedded UI** |
| Isolated Chrome + Android ADB + iOS `.mobileconfig` | Desktop only | Partial | Manual | **Automated Setup Tools** |
| Loopback-first security & ACL enforcement | — | Partial | Manual | **Default-Safe** |

---

## Product Showcase

### Live Web Inspector — Real-Time Traffic, Selective SSL, Map Local & Throttling

Every running ProxyLens daemon serves an embedded real-time inspector at `http://127.0.0.1:8889/` alongside the MCP server — showing Structure View (`By Host`), live pipeline badges (`TLS`, `PASSTHROUGH`, `MAP LOCAL`, `REWRITE`, `THROTTLE`), and parsed response payloads:

<p align="center">
  <img src="assets/screenshot-inspector.png" alt="ProxyLens Live Web Inspector Dashboard showing live HTTPS capture, Map Local mock, Rewrite, and 3G Throttling" width="100%" />
</p>

### Compact Schema & Normalized Dictionary View (Built for Multi-MB APIs)

Instead of flooding an agent's context with 15 MB minified JSON bundles, ProxyLens automatically decompresses (`gzip`/`br`/`zstd`), pretty-prints `response_body.txt`, normalizes structured payloads into `response_dict.json`, and generates a compact `response_schema.json` for instant inspection and dot-path queries (`data.items[0:5].id`, `**.token`):

<p align="center">
  <img src="assets/screenshot-schema.png" alt="ProxyLens Schema and Dictionary View for inspecting large JSON payloads" width="100%" />
</p>

### Root CA & Multi-Platform Onboarding Portal (`http://proxylens.local/ssl` · `http://chls.pro/ssl`)

Route any browser, Android emulator, or physical iOS device through ProxyLens and open `http://proxylens.local/ssl` (or `http://chls.pro/ssl`) to download `.mobileconfig`, `.crt`, `.pem`, or `.cer` certificates and view the Chrome SPKI SHA-256 pin:

<p align="center">
  <img src="assets/screenshot-ssl-portal.png" alt="ProxyLens Root CA and Multi-Platform Device Onboarding Portal" width="100%" />
</p>

---

## Architecture

<p align="center">
  <img src="assets/architecture.jpg" alt="ProxyLens Architecture Diagram" width="100%" />
</p>

### Filesystem-First Session Layout (Built for `grep`, `rg`, `jq`, and Python Scripts)

```text
~/.local/share/proxylens/
├── ca/                                  # Local Root CA (.pem, .crt, .cer, .mobileconfig)
├── rules.json                           # Live hot-reloaded SSL, Mock, Rewrite & Throttle rules
└── sessions/
    ├── current -> 20261211-180000_production-checkout-debug/
    └── 20261211-180000_production-checkout-debug/
        ├── session.json                 # Session metadata & counters
        ├── index.jsonl                  # Fast 1-line-per-flow index
        ├── by_host/                     # Structure View symlinks grouped by domain
        │   └── httpbin.org/
        │       └── 000016_GET_json -> ../../flows/000016_GET_httpbin.org_json
        ├── mocks/                       # Managed inline Map Local payloads
        ├── mirror/                      # Mirror Tool captured static site trees
        ├── transforms/                  # Outputs of custom Python transform scripts
        └── flows/                       # Sequence View (chronological)
            └── 000016_GET_httpbin.org_json/
                ├── meta.json            # Timings, TLS/ALPN, status, applied rules, tags/notes
                ├── request_raw.http     # Grep-friendly raw HTTP request headers
                ├── request_headers.json # Normalized headers + cookies + query_params + JWT claims
                ├── request_body.bin/.txt
                ├── request_dict.json    # Structured request dictionary
                ├── response_raw.http    # Grep-friendly raw HTTP response headers
                ├── response_headers.json
                ├── response_body.bin    # Exact decompressed bytes (gzip/br/zstd decoded)
                ├── response_body.txt    # Multi-line pretty-printed body (ideal for grep -n!)
                ├── response_dict.json   # Normalized dictionary (JSON/GraphQL/SSE/Form/XML/HTML)
                ├── response_schema.json # Compact key-path/type/array-length map
                ├── websocket_frames.jsonl
                └── sse_events.jsonl
```

---

## Quickstart

### 1. Clone & Install (Python 3.12+ via `uv`)

```bash
git clone https://github.com/robs12134/proxylens.git
cd proxylens
uv sync --python 3.12 --extra dev

# Register the MCP server & agent skill in one command
python3 install.py
```

### 2. Manual MCP Client Configuration

Compatible with **Antigravity**, **Claude Code / Desktop**, **Cursor**, **Windsurf**, **Codex**, and any MCP `stdio` client:

```json
{
  "mcpServers": {
    "proxylens": {
      "command": "/path/to/proxylens/.venv/bin/python",
      "args": ["-m", "charles_mcp.server"],
      "env": {
        "CHARLES_MCP_DATA_DIR": "~/.local/share/proxylens",
        "CHARLES_MCP_PORT": "8888",
        "CHARLES_MCP_CONTROL_PORT": "8889"
      }
    }
  }
}
```

### 3. First 60 Seconds (Agent or CLI Workflow)

```python
# 1. Start the proxy daemon (+ Live Web Inspector at http://127.0.0.1:8889/)
proxy_control(action="start", port=8888)

# 2. Launch an isolated Google Chrome instance with zero OS trust-store changes
browser_chrome(action="launch", url="http://proxylens.local/ssl")

# 3. Enable selective HTTPS decryption live for target endpoints (auto-flushes stale tunnels)
ssl_proxying(action="add", pattern="api.example.com:443")

# 4. Mock an endpoint with Map Local + inject headers + simulate 3G latency
map_local(action="add", match={"host": "api.example.com", "path": "/v1/pricing"}, inline_body={"tier": "enterprise", "mocked": True})
rewrite_rules(action="add", match={"host": "api.example.com"}, actions=[{"phase": "response", "type": "add_header", "name": "X-Debug", "value": "1"}])
network_throttle(action="set", preset="3g", only_selected_hosts=True, selected_hosts=["api.example.com"])

# 5. Grep huge captures or extract clean dictionaries
traffic_grep(pattern="enterprise", scope="response_body")
traffic_query_dict(flow_id="1", query="data.plans[0:5].tier")
```

---

## Mobile QA Setup (Android Emulator / ADB & iOS Simulator / Device)

ProxyLens includes dedicated automation in the `mobile_setup` MCP tool and CLI:

```bash
# Inspect connected ADB devices, booted iOS simulators, and local LAN IP
uv run proxylens mobile detect

# Android Emulator or USB Device (runs adb reverse, sets global http_proxy, pushes .crt, outputs network_security_config.xml)
uv run proxylens mobile android_setup --mode adb_reverse
uv run proxylens mobile android_reset

# iOS Simulator (macOS: runs xcrun simctl keychain booted add-root-cert + Wi-Fi proxy commands)
uv run proxylens mobile ios_simulator_setup

# Physical iPhone / iPad (generates .mobileconfig served at http://proxylens.local/ssl/ios.mobileconfig)
uv run proxylens mobile ios_device_setup

# Ready-to-paste curl, Python httpx, Node NODE_EXTRA_CA_CERTS & shell exports
uv run proxylens mobile cli_snippets
```

---

## Complete MCP Tool Reference (29 Tools)

| Category | Tool | Capabilities |
| :--- | :--- | :--- |
| **Setup, SSL & Clients** | `proxy_control` | Start, stop, restart, status, configure port/bind host, toggle recording, max capture size |
| | `ca_certificate` | Root CA metadata, regenerate, export (`.pem`/`.crt`/`.cer`/`.mobileconfig`/Android `.0`), env snippets |
| | `ssl_proxying` | Selective SSL (`selective`/`all`/`off`), live wildcard include/exclude lists with stale tunnel flushing, upstream insecure toggle, mTLS client certs |
| | `browser_chrome` | Launch, inspect, navigate, evaluate JS, and close an isolated proxied Google Chrome instance |
| | `mobile_setup` | Detect & automate Android Emulator/ADB, iOS Simulator (`simctl`), iOS Physical Device (`.mobileconfig`), CLI snippets |
| | `network_routing` | Reverse Proxies (local port -> remote origin), External/Upstream Proxy chaining, Client IP ACL |
| **Capture, Views & Grep** | `session_manage` | Create, list, switch, clear, delete named capture sessions (including custom workspace dirs) & annotate flows |
| | `focus_and_filter` | Focused Hosts list + Recording Include/Exclude filters to keep sessions clean of telemetry noise |
| | `traffic_sequence` | Chronological Sequence View with filtering (host, regex, method, status range, MIME, modified-only, min latency) |
| | `traffic_structure` | Hierarchical Structure View (`origin -> path` with request counts, error rates, bandwidth, p95 latency) |
| | `traffic_inspect` | Single-flow timings/TLS/headers/rules/schema/line-ranged body preview or session Summary stats |
| | `traffic_grep` | Regex/literal grep across decompressed, pretty-printed bodies, headers, and WS frames with exact `file:line` pointers |
| | `traffic_diff` | Side-by-side request/response header diff and structural dictionary diff between any two flows |
| | `traffic_stream_frames` | Paginated inspection of captured WebSocket frames and Server-Sent Event streams |
| **Dicts & Scripting** | `traffic_to_dict` | Convert payloads (JSON, NDJSON, GraphQL, SSE, Form, Multipart, XML, HTML, JWT) into dicts, flattened paths, or schemas |
| | `traffic_query_dict` | Query large response/request dicts via dot-paths, slices, wildcards, and recursive key search (`**.token`) |
| | `traffic_transform_script` | Execute custom Python `transform(flow)` / `transform_all(flows)` scripts across one or many flows |
| **Mocking & Mutation** | `map_local` | Mock URLs with a local file, local directory tree, or inline JSON/HTML payload (custom status, CORS, delay) |
| | `map_remote` | Redirect matching requests to another scheme/host/port/path (e.g., prod -> `localhost:3000`) |
| | `rewrite_rules` | Add/modify/remove headers, URL, query params, HTTP status code, or string/regex body replacements |
| | `breakpoints` | Pause matching live in-flight requests/responses (fail-safe timeout), inspect pending, mutate & resume or abort |
| | `script_hooks` | Live Python `on_request(flow)` / `on_response(flow)` hooks for dynamic/stateful mocking |
| **Network & Chaos** | `network_throttle` | 11 built-in presets (`56k_modem`, `3g`, `3g_slow`, `4g_lte`, `adsl_2m`, `wifi_lossy`, `offline`, etc.) + custom kbps/latency/jitter/fault injection (global or per-host) |
| | `block_allow_list` | Block matching hosts/URLs (`drop`, `403`, `404`) or enforce a strict Allow List |
| | `dns_spoof` | Map hostnames to custom IPs/ports inside the proxy without `/etc/hosts` or `sudo` |
| | `cache_and_cookies` | Disable HTTP caching (`Cache-Control: no-store`) and/or strip `Cookie` & `Set-Cookie` headers |
| | `mirror_tool` | Automatically save live responses to a local URL-mirrored folder tree ready for `map_local` |
| **Replay & I/O** | `request_compose_repeat` | Compose new/cloned requests, Repeat flows, and Repeat Advanced concurrent load tests (`p50`/`p95`/`p99`) |
| | `import_export` | HAR 1.2 export/import, cURL export/parse, Python/JS code snippet export, and portable Rule Profile save/load |

---

## Security & Enterprise Readiness

- **Loopback-only by default:** Listener (`127.0.0.1:8888`) and Control Plane / Web UI (`127.0.0.1:8889`) never expose LAN ports unless explicitly configured alongside Client IP ACLs.
- **Zero OS trust-store tampering:** Chrome testing pins the local Root CA via `--ignore-certificate-errors-spki-list` inside an isolated `--user-data-dir`.
- **Zero telemetry:** 100% local execution. See [SECURITY.md](SECURITY.md) for the complete security architecture and vulnerability disclosure policy.

---

## Testing & Verification

```bash
# Unit tests + real local HTTP/HTTPS/WebSocket proxy daemon integration suite
uv run pytest -v

# Live end-to-end verification in real Google Chrome
uv run python tests/verify_chrome_live.py
```

---

## Contributing & License

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
Released under the [MIT License](LICENSE).
