<p align="center">
  <img src="assets/banner.jpg" alt="ProxyLens: Open-source Charles Proxy alternative for AI agents and mobile developers with 33 MCP tools, CLI, Live Web Inspector, and default-on secret redaction" width="100%" />
</p>

<p align="center">
  <strong>Open-source multi-protocol debugging proxy for AI coding agents and mobile/API developers.</strong><br />
  <a href="https://robs12134.github.io/proxylens/"><strong>Website &amp; Interactive Docs</strong></a> &middot;
  <a href="https://pypi.org/project/proxylens/"><strong>PyPI</strong></a> &middot;
  <a href="https://lobehub.com/mcp/robs12134-proxylens"><strong>LobeHub MCP</strong></a> &middot;
  <a href="https://github.com/robs12134/proxylens/releases"><strong>Releases</strong></a>
</p>

<p align="center">
  <a href="https://robs12134.github.io/proxylens/"><img src="https://img.shields.io/badge/Docs-robs12134.github.io%2Fproxylens-0B5FFF?style=flat-square" alt="ProxyLens Website" /></a>
  <a href="https://pypi.org/project/proxylens/"><img src="https://img.shields.io/pypi/v/proxylens?style=flat-square&logo=pypi&logoColor=white&color=3776AB" alt="PyPI Version" /></a>
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/Protocol-MCP%20Stdio%20(33%20Tools)-6366f1?style=flat-square" alt="MCP Stdio 33 Tools" />
  <img src="https://img.shields.io/badge/Protocols-HTTP%2F2%20%7C%20MQTT%20%7C%20gRPC%20%7C%20WS%20%7C%20DNS%20%7C%20SOCKS5%20%7C%20CoAP-0891b2?style=flat-square" alt="Multi-Protocol" />
  <img src="https://img.shields.io/badge/Clients-Chrome%20%7C%20Android%20%7C%20iOS%20%7C%20IoT-10b981?style=flat-square" alt="Chrome Android iOS IoT" />
  <img src="https://img.shields.io/badge/UI-Live%20Web%20Inspector-a855f7?style=flat-square" alt="Live Web Inspector" />
  <a href="https://mcpservers.org/servers/robs12134/proxylens"><img src="https://mcpservers.org/badge.svg" alt="Listed on mcpservers.org" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square" alt="MIT License" /></a>
  <a href="https://www.tensorblock.co/mcp/servers/github-robs12134-proxylens-3f347b71"><img src="https://mcp-index.tensorblock.co/v1/servers/github-robs12134-proxylens-3f347b71/badge.svg" alt="Indexed on TensorBlock MCP Index" /></a>
</p>

<p align="center">
  <img src="assets/demo.gif" alt="ProxyLens walkthrough: Live Web Inspector, Redacted JSON Schema View, Root CA Onboarding Portal, and Architecture Blueprint" width="100%" />
</p>

---

## Why ProxyLens?

Modern engineering teams and AI coding agents need to inspect encrypted APIs, mock production endpoints, inject headers, simulate poor mobile networks, and query multi-megabyte payloads without clicking through desktop GUIs or overflowing LLM context windows.

**ProxyLens** bridges that gap by combining a production-grade `mitmproxy` HTTP/2 + TLS 1.3 engine, a **33-tool MCP control plane**, a **live dark-mode Web Inspector**, and a **grep- & dictionary-ready filesystem capture store** with **default-on secret/token redaction**:

| Capability | Browser DevTools | Charles / Proxyman GUI | Raw `mitmproxy` | **ProxyLens** |
| :--- | :---: | :---: | :---: | :---: |
| Native MCP tools for AI agents (33 tools) | — | — | — | **Built-in** |
| Default-on secret/token redaction (headers, cookies, JWTs, JSON) | — | Manual | Custom scripts | **Built-in (Path & Type Preserved)** |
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

### Option A: Install from PyPI (`pip`, `uv tool`, or `uvx`) — Recommended

```bash
# Run immediately without cloning (requires Python 3.12 or 3.13)
pip install proxylens
# or with uv:
uv tool install proxylens
# or zero-install ephemeral run:
uvx proxylens doctor

# Verify environment & start proxy + Live Web Inspector (http://127.0.0.1:8889/)
proxylens doctor
proxylens start --port 8888 --control-port 8889

# Generate MCP config for Claude Code, Claude Desktop, Cursor, Windsurf, or Antigravity
proxylens setup claude-code
```

### Option B: Homebrew (macOS & Linux)

```bash
brew tap robs12134/proxylens
brew install proxylens
proxylens doctor
```

Or in a single command:

```bash
brew install robs12134/proxylens/proxylens
```

### Option C: Self-Host with Docker Compose

```bash
git clone https://github.com/robs12134/proxylens.git
cd proxylens
docker compose up -d
# Proxy: http://127.0.0.1:8888  |  Live Web Inspector UI: http://127.0.0.1:8889/
```

### Option D: Clone & Develop Locally (`uv`)

```bash
git clone https://github.com/robs12134/proxylens.git
cd proxylens
uv sync --python 3.12 --extra dev

# Register the MCP server & agent skill in one command
python3 install.py
```

### Standalone CLI Highlights (No AI Client Required)

ProxyLens works both as an **MCP server for AI coding agents** and as a **standalone terminal + web debugging proxy** (open-source alternative to Charles Proxy & Proxyman):

```bash
proxylens start                                               # Start proxy (:8888) + Live Web Inspector (:8889)
proxylens chrome launch --url https://httpbin.org/json        # Launch isolated proxied Chrome (no OS cert changes)
proxylens ssl add "api.example.com:443"                       # Live selective HTTPS decryption (zero restart)
proxylens flows --host api.example.com                        # Table view of captured traffic
proxylens inspect 1                                           # Inspect headers, timings, schema & body
proxylens grep "access_token" --scope response_body           # Grep decompressed, pretty-printed payloads
proxylens to-dict 1 --query "data.items[0:5].id"              # Query multi-MB JSON/gRPC/GraphQL responses
proxylens mock add --host api.example.com --path /v1/pricing --body '{"tier":"pro"}'
proxylens throttle set --preset 3g                            # Simulate 3G / 4G / lossy Wi-Fi / offline
proxylens export-openapi --host api.example.com -o api.json   # Auto-generate OpenAPI 3.1 spec from live traffic
proxylens diff 1 2                                            # Structural header + dictionary diff
```

### 2. Manual MCP Client Configuration

Compatible with **Antigravity**, **Claude Code / Desktop**, **Cursor**, **Windsurf**, **Codex**, and any MCP `stdio` client:

```json
{
  "mcpServers": {
    "proxylens": {
      "command": "uvx",
      "args": ["--from", "proxylens", "proxylens-mcp"],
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

## Multi-Protocol Support (Web, Mobile, IoT, Real-Time & Microservices)

Beyond full Charles Proxy & Proxyman HTTP/HTTPS parity, ProxyLens natively decodes, indexes, greps, rewrites, drops, throttles, and replays **10+ application & transport protocols**:

| Protocol | Transport / Listener | Native Wire Decoding | Live Rewrite / Mock / Replay |
| :--- | :--- | :--- | :--- |
| **HTTP/1.1, HTTP/2 & HTTPS** | Regular, Reverse, Upstream, SOCKS5 | Headers, Cookies, JWTs, JSON, GraphQL, SSE, Form, Multipart, XML, HTML | Map Local/Remote, Rewrite, Breakpoints, Script Hooks, Throttle |
| **MQTT 3.1.1 & 5.0** | `reverse:tcp`, `reverse:tls` (MQTTS), MQTT-over-WS | All 15 control packets (`CONNECT`, `PUBLISH` + JSON dict, `SUBSCRIBE`, etc.) | Topic wildcard (`+`/`#`) payload rewrite, drop, delay, `mqtt_publish` |
| **gRPC & gRPC-Web** | HTTP/2 & HTTP/1.1 (`application/grpc*`) | 5-byte frame + gzip + schemaless Protobuf wire decoder (no `.proto` needed) | `traffic_grep`, `traffic_query_dict`, Rewrite, Replay |
| **Socket.IO / Engine.IO** | WebSocket (`websocket_message`) | Packet type, namespace, `event` name, `ack_id`, args dict | Live event payload rewrite, drop, delay |
| **GraphQL-WS, SignalR & STOMP** | WebSocket & TCP | Operation IDs, subscriptions, SignalR invocations, STOMP headers & bodies | Frame rewrite, drop, delay |
| **JSON-RPC 2.0 & MCP** | HTTP/HTTPS, SSE & WS | Method, params, id, result/error dicts (single & batch) | Map Local, Rewrite, Breakpoints |
| **DNS Proxy** | `dns@<port>` (UDP + TCP) | Query name/type (`A`/`AAAA`/`CNAME`/`TXT`/`SRV`), answers, TTL | Live `dns_spoof` answers + `dns_query` tool |
| **Redis (RESP2 / RESP3)** | `reverse:tcp` / SOCKS5 | Commands (`GET`, `SET`, `PUBLISH`, `HGETALL`, etc.) & typed replies | Grep, rewrite, drop, `tcp_send` |
| **CoAP (RFC 7252) & Raw UDP** | `reverse:udp` | Type (CON/NON/ACK/RST), method/code, token, URI-Path, JSON payload | Grep, rewrite, drop, `udp_send` |
| **SOCKS5 & Raw TCP / TLS** | `socks5@<port>`, `reverse:tcp/tls` | Auto-detection + UTF-8/Hex/Base64 fallback | Regex/literal rewrite, drop, delay, `tcp_send` |

```python
# Enable MQTT (TCP), Redis, CoAP (UDP), DNS Proxy & SOCKS5 simultaneously
protocol_listeners(action="add", protocol="mqtt", local_port=18830, target_host="127.0.0.1", target_port=1883)
protocol_listeners(action="add", protocol="redis", local_port=16379, target_host="127.0.0.1", target_port=6379)
protocol_listeners(action="add", protocol="coap", local_port=56830, target_host="127.0.0.1", target_port=5683)
protocol_listeners(action="enable_dns", port=5353)
protocol_listeners(action="enable_socks5", port=1080)

# Live MQTT topic wildcard rewrite (auto-recalculates MQTT Remaining Length!)
protocol_rules(action="add", protocol="mqtt", topic="sensors/+/temp", rule_action="rewrite", replace_payload={"temp": 99.9})

# Publish a live MQTT test message or filter captured frames by topic
protocol_inspect_replay(action="mqtt_publish", port=18830, topic="sensors/lab/temp", payload={"temp": 22.5}, qos=1)
protocol_inspect_replay(action="list_frames", protocol="mqtt", topic="sensors/+/temp")
```

---

## Complete MCP Tool Reference (32 Tools)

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
| **Multi-Protocol** | `protocol_listeners` | Enable/disable SOCKS5, DNS Proxy, and TCP/TLS/UDP listeners for MQTT/MQTTS, Redis, CoAP, STOMP, or custom TCP/UDP |
| | `protocol_rules` | Live MQTT topic wildcard (`+`/`#`) rewrite/drop, Socket.IO/WS/STOMP/GraphQL-WS frame mutation, and protocol latency injection |
| | `protocol_inspect_replay` | Filter/grep decoded protocol frames by topic/event and inject live MQTT PUBLISH, TCP, UDP/CoAP, or DNS queries |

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

---

## Glama MCP Directory

<a href="https://glama.ai/mcp/servers/robs12134/proxylens">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/robs12134/proxylens/badge" alt="ProxyLens MCP server on Glama" />
</a>

ProxyLens is listed on the [Glama MCP Server Directory](https://glama.ai/mcp/servers/robs12134/proxylens), where you can browse all 33 tools, review automated quality/security checks, and test the server online using [Glama MCP Inspector](https://glama.ai/mcp/inspector).

<!-- mcp-name: io.github.robs12134/proxylens -->

