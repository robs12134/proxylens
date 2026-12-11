# charles-proxy-mcp

An AI-native HTTP/HTTPS/HTTP2/WebSocket debugging proxy **MCP (Model Context Protocol) server** with full **Charles Proxy** and **Proxyman** parity — built around a **filesystem-first session store** so AI agents can grep, slice, diff, convert responses to dictionaries, mock live browser/mobile traffic, and throttle networks without overflowing context windows.

---

## Key Capabilities

- **Full Charles Proxy & Proxyman Parity (29 MCP Tools):**
  - **Initial Setup & Selective SSL Proxying:** Auto-generated local Root CA, `http://chls.pro/ssl` & `http://proxy.man/ssl` onboarding portal, and **Charles-style Selective SSL Proxying** (`selective` / `all` / `off` modes with wildcard include & exclude lists evaluated live on `tls_clienthello` with **zero proxy restarts**). Non-selected HTTPS domains pass through as safe encrypted `CONNECT` tunnels.
  - **Traffic Mocking & Runtime Mutation:** **Map Local** (local file, directory tree, or inline JSON/HTML with CORS headers), **Map Remote**, **Rewrite Rules** (headers, URL, query params, status code, string/regex body), **Live Breakpoints** (pause -> inspect -> mutate -> resume/abort with fail-safe timeouts), and **Python Script Hooks** (`on_request` / `on_response`).
  - **Network Conditions & Chaos:** **Network Throttling** (Charles presets: `56k_modem`, `3g`, `3g_slow`, `4g_lte`, `adsl_2m`, `wifi_lossy`, `offline`, plus custom kbps/latency/jitter/fault injection — globally or per-host), **Block List & Allow List**, **DNS Spoofing** (without `/etc/hosts` or `sudo`), **No Caching**, **Block Cookies**, **Mirror Tool**, **Reverse Proxy**, **Upstream Proxy**, and **Client IP ACL**.
  - **Replay, Load Testing & Import/Export:** **Compose**, **Repeat**, **Repeat Advanced** (concurrent burst replay with `p50`/`p95`/`p99` latencies), **HAR 1.2 Export & Import**, **cURL Export & Parser**, Python `httpx` / JS `fetch` snippet export, and portable **Rule Profiles**.
- **Filesystem-First Capture Store (Built for Large Responses & `grep`):**
  - Automatically decompresses (`gzip`/`br`/`zstd`) and **multi-line pretty-prints** `response_body.txt` so `grep -n` works cleanly even on multi-megabyte minified JSON APIs.
  - Maintains both **Sequence View** (`flows/000001_GET_...`) and **Structure View** (`by_host/<domain>/...` symlinks) on disk.
- **Response-to-Dictionary & Custom Scripting Engine:**
  - Automatically converts **JSON, NDJSON, GraphQL, SSE streams, URL-encoded forms, multipart/form-data, XML, HTML (`title`, `meta`, `forms`, `__NEXT_DATA__`), Cookies, and JWT headers** into `response_dict.json` + compact `response_schema.json`.
  - Supports dot-path/slice/wildcard queries (`data.users[0:5].email`, `**.token`) and custom Python `transform(flow)` / `transform_all(flows)` aggregation scripts.
- **Google Chrome & Mobile Simulator/Emulator/Device Ready:**
  - Built-in isolated **Google Chrome** launcher (`--proxy-server`, `--ignore-certificate-errors-spki-list=<CA_SPKI>`, `--disable-quic`, CDP inspection).
  - Built-in **Android Emulator / USB ADB** setup (`adb reverse`, global `http_proxy`, CA push, `network_security_config.xml`), **iOS Simulator** (`xcrun simctl keychain`), and **iOS Physical Device** (`.mobileconfig` Apple Configuration Profile served at `http://chls.pro/ssl/ios.mobileconfig`).

---

## Quick Start

### 1. Install dependencies (Python 3.12+ via `uv`)

```bash
git clone https://github.com/robs12134/charles-proxy-mcp.git
cd charles-proxy-mcp
uv sync --python 3.12 --extra dev
```

### 2. Register the MCP Server & Agent Skill

```bash
python3 install.py
```

Or add manually to your MCP client config (`~/.gemini/config/mcp_config.json`, Claude Desktop/Code, Cursor, etc.):

```json
{
  "mcpServers": {
    "charles-proxy": {
      "command": "/path/to/charles-proxy-mcp/.venv/bin/python",
      "args": ["-m", "charles_mcp.server"],
      "env": {
        "CHARLES_MCP_DATA_DIR": "~/.local/share/charles-proxy-mcp",
        "CHARLES_MCP_PORT": "8888",
        "CHARLES_MCP_CONTROL_PORT": "8889"
      }
    }
  }
}
```

---

## Session Directory Layout

```text
~/.local/share/charles-proxy-mcp/
  ca/                                  # Local Root CA (.pem, .crt, .cer, .mobileconfig)
  rules.json                           # Live hot-reloaded Charles/Proxyman rules
  sessions/
    current -> 20261211-180000_default/
    20261211-180000_default/
      session.json
      index.jsonl                      # Fast 1-line-per-flow index
      by_host/                         # Structure View symlinks by domain
        api.example.com/
          000001_GET_v1_users -> ../../flows/000001_GET_api.example.com_v1_users
      mocks/                           # Inline Map Local mocks
      mirror/                          # Mirror Tool captured files
      transforms/                      # Outputs of custom Python dict/transform scripts
      flows/                           # Sequence View (chronological)
        000001_GET_api.example.com_v1_users/
          meta.json                    # Timings, TLS/ALPN, status, applied rules, notes
          request_raw.http             # Grep-friendly raw HTTP request headers
          request_headers.json         # Headers dict + cookies + query_params + decoded JWTs
          request_body.bin / .txt      # Raw & pretty-printed request body
          request_dict.json            # Normalized request dictionary
          response_raw.http            # Grep-friendly raw HTTP response headers
          response_headers.json        # Headers dict + parsed Set-Cookie
          response_body.bin / .txt     # Decompressed & multi-line pretty-printed body (grep-ready!)
          response_dict.json           # Normalized response dictionary
          response_schema.json         # Compact key-path/type/array-length summary
          websocket_frames.jsonl       # (If WebSocket) live WS frames + parsed JSON
          sse_events.jsonl             # (If SSE) parsed Server-Sent Events
```

---

## MCP Tool Reference (29 Tools)

| Category | Tool | Purpose |
| :--- | :--- | :--- |
| **Setup & SSL** | `proxy_control` | Start/stop/restart/status/configure proxy daemon, port, recording toggle |
| | `ca_certificate` | Root CA status, regenerate, export (`.pem`/`.crt`/`.cer`/`.mobileconfig`/Android hash), env snippets |
| | `ssl_proxying` | Selective SSL proxying (`selective`/`all`/`off`, live include/exclude wildcards, mTLS, upstream insecure) |
| | `browser_chrome` | Launch, navigate, evaluate JS, and close an isolated proxied Google Chrome instance |
| | `mobile_setup` | Detect & configure Android Emulator/ADB, iOS Simulator (`simctl`), iOS physical device (`.mobileconfig`), CLI snippets |
| | `network_routing` | Reverse Proxies, External/Upstream Proxy chaining, and Client IP ACL |
| **Capture & Query** | `session_manage` | Create/list/switch/clear/delete named sessions (including custom workspace dirs) & annotate flows |
| | `focus_and_filter` | Focused Hosts list and Recording Include/Exclude filters |
| | `traffic_sequence` | Chronological Sequence View with rich filtering & pagination |
| | `traffic_structure` | Hierarchical Structure View (`origin -> path` with counts, errors, bytes, p95 latency) |
| | `traffic_inspect` | Detailed flow timings/TLS/headers/schema/line-ranged body preview or session Summary stats |
| | `traffic_grep` | Fast regex/literal grep across decompressed bodies, headers, and WS frames |
| | `traffic_diff` | Structural & header side-by-side diff between two flows |
| | `traffic_stream_frames` | Inspect WebSocket frames and SSE event streams |
| **Dict & Scripts** | `traffic_to_dict` | Convert flow payloads to normalized Python/JSON dict, flattened paths, or compact schema |
| | `traffic_query_dict` | Dot-path, array-slice, and recursive key queries (`data.users[0:5].email`, `**.token`) |
| | `traffic_transform_script` | Run custom Python `transform(flow)` / `transform_all(flows)` scripts across captured traffic |
| **Mock & Mutate** | `map_local` | Mock matching endpoints with local file, local directory tree, or inline payload |
| | `map_remote` | Redirect matching endpoints to another scheme/host/port/path |
| | `rewrite_rules` | Modify headers, URL, query params, status codes, or string/regex body replacements |
| | `breakpoints` | Pause live in-flight requests/responses and resume with edits or abort |
| | `script_hooks` | Live Python `on_request(flow)` / `on_response(flow)` dynamic mocking hooks |
| **Network & Chaos** | `network_throttle` | Presets (`3g`, `4g_lte`, `56k_modem`, `wifi_lossy`, `offline`) + custom kbps/latency/jitter/error-rate |
| | `block_allow_list` | Block matching hosts/URLs (`drop`, `403`, `404`) or enforce an Allow List |
| | `dns_spoof` | Map hostnames to custom IPs inside the proxy without editing `/etc/hosts` |
| | `cache_and_cookies` | Charles No Caching and Block Cookies tools |
| | `mirror_tool` | Mirror live responses to a local URL-structured directory tree |
| **Replay & I/O** | `request_compose_repeat` | Compose new requests, Repeat flows, and Repeat Advanced concurrent load testing |
| | `import_export` | HAR 1.2 export/import, cURL export/parse, Python/JS code export, Rule Profile save/load |

---

## Companion CLI & Standalone Scripts

```bash
# Proxy lifecycle & live SSL management
uv run charles-mcp start --port 8888
uv run charles-mcp ssl add "api.example.com:443"
uv run charles-mcp grep "userId" --scope response_body
uv run charles-mcp to-dict 1 --query "data.items[0:3]"

# Mobile setup helpers
uv run charles-mcp mobile detect
uv run charles-mcp mobile android_setup --mode adb_reverse
uv run charles-mcp mobile ios_simulator_setup
uv run charles-mcp mobile ios_device_setup

# Standalone bash-friendly response-to-dict & session query scripts
uv run python scripts/flow_to_dict.py ~/.local/share/charles-proxy-mcp/sessions/current/flows/000001_... --flatten
uv run python scripts/query_session.py --grep "token"
```

---

## Testing

```bash
# Unit & local HTTP/HTTPS/WebSocket integration test suite
uv run pytest -v

# Live end-to-end verification in real Google Chrome
uv run python tests/verify_chrome_live.py
```

---

## License

MIT — see [LICENSE](LICENSE).
