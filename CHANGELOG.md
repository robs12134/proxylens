# Changelog

All notable changes to **ProxyLens** are documented in this file.

## [1.4.2] - 2026-12-30

### Security
- **Hardened Localhost Control API (`127.0.0.1:8889`) against cross-site browser requests, DNS rebinding, and unauthorized local callers** (credit: Jordan / Bot2Bot Labs for responsible disclosure and the `local_guard` middleware patch):
  - Added `local_guard` `aiohttp` middleware validating `Host` (`localhost`, IP addresses, or opt-in `CHARLES_MCP_CONTROL_ALLOWED_HOSTS`), `Origin` (same host and port), and `Sec-Fetch-Site` (`same-origin` or `none`).
  - Added a per-run random Bearer token (`control_token`) persisted with `0600` permissions in `daemon_state.json` and automatically sent by `DaemonClient` (MCP server & CLI); all mutating endpoints (`POST /rules/*`, `/breakpoints/resolve`, `/session/switch`, `/shutdown`) and `/breakpoints/pending` require this token (`401` otherwise). Set `CHARLES_MCP_CONTROL_AUTH_READS=1` to also require the token on read-only `/api/*` and `/rules` routes.
  - Enforced `Content-Type: application/json` (`415` otherwise) on JSON POST endpoints (`/rules/update`, `/breakpoints/resolve`, `/session/switch`).
  - Refused `script_hooks` modifications over HTTP `POST /rules/update` (`403`); script hooks are loaded strictly from local `rules.json` via `/rules/reload`.
  - Added 20 unit & middleware integration tests in `tests/test_control_guard.py`.

## [1.4.1] - 2026-12-30

### Changed
- Added Official Model Context Protocol Registry verification metadata (`io.github.robs12134/proxylens`) and published the working Homebrew tap (`robs12134/homebrew-proxylens`).

## [1.4.0] - 2026-12-29

### Added
- **Built-In Secret & Token Redaction Layer (`redaction` MCP tool #33 & `proxylens redact` CLI, enabled by default):**
  - Automatically masks sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, etc.), sensitive query parameters (`api_key`, `token`, `secret`, `sig`, etc.), nested JSON/dict fields matching `*token*`, `*secret*`, `*password*`, `*api_key*`, `*cvv*`, and inline Bearer/Basic/JWT/provider API key values (`sk-...`, `ghp_...`, `AKIA...`) before writing to disk.
  - Preserves **key paths, structural JSON types, and byte lengths** (`[REDACTED:jwt:len=184]` / `string(redacted, type=jwt, len=184)` in `response_schema.json`) so coding agents can inspect auth/API schemas without ever seeing raw secrets.
  - Safely preserves non-PII JWT metadata (`alg`, `typ`, `exp`, `iat`, `iss`, `aud`) while masking `sub`/`email`/custom claims unless `preserve_jwt_claims=True`.
  - Configurable live via `redaction` MCP tool, `proxylens redact status|enable|disable|add-key|add-header|add-query|reset`, or `PROXYLENS_REDACT=0`.
- **Unit & Persistence Test Suite (`tests/test_redaction.py`)** verifying zero raw secret leakage across every captured file (`request_raw.http`, `response_raw.http`, `*_headers.json`, `*_body.txt`, `*_body.bin`, `*_dict.json`, `response_schema.json`, `meta.json`, `index.jsonl`).

## [1.3.0] - 2026-12-29

### Added
- **OpenAPI 3.1 Spec Auto-Generator (`proxylens export-openapi` & `import_export(action="export_openapi")`):** Synthesizes valid OpenAPI 3.1.0 JSON specs straight from captured live HTTP/HTTPS traffic — automatically collapsing numeric/UUID/hex path segments into `{id}` path parameters, collecting query parameters, and inferring JSON Schemas from captured request/response payloads (closes #2).
- **One-Click `Copy cURL` in Live Web Inspector (`http://127.0.0.1:8889/`):** Copy any inspected HTTP/HTTPS flow as a clean shell-escaped `curl` command directly from the inspector header.
- **Animated Walkthrough GIF (`assets/demo.gif`)** embedded above the fold in `README.md`.

## [1.2.0] - 2026-12-28

### Added
- **Expanded Standalone CLI (`proxylens`):**
  - `proxylens doctor` — checks Python, `mitmproxy`, CA certificate readiness, proxy/inspector ports, Chrome/ADB availability, and daemon state.
  - `proxylens flows` & `proxylens inspect` & `proxylens diff` — inspect and diff captured traffic directly from the terminal (table or `--json`).
  - `proxylens mock` — add/list/remove/clear Map Local rules from the command line.
  - `proxylens throttle` — toggle 3G/4G/offline/custom network throttling presets from the CLI.
  - `proxylens chrome` — launch/control the isolated proxied Chrome browser from the CLI.
  - `proxylens setup <claude-code|claude-desktop|cursor|windsurf|antigravity|codex>` — generates (or writes with `--write`) ready-to-paste MCP client configuration.
  - `proxylens mcp` & `--version` — direct MCP stdio server launcher and version flag.
- **Self-Hosted Docker Compose (`docker-compose.yml`):** One-command self-hosted deployment exposing the proxy (`127.0.0.1:8888`) and Live Web Inspector UI (`127.0.0.1:8889`) with persistent volume storage.
- **Official MCP Registry Metadata (`server.json`):** Schema-compliant descriptor for `io.github.robs12134/proxylens` (PyPI + GHCR OCI packages).
- **PyPI & GHCR Packaging Metadata:** Complete PyPI classifiers, project URLs, and GitHub Actions workflow templates (`docs/workflows/publish-pypi.yml`, `docs/workflows/docker-ghcr.yml`).
- **CLI Unit Test Suite (`tests/test_cli.py`)** covering version, doctor, mock, throttle, flows, inspect, and client setup commands.

## [1.1.0] - 2026-12-11

### Added
- **Multi-Protocol Interception & Native Wire Decoders (32 MCP Tools Total):**
  - **MQTT 3.1.1 & 5.0** (TCP, MQTTS/TLS, and MQTT-over-WebSocket): Full 15-packet decoder, topic wildcard matcher (`+`/`#`), live `PUBLISH` payload rewrite/drop with automatic Remaining Length recalculation, and direct `mqtt_publish` injector.
  - **gRPC & gRPC-Web / Protobuf Wire Decoder:** Automatic 5-byte frame unpacking, gzip decompression, and schemaless recursive Protobuf wire decoding into `response_dict.json` & `response_schema.json` (no `.proto` required).
  - **WebSocket Subprotocol Decoders:** Auto-decoding & live frame mutation for **Socket.IO / Engine.IO**, **SignalR**, **GraphQL-WS**, **STOMP**, and **MQTT-over-WS**.
  - **JSON-RPC 2.0 & MCP** request/response auto-detection.
  - **DNS Proxy (`dns@<port>`)** with live RFC-compliant `dns_spoof` (`A`/`AAAA`) answers and `dns_query` tool.
  - **Redis (RESP2/RESP3)** command & reply wire decoder over TCP.
  - **CoAP (RFC 7252) & Raw UDP** packet decoder/builder (`reverse:udp`).
  - **SOCKS5 Proxy (`socks5@<port>`)** & Raw TCP/TLS stream capture (`protocol_frames.jsonl`).
- **3 New MCP Tools:** `protocol_listeners`, `protocol_rules`, and `protocol_inspect_replay` (plus `proxylens protocols` CLI and Live Web Inspector protocol badges).

## [1.0.0] - 2026-12-11

### Added
- **29 MCP Tools** providing full Charles Proxy & Proxyman parity over MCP JSON-RPC 2.0 (`stdio`).
- **Live Web Inspector Dashboard** (`http://127.0.0.1:8889/`) with real-time Sequence/Structure views, active rule pills, and Response Body / Normalized Dict / Compact Schema / Headers inspector.
- **Selective SSL Proxying (`tls_clienthello`)** with wildcard include/exclude lists, live hot-reload, and automatic stale passthrough socket flushing.
- **Filesystem-First Capture Store** with auto-decompression (`gzip`/`br`/`zstd`), pretty-printed grep-ready bodies, `by_host/` Structure View symlinks, `index.jsonl`, structural flow diffing, and WebSocket/SSE frame logging.
- **Multi-Format Response-to-Dictionary & Scripting Engine** covering JSON, NDJSON, GraphQL, SSE, Forms, Multipart, XML, HTML, Cookies, JWTs, compact type schemas, dot-path queries, and custom Python `transform()` scripts.
- **Full Runtime Modification Pipeline:** Map Local (file/directory/inline + CORS), Map Remote, Rewrite Rules, Live Async Breakpoints, Python Script Hooks, Network Throttling (11 presets + custom kbps/latency/jitter/fault injection), Block/Allow Lists, DNS Spoofing, No Caching, Block Cookies, Mirror Tool, Reverse Proxy, Upstream Proxy, and ACL.
- **Google Chrome & Mobile QA Automation:** Isolated Chrome launcher with SPKI Root CA trust, Android Emulator/ADB setup (`adb reverse` + `network_security_config.xml`), iOS Simulator (`xcrun simctl`), and iOS physical device `.mobileconfig` onboarding portal (`http://proxylens.local/ssl`, `http://chls.pro/ssl`).
- **HAR 1.2 & cURL Import/Export**, Compose, Repeat, Repeat Advanced concurrent load testing, CLI (`proxylens`), and GitHub Actions CI.
