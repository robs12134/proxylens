# Changelog

All notable changes to **ProxyLens** are documented in this file.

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
