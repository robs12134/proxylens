# Changelog

All notable changes to **ProxyLens** are documented in this file.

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
