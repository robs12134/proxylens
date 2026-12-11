# ProxyLens Launch & Distribution Kit

Repository: https://github.com/robs12134/proxylens
Release: https://github.com/robs12134/proxylens/releases/tag/v1.1.0

---

## 1. Show HN (Hacker News)

**Title:**
`Show HN: ProxyLens – Open-source Charles/Proxyman MCP proxy (HTTP/2, MQTT, gRPC, DNS)`

**Body:**
> I built **ProxyLens** (https://github.com/robs12134/proxylens), an open-source local debugging proxy exposed as 32 MCP tools (plus a dark-mode Live Web Inspector on `:8889` and CLI).
>
> A few design choices driven by real pain points when letting coding agents debug network traffic:
>
> 1. **Filesystem-first captures for multi-MB responses:** Instead of returning 10 MB JSON blobs inside MCP tool outputs, every flow is decompressed (`gzip`/`br`/`zstd`), pretty-printed line-by-line into `response_body.txt` (so `grep -n` returns clean snippets instead of one 10 MB line), parsed into `response_dict.json`, and summarized into a compact `response_schema.json`. Agents inspect the schema first and query dot-paths (`data.items[0:5].id`, `**.token`) or run Python transform scripts over batches of flows.
> 2. **Charles-style selective SSL + stale tunnel flushing:** By default HTTPS stays in encrypted `CONNECT` passthrough so cert-pinned domains never break. Adding a host via `ssl_proxying` live-updates `tls_clienthello` and closes stale keep-alive passthrough tunnels for that host so Chrome immediately decrypts on the next reload without restarting the proxy or flushing `chrome://net-internals/#sockets`.
> 3. **Full Charles/Proxyman rule pipeline:** Map Local (file/dir/inline + CORS), Map Remote, Rewrite rules, live async Breakpoints with fail-safe timeouts, Python script hooks, Network Throttling (11 presets + custom), DNS Spoofing, Mirror, HAR 1.2 / cURL import & export.
> 4. **Multi-protocol wire decoders (zero extra deps):** MQTT 3.1.1/5.0 (TCP, MQTTS, MQTT-over-WS, including live topic wildcard `+`/`#` payload rewriting with varint Remaining Length recalculation), schemaless gRPC/Protobuf wire decoding, Socket.IO/Engine.IO, SignalR, GraphQL-WS, STOMP, Redis RESP, CoAP/UDP, DNS Proxy, and SOCKS5.
> 5. **Client QA helpers:** Isolated Google Chrome launcher using `--ignore-certificate-errors-spki-list` (never touches host OS cert stores), Android ADB reverse + `network_security_config.xml` generator, iOS Simulator `xcrun simctl keychain`, and an iOS `.mobileconfig` onboarding portal at `http://proxylens.local/ssl`.
>
> MIT licensed, Python 3.12+ (`mitmproxy` + `aiohttp`). Would love feedback from anyone using Charles, Proxyman, or mitmproxy with coding agents.

---

## 2. Reddit — `r/mcp` / `r/ClaudeAI` / `r/cursor`

**Title:**
`I built ProxyLens: an open-source Charles Proxy / Proxyman MCP server (32 tools, grep/dict capture store, Chrome + Mobile QA, MQTT/gRPC/DNS)`

**Body:**
> I wanted my coding agents to be able to do everything I normally click through in Charles Proxy and Proxyman — intercepting HTTPS selectively on specific endpoints, mocking APIs with Map Local, rewriting headers/bodies, throttling to 3G, and grepping huge API payloads without blowing up context.
>
> **Repo (MIT):** https://github.com/robs12134/proxylens
>
> **What's inside:**
> - **32 MCP tools** covering Selective SSL Proxying, Map Local/Remote, Rewrites, Live Breakpoints, Python Script Hooks, Network Throttling, DNS Spoofing, Mirror, HAR/cURL import-export, and Compose/Repeat load tests.
> - **Grep & Dictionary capture directory:** Auto-decompresses (`gzip`/`br`/`zstd`), pretty-prints bodies for `grep`, converts JSON/GraphQL/gRPC/SSE/HTML/XML/Forms/JWTs to `response_dict.json`, and builds compact `response_schema.json` so agents don't dump 10 MB responses into context.
> - **Embedded Live Web Inspector (`http://127.0.0.1:8889/`):** Watch live requests, `MAP LOCAL` / `REWRITE` / `THROTTLE` badges, and schemas alongside the agent.
> - **Multi-protocol support:** MQTT/MQTTS (with live topic wildcard rewriting), schemaless gRPC/Protobuf decoding, Socket.IO, GraphQL-WS, SignalR, STOMP, Redis RESP, CoAP/UDP, DNS Proxy, and SOCKS5.
> - **Zero-friction client setup:** Isolated proxied Chrome launcher (SPKI hash trust — doesn't touch OS root stores), Android Emulator/ADB setup, and iOS Simulator / `.mobileconfig` device portal.
>
> Feedback and PRs welcome!

---

## 3. Reddit — `r/androiddev` & `r/iOSProgramming`

**Title:**
`ProxyLens: Open-source Charles/Proxyman alternative with automated Android ADB / iOS Simulator & .mobileconfig setup + MCP control`

**Body:**
> Built an open-source local debugging proxy (**ProxyLens**, MIT) that automates the annoying parts of mobile HTTPS/gRPC/MQTT debugging — plus exposes 32 MCP tools so AI coding agents can mock/throttle endpoints while testing your app:
>
> - **Android Emulator & USB devices:** `proxylens mobile android_setup` configures `adb reverse` + global `http_proxy`, pushes the `.crt`, and prints the debug `network_security_config.xml`. Clean teardown with `android_reset`.
> - **iOS Simulator & physical devices:** Runs `xcrun simctl keychain booted add-root-cert` on macOS, or serves a one-tap `.mobileconfig` Apple Configuration Profile at `http://proxylens.local/ssl` (`http://chls.pro/ssl`).
> - **Mobile protocols:** Decodes gRPC/Protobuf without `.proto` files, MQTT/MQTTS (with topic wildcard mocking), Socket.IO, GraphQL-WS, and HTTP/2 + TLS 1.3.
> - **Live Web Inspector UI** at `http://127.0.0.1:8889/`.
>
> Repo: https://github.com/robs12134/proxylens

---

## 4. X (Twitter) & LinkedIn Post

> I open-sourced **ProxyLens** — an AI-native HTTP/HTTPS/MQTT/gRPC debugging proxy with full Charles Proxy & Proxyman parity (32 MCP tools + Live Web Inspector).
>
> Instead of dumping 15MB API payloads into LLM context, ProxyLens writes decompressed, pretty-printed bodies (`grep`-ready), normalized dicts, and compact schemas to disk.
>
> Features:
> - Selective SSL Proxying (zero restart, auto-flushes stale Chrome sockets)
> - Map Local, Map Remote, Rewrites, Live Breakpoints & 3G/4G/Offline Throttling
> - MQTT/MQTTS topic rewriting, schemaless gRPC/Protobuf, Socket.IO, CoAP, Redis, DNS Proxy & SOCKS5
> - Isolated Chrome launcher + Android ADB & iOS `.mobileconfig` setup
>
> MIT open source: https://github.com/robs12134/proxylens

---

## 5. MCP Directory Listing Snippet (Awesome Lists / Smithery / Glama / PulseMCP)

- **Name:** `ProxyLens`
- **Repository:** `https://github.com/robs12134/proxylens`
- **One-liner:** `Multi-protocol HTTP/HTTPS/HTTP2/WebSocket/MQTT/gRPC/DNS/SOCKS5 debugging proxy MCP server (32 tools) with full Charles Proxy & Proxyman parity, Live Web Inspector, filesystem grep/dict store, and Chrome/Android/iOS QA automation.`
- **Markdown Bullet (for Awesome MCP lists):**
  `- [robs12134/proxylens](https://github.com/robs12134/proxylens) 🐍 🏠 - Full Charles Proxy & Proxyman equivalent debugging proxy (32 MCP tools + Live Web Inspector) supporting selective SSL, Map Local/Remote, Rewrites, Breakpoints, Throttling, filesystem grep/dict capture, MQTT, gRPC, Socket.IO, DNS, CoAP, SOCKS5, and Chrome/Android/iOS setup.`
