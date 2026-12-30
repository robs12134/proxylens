# Security Policy

## Local-First Security Model

**ProxyLens** is engineered for local developer QA, API debugging, and automated agent testing with conservative, enterprise-friendly defaults:

- **Loopback-Only Binding & Control API Hardening:** Both the proxy listener (`127.0.0.1:8888`) and the Control Plane / Live Web Inspector (`127.0.0.1:8889`) bind exclusively to `127.0.0.1`. The Control API enforces `Host`, `Origin`, and `Sec-Fetch-Site` validation (blocking cross-site requests and DNS rebinding; custom reverse-proxy hostnames are opt-in via `CHARLES_MCP_CONTROL_ALLOWED_HOSTS`), requires a per-run random Bearer token stored `chmod 0600` in `daemon_state.json` for all mutating endpoints and `/breakpoints/pending`, enforces `Content-Type: application/json` on JSON POST routes, and refuses `script_hooks` modifications over HTTP. Set `CHARLES_MCP_CONTROL_AUTH_READS=1` to also require the Bearer token on read-only `/api/*` and `/rules` routes. Exposing the proxy to a LAN interface (e.g., for physical iOS/Android testing) requires explicit opt-in and works alongside an enforceable Client IP Access Control List (`network_routing(action="acl_set")`).
- **Selective SSL Proxying by Default:** HTTPS traffic is tunneled via encrypted `CONNECT` passthrough unless a host/port explicitly matches the `ssl_proxying` include list. Certificate-pinned third-party services remain untouched.
- **No Unsolicited System Trust-Store Mutation:** Chrome verification uses an isolated `--user-data-dir` profile with `--ignore-certificate-errors-spki-list=<CA_SPKI_SHA256>`, avoiding modifications to host OS root stores or personal browser profiles.
- **Private CA Isolation:** Generated Root CA private keys live strictly inside your local data directory (`~/.local/share/proxylens/ca/`), are excluded by `.gitignore`, and are never transmitted externally.
- **Zero Telemetry:** ProxyLens makes zero outbound analytics or phone-home requests.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in ProxyLens, please **do not** open a public GitHub issue. Report it privately using GitHub Security Advisories on [`robs12134/proxylens`](https://github.com/robs12134/proxylens/security/advisories/new) with reproduction steps and impact assessment. We aim to acknowledge reports within 48 hours.
