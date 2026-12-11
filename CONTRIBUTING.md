# Contributing to ProxyLens

Thank you for considering contributing to **ProxyLens**! We welcome bug reports, feature proposals, documentation improvements, and pull requests.

## Development Setup

```bash
git clone https://github.com/robs12134/proxylens.git
cd proxylens
uv sync --python 3.12 --extra dev
```

## Running Tests

```bash
# Unit tests + real local HTTP/HTTPS/WebSocket proxy daemon integration tests
uv run pytest -v

# Live end-to-end Google Chrome verification (requires Google Chrome/Chromium)
uv run python tests/verify_chrome_live.py
```

## Architecture Map

| Module | Responsibility |
| :--- | :--- |
| `src/charles_mcp/daemon.py` | Background `mitmproxy` `DumpMaster` + localhost Control API & Live Web Inspector |
| `src/charles_mcp/addon.py` | Live interception hooks (`tls_clienthello`, DNS spoof, Map Local/Remote, Rewrites, Breakpoints, Throttling, WS/SSE) |
| `src/charles_mcp/rules.py` | Thread-safe persisted rule state & async `BreakpointCoordinator` |
| `src/charles_mcp/storage.py` | Filesystem-first session store (`flows/`, `by_host/`, `index.jsonl`, `grep`, structural `diff`) |
| `src/charles_mcp/dict_converter.py` | Multi-format payload -> dict & schema converters, dot-path queries, custom Python transform runner |
| `src/charles_mcp/ca.py` | Local Root CA lifecycle, SPKI SHA-256 computation, Android `.0`/`.crt`, iOS `.mobileconfig`, onboarding portal |
| `src/charles_mcp/mobile.py` | Android Emulator/ADB, iOS Simulator (`simctl`), iOS Device, and CLI env automation |
| `src/charles_mcp/chrome.py` | Isolated proxied Google Chrome launcher & CDP automation |
| `src/charles_mcp/dashboard.py` | Embedded dark-mode Live Web Inspector UI |
| `src/charles_mcp/server.py` | MCP JSON-RPC 2.0 stdio server (29 tools) |

## Pull Request Checklist

- All existing and new `pytest` tests pass (`uv run pytest -v`).
- Never commit generated CA private keys (`.pem`, `.key`) or local session captures.
- Keep MCP `stdout` strictly reserved for JSON-RPC frames (all daemon/proxy logs stay isolated in the daemon log file).
- Update `README.md` and `skills/proxylens/SKILL.md` if adding or modifying MCP tool schemas.
