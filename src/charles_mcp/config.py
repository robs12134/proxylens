"""Configuration, default paths, URL matchers, and Charles throttling presets."""

from __future__ import annotations

import fnmatch
import os
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit


DEFAULT_DATA_DIR = Path(
    os.environ.get("CHARLES_MCP_DATA_DIR", "~/.local/share/charles-proxy-mcp")
).expanduser()
DEFAULT_CACHE_DIR = Path(
    os.environ.get("CHARLES_MCP_CACHE_DIR", "~/.cache/charles-proxy-mcp")
).expanduser()

DEFAULT_PROXY_HOST = os.environ.get("CHARLES_MCP_HOST", "127.0.0.1")
DEFAULT_PROXY_PORT = int(os.environ.get("CHARLES_MCP_PORT", "8888"))
DEFAULT_CONTROL_HOST = "127.0.0.1"
DEFAULT_CONTROL_PORT = int(os.environ.get("CHARLES_MCP_CONTROL_PORT", "8889"))
DEFAULT_MAX_BODY_BYTES = int(os.environ.get("CHARLES_MCP_MAX_BODY_BYTES", str(25 * 1024 * 1024)))


# Built-in Charles Proxy / Proxyman network throttling presets
THROTTLE_PRESETS: dict[str, dict[str, Any]] = {
    "56k_modem": {
        "description": "56 kbps Modem",
        "download_kbps": 56.0,
        "upload_kbps": 33.6,
        "latency_ms": 250,
        "jitter_ms": 40,
        "error_rate_percent": 0.0,
    },
    "256k_isdn": {
        "description": "256 kbps ISDN / DSL",
        "download_kbps": 256.0,
        "upload_kbps": 128.0,
        "latency_ms": 150,
        "jitter_ms": 20,
        "error_rate_percent": 0.0,
    },
    "512k_adsl": {
        "description": "512 kbps ADSL",
        "download_kbps": 512.0,
        "upload_kbps": 256.0,
        "latency_ms": 120,
        "jitter_ms": 15,
        "error_rate_percent": 0.0,
    },
    "2m_adsl": {
        "description": "2 Mbps ADSL",
        "download_kbps": 2048.0,
        "upload_kbps": 512.0,
        "latency_ms": 80,
        "jitter_ms": 10,
        "error_rate_percent": 0.0,
    },
    "8m_adsl": {
        "description": "8 Mbps ADSL",
        "download_kbps": 8192.0,
        "upload_kbps": 1024.0,
        "latency_ms": 50,
        "jitter_ms": 5,
        "error_rate_percent": 0.0,
    },
    "3g_slow": {
        "description": "Slow 3G (Edge / Poor Mobile)",
        "download_kbps": 400.0,
        "upload_kbps": 200.0,
        "latency_ms": 400,
        "jitter_ms": 80,
        "error_rate_percent": 0.0,
    },
    "3g": {
        "description": "Standard 3G Mobile",
        "download_kbps": 1600.0,
        "upload_kbps": 768.0,
        "latency_ms": 200,
        "jitter_ms": 30,
        "error_rate_percent": 0.0,
    },
    "4g_lte": {
        "description": "4G / LTE Mobile",
        "download_kbps": 12000.0,
        "upload_kbps": 6000.0,
        "latency_ms": 60,
        "jitter_ms": 15,
        "error_rate_percent": 0.0,
    },
    "wifi_good": {
        "description": "Good Wi-Fi",
        "download_kbps": 30000.0,
        "upload_kbps": 15000.0,
        "latency_ms": 15,
        "jitter_ms": 5,
        "error_rate_percent": 0.0,
    },
    "wifi_lossy": {
        "description": "Lossy / Unstable Wi-Fi (5% error injection)",
        "download_kbps": 2000.0,
        "upload_kbps": 512.0,
        "latency_ms": 180,
        "jitter_ms": 120,
        "error_rate_percent": 5.0,
    },
    "offline": {
        "description": "Offline (100% failure / connection drop)",
        "download_kbps": 0.0,
        "upload_kbps": 0.0,
        "latency_ms": 0,
        "jitter_ms": 0,
        "error_rate_percent": 100.0,
    },
}


@dataclass
class AppPaths:
    """Resolved filesystem paths for charles-proxy-mcp runtime state."""

    data_dir: Path = field(default_factory=lambda: DEFAULT_DATA_DIR)
    cache_dir: Path = field(default_factory=lambda: DEFAULT_CACHE_DIR)

    @property
    def ca_dir(self) -> Path:
        return self.data_dir / "ca"

    @property
    def sessions_dir(self) -> Path:
        return self.data_dir / "sessions"

    @property
    def rules_file(self) -> Path:
        return self.data_dir / "rules.json"

    @property
    def state_file(self) -> Path:
        return self.data_dir / "daemon_state.json"

    @property
    def daemon_log(self) -> Path:
        return self.data_dir / "daemon.log"

    @property
    def chrome_profile_dir(self) -> Path:
        return self.cache_dir / "chrome-profile"

    @property
    def chrome_state_file(self) -> Path:
        return self.cache_dir / "chrome_state.json"

    def ensure(self) -> "AppPaths":
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.ca_dir.mkdir(parents=True, exist_ok=True)
        self.sessions_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        return self


def detect_lan_ip() -> str:
    """Detect the primary LAN IPv4 address for mobile device proxy instructions."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        hostname_ip = socket.gethostbyname(socket.gethostname())
        if hostname_ip and not hostname_ip.startswith("127."):
            return hostname_ip
    except OSError:
        pass
    return "127.0.0.1"


def normalize_host_pattern(pattern: str) -> tuple[str, str]:
    """Parse 'host[:port]' or 'https://host[:port]/...' into (host_glob, port_glob)."""
    raw = pattern.strip()
    if "://" in raw:
        parsed = urlsplit(raw)
        host = parsed.hostname or "*"
        port = str(parsed.port) if parsed.port else "*"
        return host.lower(), port
    if raw.startswith("[") and "]" in raw:
        # IPv6 literal [::1]:443
        end = raw.index("]")
        host = raw[1:end].lower()
        rest = raw[end + 1 :]
        port = rest[1:] if rest.startswith(":") else "*"
        return host, port or "*"
    if ":" in raw:
        host, port = raw.rsplit(":", 1)
        return (host.strip().lower() or "*"), (port.strip() or "*")
    return (raw.lower() or "*"), "*"


def match_host_port(host: str, port: int | str, pattern_host: str, pattern_port: str = "*") -> bool:
    """Check whether (host, port) matches a Charles-style wildcard pattern."""
    h = (host or "").lower().strip()
    p = str(port)
    ph = (pattern_host or "*").lower().strip()
    pp = str(pattern_port or "*").strip()

    if pp not in ("*", "") and not fnmatch.fnmatch(p, pp):
        return False

    if ph in ("*", ""):
        return True

    # Support *.example.com matching both sub.example.com and example.com if desired,
    # while keeping exact fnmatch behavior for standard globs.
    if fnmatch.fnmatch(h, ph):
        return True
    if ph.startswith("*.") and h == ph[2:]:
        return True
    return False


@dataclass
class MatchSpec:
    """Flexible Charles/Proxyman URL & request matcher."""

    url_pattern: str | None = None
    url_regex: str | None = None
    scheme: str | None = None
    host: str | None = None
    port: str | None = None
    path: str | None = None
    query: str | None = None
    method: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "MatchSpec":
        if not data:
            return cls()
        return cls(
            url_pattern=data.get("url_pattern") or data.get("url"),
            url_regex=data.get("url_regex"),
            scheme=data.get("scheme"),
            host=data.get("host"),
            port=str(data["port"]) if data.get("port") is not None else None,
            path=data.get("path"),
            query=data.get("query"),
            method=data.get("method"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            k: v
            for k, v in {
                "url_pattern": self.url_pattern,
                "url_regex": self.url_regex,
                "scheme": self.scheme,
                "host": self.host,
                "port": self.port,
                "path": self.path,
                "query": self.query,
                "method": self.method,
            }.items()
            if v is not None
        }

    def matches(
        self,
        *,
        method: str,
        url: str,
        scheme: str | None = None,
        host: str | None = None,
        port: int | None = None,
        path: str | None = None,
        query: str | None = None,
    ) -> bool:
        parsed = urlsplit(url)
        eff_scheme = (scheme or parsed.scheme or "").lower()
        eff_host = (host or parsed.hostname or "").lower()
        eff_port = port or parsed.port or (443 if eff_scheme == "https" else 80)
        eff_path = path if path is not None else (parsed.path or "/")
        eff_query = query if query is not None else (parsed.query or "")

        if self.method and self.method != "*":
            allowed_methods = [m.strip().upper() for m in self.method.split(",")]
            if method.upper() not in allowed_methods:
                return False

        if self.scheme and self.scheme != "*" and eff_scheme != self.scheme.lower():
            return False

        if self.host and not match_host_port(eff_host, eff_port, self.host, self.port or "*"):
            return False
        elif self.port and self.port != "*" and not fnmatch.fnmatch(str(eff_port), self.port):
            return False

        if self.path and self.path != "*":
            if self.path.startswith("regex:"):
                if not re.search(self.path[6:], eff_path):
                    return False
            elif not fnmatch.fnmatch(eff_path, self.path):
                # Allow "/api/*" to match "/api" as well when exact prefix without trailing slash
                if not (self.path.endswith("/*") and eff_path == self.path[:-2]):
                    return False

        if self.query and self.query != "*":
            if "=" in self.query and "*" not in self.query:
                expected = parse_qs(self.query, keep_blank_values=True)
                actual = parse_qs(eff_query, keep_blank_values=True)
                for k, vals in expected.items():
                    if k not in actual:
                        return False
                    if vals and vals != [""] and not any(v in actual[k] for v in vals):
                        return False
            elif not fnmatch.fnmatch(eff_query, self.query):
                return False

        if self.url_pattern and self.url_pattern != "*":
            # Support matching URLs with or without default port
            url_no_query = url.split("?", 1)[0]
            pat = self.url_pattern
            if not fnmatch.fnmatch(url, pat) and not fnmatch.fnmatch(url_no_query, pat):
                # Also match without explicit trailing slash difference
                if not (pat.endswith("/*") and url_no_query == pat[:-2]):
                    return False

        if self.url_regex:
            if not re.search(self.url_regex, url):
                return False

        return True
