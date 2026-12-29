"""Configurable secret & token redaction layer for persisted ProxyLens captures & MCP outputs.

Masks sensitive header values, cookies, query parameters, JSON/dict fields, and inline token
patterns (Bearer, Basic, JWTs, API keys) while preserving key paths, structural JSON types,
and byte lengths so coding agents can reason about auth/API schemas without seeing raw secrets.
"""

from __future__ import annotations

import copy
import fnmatch
import os
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


DEFAULT_REDACT_HEADERS: list[str] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-refresh-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-secret-key",
    "api-key",
    "apikey",
]

DEFAULT_REDACT_KEY_PATTERNS: list[str] = [
    "*token*",
    "*secret*",
    "*password*",
    "*passwd*",
    "*pwd*",
    "*api_key*",
    "*apikey*",
    "*private_key*",
    "*client_secret*",
    "*session_id*",
    "*sessionid*",
    "*auth_code*",
    "*authorization*",
    "*credit_card*",
    "*card_number*",
    "*cvv*",
]

DEFAULT_REDACT_QUERY_PARAMS: list[str] = [
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "auth",
    "sig",
    "signature",
    "jwt",
    "session_id",
]

REDACTED_MARKER_RE = re.compile(r"^\[REDACTED:([A-Za-z0-9_.-]+):len=(\d+)\]$")

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b")
_BEARER_RE = re.compile(r"\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})", re.IGNORECASE)
_BASIC_RE = re.compile(r"\b(Basic\s+)([A-Za-z0-9+/=]{8,})", re.IGNORECASE)
_PROVIDER_SECRET_RE = re.compile(
    r"\b("
    r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}"
    r")\b"
)


def default_redaction_config() -> dict[str, Any]:
    env_flag = os.environ.get("PROXYLENS_REDACT", os.environ.get("CHARLES_MCP_REDACT", "1")).strip().lower()
    enabled = env_flag not in ("0", "false", "no", "off")
    return {
        "enabled": enabled,
        "mask_headers": list(DEFAULT_REDACT_HEADERS),
        "mask_key_patterns": list(DEFAULT_REDACT_KEY_PATTERNS),
        "mask_query_params": list(DEFAULT_REDACT_QUERY_PARAMS),
        "mask_value_patterns": True,
        "redact_raw_files": True,
        "preserve_jwt_claims": False,
    }


def _placeholder(value: Any, kind: str | None = None) -> str:
    if isinstance(value, str):
        vkind = kind or "str"
        vlen = len(value)
    elif isinstance(value, bool):
        vkind = kind or "bool"
        vlen = len(str(value))
    elif isinstance(value, int):
        vkind = kind or "int"
        vlen = len(str(value))
    elif isinstance(value, float):
        vkind = kind or "float"
        vlen = len(str(value))
    elif value is None:
        return "[REDACTED:null:len=0]"
    else:
        raw = str(value)
        vkind = kind or type(value).__name__
        vlen = len(raw)
    return f"[REDACTED:{vkind}:len={vlen}]"


def is_redacted_marker(value: Any) -> bool:
    return isinstance(value, str) and bool(REDACTED_MARKER_RE.match(value))


def _matches_any_glob(name: str, patterns: list[str]) -> bool:
    low = name.lower()
    return any(fnmatch.fnmatch(low, pat.lower()) for pat in patterns)


def redact_inline_secrets(text: str, stats: dict[str, int] | None = None) -> str:
    """Mask inline Bearer tokens, Basic auth credentials, JWTs, and common provider API keys."""
    if not text:
        return text

    def _bump(key: str) -> None:
        if stats is not None:
            stats[key] = stats.get(key, 0) + 1

    def _sub_bearer(m: re.Match[str]) -> str:
        tok = m.group(2)
        if tok.startswith("[REDACTED:"):
            return m.group(0)
        _bump("inline_secrets_redacted")
        kind = "jwt" if _JWT_RE.fullmatch(tok) else "bearer"
        return f"{m.group(1)}[REDACTED:{kind}:len={len(tok)}]"

    def _sub_basic(m: re.Match[str]) -> str:
        tok = m.group(2)
        if tok.startswith("[REDACTED:"):
            return m.group(0)
        _bump("inline_secrets_redacted")
        return f"{m.group(1)}[REDACTED:basic:len={len(tok)}]"

    def _sub_jwt(m: re.Match[str]) -> str:
        tok = m.group(0)
        _bump("inline_secrets_redacted")
        return f"[REDACTED:jwt:len={len(tok)}]"

    def _sub_provider(m: re.Match[str]) -> str:
        tok = m.group(0)
        _bump("inline_secrets_redacted")
        return f"[REDACTED:secret:len={len(tok)}]"

    out = _BEARER_RE.sub(_sub_bearer, text)
    out = _BASIC_RE.sub(_sub_basic, out)
    out = _JWT_RE.sub(_sub_jwt, out)
    out = _PROVIDER_SECRET_RE.sub(_sub_provider, out)
    return out


def redact_url(url: str, config: dict[str, Any], stats: dict[str, int] | None = None) -> str:
    """Mask sensitive query parameter values in a URL while keeping param names intact."""
    if not url or not config.get("enabled", True):
        return url
    parsed = urlsplit(url)
    if not parsed.query:
        return url
    mask_params = {p.lower() for p in config.get("mask_query_params", DEFAULT_REDACT_QUERY_PARAMS)}
    mask_patterns = config.get("mask_key_patterns", DEFAULT_REDACT_KEY_PATTERNS)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    changed = False
    new_pairs: list[tuple[str, str]] = []
    for k, v in pairs:
        if k.lower() in mask_params or _matches_any_glob(k, mask_patterns):
            if v and not is_redacted_marker(v):
                changed = True
                if stats is not None:
                    stats["query_params_redacted"] = stats.get("query_params_redacted", 0) + 1
                new_pairs.append((k, _placeholder(v, "str")))
            else:
                new_pairs.append((k, v))
        elif config.get("mask_value_patterns", True):
            rv = redact_inline_secrets(v, stats)
            if rv != v:
                changed = True
            new_pairs.append((k, rv))
        else:
            new_pairs.append((k, v))
    if not changed:
        return url
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(new_pairs), parsed.fragment))


def redact_headers(
    headers_list: list[tuple[str, str]],
    config: dict[str, Any],
    stats: dict[str, int] | None = None,
) -> list[tuple[str, str]]:
    """Mask sensitive HTTP header values while preserving header names, cookie names, and auth scheme."""
    if not config.get("enabled", True):
        return list(headers_list)

    mask_hdrs = {h.lower() for h in config.get("mask_headers", DEFAULT_REDACT_HEADERS)}
    mask_patterns = config.get("mask_key_patterns", DEFAULT_REDACT_KEY_PATTERNS)
    mask_vals = bool(config.get("mask_value_patterns", True))
    out: list[tuple[str, str]] = []

    for k, v in headers_list:
        kl = k.lower()
        if kl == "cookie" and kl in mask_hdrs:
            parts = []
            for seg in v.split(";"):
                if "=" in seg:
                    ck, cv = seg.split("=", 1)
                    cv_s = cv.strip()
                    parts.append(f"{ck.strip()}={_placeholder(cv_s, 'cookie')}")
                elif seg.strip():
                    parts.append(seg.strip())
            if stats is not None:
                stats["headers_redacted"] = stats.get("headers_redacted", 0) + 1
            out.append((k, "; ".join(parts)))
        elif kl == "set-cookie" and kl in mask_hdrs:
            segs = [s.strip() for s in v.split(";") if s.strip()]
            if segs and "=" in segs[0]:
                ck, cv = segs[0].split("=", 1)
                segs[0] = f"{ck.strip()}={_placeholder(cv.strip(), 'cookie')}"
            if stats is not None:
                stats["headers_redacted"] = stats.get("headers_redacted", 0) + 1
            out.append((k, "; ".join(segs)))
        elif kl in ("authorization", "proxy-authorization") and kl in mask_hdrs:
            if " " in v.strip():
                scheme, rest = v.strip().split(" ", 1)
                rest_s = rest.strip()
                kind = "jwt" if _JWT_RE.fullmatch(rest_s) else scheme.lower()
                masked = f"{scheme} {_placeholder(rest_s, kind)}"
            else:
                masked = _placeholder(v.strip(), "auth")
            if stats is not None:
                stats["headers_redacted"] = stats.get("headers_redacted", 0) + 1
            out.append((k, masked))
        elif kl in mask_hdrs or _matches_any_glob(k, mask_patterns):
            if stats is not None:
                stats["headers_redacted"] = stats.get("headers_redacted", 0) + 1
            out.append((k, _placeholder(v, "str")))
        elif mask_vals:
            out.append((k, redact_inline_secrets(v, stats)))
        else:
            out.append((k, v))
    return out


def redact_dict(
    obj: Any,
    config: dict[str, Any],
    stats: dict[str, int] | None = None,
) -> Any:
    """Recursively redact sensitive fields in a dict/list while preserving paths, types, and lengths."""
    if not config.get("enabled", True):
        return obj

    key_patterns = config.get("mask_key_patterns", DEFAULT_REDACT_KEY_PATTERNS)
    mask_vals = bool(config.get("mask_value_patterns", True))

    def _walk(cur: Any) -> Any:
        if isinstance(cur, dict):
            out: dict[str, Any] = {}
            for k, v in cur.items():
                ks = str(k)
                if _matches_any_glob(ks, key_patterns):
                    if isinstance(v, (dict, list)):
                        # Keep container structure visible while masking leaf scalars inside
                        out[ks] = _mask_all_leaves(v)
                    elif v is None or is_redacted_marker(v):
                        out[ks] = v
                    else:
                        if stats is not None:
                            stats["fields_redacted"] = stats.get("fields_redacted", 0) + 1
                        kind = "jwt" if isinstance(v, str) and _JWT_RE.fullmatch(v.strip()) else None
                        out[ks] = _placeholder(v, kind)
                else:
                    out[ks] = _walk(v)
            return out
        if isinstance(cur, list):
            return [_walk(item) for item in cur]
        if isinstance(cur, str) and mask_vals:
            return redact_inline_secrets(cur, stats)
        return cur

    def _mask_all_leaves(cur: Any) -> Any:
        if isinstance(cur, dict):
            return {str(k): _mask_all_leaves(v) for k, v in cur.items()}
        if isinstance(cur, list):
            return [_mask_all_leaves(item) for item in cur]
        if cur is None or is_redacted_marker(cur):
            return cur
        if stats is not None:
            stats["fields_redacted"] = stats.get("fields_redacted", 0) + 1
        kind = "jwt" if isinstance(cur, str) and _JWT_RE.fullmatch(cur.strip()) else None
        return _placeholder(cur, kind)

    return _walk(obj)


def redact_header_metadata(
    hdr_meta: dict[str, Any],
    config: dict[str, Any],
    stats: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Redact parsed header metadata (headers, cookies, set_cookies, query_params, jwt_decoded)."""
    if not config.get("enabled", True):
        return hdr_meta
    out = copy.deepcopy(hdr_meta)
    # Re-redact query_params & jwt_decoded
    if isinstance(out.get("query_params"), dict):
        mask_params = {p.lower() for p in config.get("mask_query_params", DEFAULT_REDACT_QUERY_PARAMS)}
        key_patterns = config.get("mask_key_patterns", DEFAULT_REDACT_KEY_PATTERNS)
        new_q: dict[str, Any] = {}
        for k, v in out["query_params"].items():
            if k.lower() in mask_params or _matches_any_glob(k, key_patterns):
                if isinstance(v, list):
                    new_q[k] = [_placeholder(item, "str") if item else item for item in v]
                elif v:
                    new_q[k] = _placeholder(v, "str")
                else:
                    new_q[k] = v
                if stats is not None:
                    stats["query_params_redacted"] = stats.get("query_params_redacted", 0) + 1
            else:
                new_q[k] = redact_dict(v, config, stats)
        out["query_params"] = new_q

    if isinstance(out.get("jwt_decoded"), list) and not config.get("preserve_jwt_claims", False):
        redacted_jwts = []
        safe_claims = {"alg", "typ", "kid", "exp", "iat", "nbf", "iss", "aud"}
        for item in out["jwt_decoded"]:
            if not isinstance(item, dict):
                continue
            entry = {
                "header_name": item.get("header_name"),
                "header": item.get("header"),
                "signature_present": item.get("signature_present"),
                "redacted": True,
            }
            payload = item.get("payload")
            if isinstance(payload, dict):
                entry["payload"] = {
                    pk: (pv if pk.lower() in safe_claims else _placeholder(pv))
                    for pk, pv in payload.items()
                }
            redacted_jwts.append(entry)
        out["jwt_decoded"] = redacted_jwts
    return out
