"""Compose, Repeat, Repeat Advanced load tester, HAR 1.2 & cURL import/export, and code snippet generators."""

from __future__ import annotations

import asyncio
import base64
import json
import shlex
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from .ca import CAManager
from .storage import SessionStore


def _load_flow_for_replay(store: SessionStore, flow_id: str | int) -> dict[str, Any]:
    fdir = store.find_flow_dir(flow_id)
    meta = json.loads((fdir / "meta.json").read_text(encoding="utf-8"))
    req_hdrs = json.loads((fdir / "request_headers.json").read_text(encoding="utf-8")) if (fdir / "request_headers.json").is_file() else {"headers": {}}
    req_body = (fdir / "request_body.bin").read_bytes() if (fdir / "request_body.bin").is_file() else b""
    return {
        "meta": meta,
        "headers": dict(req_hdrs.get("headers", {})),
        "body": req_body,
    }


def _clean_replay_headers(headers: dict[str, str]) -> dict[str, str]:
    skip = {"content-length", "host", "connection", "proxy-connection", "transfer-encoding"}
    return {k: v for k, v in headers.items() if k.lower() not in skip}


async def send_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    query_params: dict[str, str] | None = None,
    body: bytes | str | dict[str, Any] | list[Any] | None = None,
    proxy_url: str | None = None,
    ca_cert_pem: str | Path | None = None,
    timeout: float = 30.0,
    follow_redirects: bool = False,
) -> dict[str, Any]:
    """Send a single HTTP/HTTPS request (optionally routed through the proxy)."""
    eff_url = url
    if query_params:
        parts = urlsplit(url)
        existing = dict(parse_qsl(parts.query, keep_blank_values=True))
        existing.update({k: str(v) for k, v in query_params.items()})
        eff_url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(existing), parts.fragment))

    req_headers = _clean_replay_headers(headers or {})
    content: bytes | None = None
    if isinstance(body, (dict, list)):
        content = json.dumps(body).encode("utf-8")
        if not any(k.lower() == "content-type" for k in req_headers):
            req_headers["Content-Type"] = "application/json"
    elif isinstance(body, str):
        content = body.encode("utf-8")
    elif isinstance(body, bytes):
        content = body

    verify: Any = True
    if proxy_url and ca_cert_pem and Path(ca_cert_pem).is_file():
        verify = str(ca_cert_pem)

    t0 = time.perf_counter()
    async with httpx.AsyncClient(
        proxy=proxy_url,
        verify=verify,
        timeout=timeout,
        follow_redirects=follow_redirects,
    ) as client:
        resp = await client.request(method.upper(), eff_url, headers=req_headers, content=content)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    resp_text = resp.text[:4000]
    parsed_json = None
    try:
        parsed_json = resp.json()
    except Exception:
        pass

    return {
        "method": method.upper(),
        "url": str(resp.url),
        "status_code": resp.status_code,
        "reason": resp.reason_phrase,
        "duration_ms": elapsed_ms,
        "response_headers": dict(resp.headers),
        "response_size": len(resp.content),
        "response_json": parsed_json,
        "response_preview": resp_text if parsed_json is None else None,
    }


async def compose_or_repeat(
    *,
    store: SessionStore,
    ca: CAManager,
    proxy_url: str | None,
    flow_id: str | int | None = None,
    method: str | None = None,
    url: str | None = None,
    headers: dict[str, str] | None = None,
    query_params: dict[str, str] | None = None,
    body: Any = None,
    iterations: int = 1,
    concurrency: int = 1,
    delay_ms: int = 0,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Compose a request, Repeat a flow, or Repeat Advanced (concurrent load test with latency percentiles)."""
    base_method = "GET"
    base_url = ""
    base_headers: dict[str, str] = {}
    base_body: Any = None

    if flow_id is not None:
        loaded = _load_flow_for_replay(store, flow_id)
        base_method = loaded["meta"]["method"]
        base_url = loaded["meta"]["url"]
        base_headers = loaded["headers"]
        base_body = loaded["body"]

    eff_method = (method or base_method).upper()
    eff_url = url or base_url
    if not eff_url:
        raise ValueError("Provide either 'url' or 'flow_id'")

    eff_headers = dict(base_headers)
    if headers:
        for k, v in headers.items():
            if v is None:
                eff_headers.pop(k, None)
            else:
                eff_headers[k] = str(v)

    eff_body = base_body if body is None else body
    ca_pem = ca.ca_cert_pem if ca.ca_cert_pem.is_file() else None

    if iterations <= 1:
        return await send_request(
            method=eff_method,
            url=eff_url,
            headers=eff_headers,
            query_params=query_params,
            body=eff_body,
            proxy_url=proxy_url,
            ca_cert_pem=ca_pem,
            timeout=timeout,
        )

    sem = asyncio.Semaphore(max(1, min(concurrency, 50)))
    results: list[dict[str, Any]] = []
    errors: list[str] = []

    async def _one(idx: int) -> None:
        async with sem:
            if delay_ms > 0 and idx > 0:
                await asyncio.sleep(delay_ms / 1000.0)
            try:
                r = await send_request(
                    method=eff_method,
                    url=eff_url,
                    headers=eff_headers,
                    query_params=query_params,
                    body=eff_body,
                    proxy_url=proxy_url,
                    ca_cert_pem=ca_pem,
                    timeout=timeout,
                )
                results.append(r)
            except Exception as exc:
                errors.append(str(exc))

    t_start = time.perf_counter()
    await asyncio.gather(*[_one(i) for i in range(iterations)])
    total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    durations = sorted(r["duration_ms"] for r in results)
    status_counts: dict[str, int] = {}
    for r in results:
        k = str(r["status_code"])
        status_counts[k] = status_counts.get(k, 0) + 1

    def _pct(vals: list[float], p: float) -> float:
        if not vals:
            return 0.0
        idx = min(len(vals) - 1, int(len(vals) * p))
        return round(vals[idx], 2)

    return {
        "method": eff_method,
        "url": eff_url,
        "iterations": iterations,
        "concurrency": concurrency,
        "succeeded": len(results),
        "failed": len(errors),
        "total_wall_ms": total_ms,
        "status_counts": status_counts,
        "latency_ms": {
            "min": round(durations[0], 2) if durations else 0.0,
            "p50": _pct(durations, 0.50),
            "p95": _pct(durations, 0.95),
            "p99": _pct(durations, 0.99),
            "max": round(durations[-1], 2) if durations else 0.0,
        },
        "errors_sample": errors[:10],
    }


def export_har(
    store: SessionStore,
    output_path: str | Path,
    *,
    host: str | None = None,
    flow_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Export captured flows from the active session into a standard HAR 1.2 file."""
    rows = store.load_index()
    entries: list[dict[str, Any]] = []
    allowed_ids = set(flow_ids) if flow_ids else None

    for r in rows:
        if r.get("method") == "CONNECT":
            continue
        if allowed_ids is not None and r["flow_id"] not in allowed_ids:
            continue
        if host and host.lower() not in (r.get("host") or "").lower():
            continue
        fdir = Path(r["flow_dir"])
        if not (fdir / "meta.json").is_file():
            continue

        meta = json.loads((fdir / "meta.json").read_text(encoding="utf-8"))
        req_h_doc = json.loads((fdir / "request_headers.json").read_text(encoding="utf-8")) if (fdir / "request_headers.json").is_file() else {}
        resp_h_doc = json.loads((fdir / "response_headers.json").read_text(encoding="utf-8")) if (fdir / "response_headers.json").is_file() else {}
        req_body = (fdir / "request_body.bin").read_bytes() if (fdir / "request_body.bin").is_file() else b""
        resp_body = (fdir / "response_body.bin").read_bytes() if (fdir / "response_body.bin").is_file() else b""

        def _har_headers(doc: dict[str, Any]) -> list[dict[str, str]]:
            out = []
            for k, vals in doc.get("headers_multi", {}).items():
                for v in vals:
                    out.append({"name": k, "value": v})
            return out

        query_string = [
            {"name": k, "value": v}
            for k, v in parse_qsl(meta.get("query", ""), keep_blank_values=True)
        ]

        try:
            resp_text = resp_body.decode("utf-8")
            resp_enc = None
        except UnicodeDecodeError:
            resp_text = base64.b64encode(resp_body).decode("ascii")
            resp_enc = "base64"

        req_entry: dict[str, Any] = {
            "method": meta["method"],
            "url": meta["url"],
            "httpVersion": meta.get("http_version", "HTTP/1.1"),
            "cookies": [{"name": k, "value": v} for k, v in req_h_doc.get("cookies", {}).items()],
            "headers": _har_headers(req_h_doc),
            "queryString": query_string,
            "headersSize": -1,
            "bodySize": len(req_body),
        }
        if req_body:
            req_entry["postData"] = {
                "mimeType": meta.get("request_content_type", "application/octet-stream"),
                "text": req_body.decode("utf-8", errors="replace"),
            }

        resp_content: dict[str, Any] = {
            "size": len(resp_body),
            "mimeType": meta.get("mime_type", "application/octet-stream"),
            "text": resp_text,
        }
        if resp_enc:
            resp_content["encoding"] = resp_enc

        entries.append(
            {
                "startedDateTime": meta.get("timestamp"),
                "time": meta.get("duration_ms", 0.0),
                "request": req_entry,
                "response": {
                    "status": meta.get("status_code") or 0,
                    "statusText": meta.get("reason", ""),
                    "httpVersion": meta.get("http_version", "HTTP/1.1"),
                    "cookies": [
                        {"name": c["name"], "value": c["value"]}
                        for c in resp_h_doc.get("set_cookies", [])
                    ],
                    "headers": _har_headers(resp_h_doc),
                    "content": resp_content,
                    "redirectURL": resp_h_doc.get("headers", {}).get("location", ""),
                    "headersSize": -1,
                    "bodySize": len(resp_body),
                },
                "cache": {},
                "timings": {
                    "send": 0,
                    "wait": meta.get("timings", {}).get("ttfb_ms", 0),
                    "receive": meta.get("duration_ms", 0),
                },
                "comment": meta.get("notes", ""),
            }
        )

    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {"name": "charles-proxy-mcp", "version": "1.0.0"},
            "entries": entries,
        }
    }
    dest = Path(output_path).expanduser().resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(har_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"exported_path": str(dest), "entry_count": len(entries)}


def import_har(store: SessionStore, har_path: str | Path, *, create_new_session: bool = False) -> dict[str, Any]:
    """Import any external HAR 1.2 file into a full grep- and dict-queryable session directory."""
    src = Path(har_path).expanduser().resolve()
    doc = json.loads(src.read_text(encoding="utf-8"))
    if create_new_session:
        store.create_session(name=f"har_{src.stem}")

    imported = 0
    for entry in doc.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        resp = entry.get("response", {})
        req_headers = [(h["name"], h["value"]) for h in req.get("headers", []) if "name" in h]
        resp_headers = [(h["name"], h["value"]) for h in resp.get("headers", []) if "name" in h]
        req_text = (req.get("postData") or {}).get("text", "")
        req_body = req_text.encode("utf-8") if isinstance(req_text, str) else b""

        content = resp.get("content") or {}
        raw_text = content.get("text") or ""
        if content.get("encoding") == "base64":
            try:
                resp_body = base64.b64decode(raw_text)
            except Exception:
                resp_body = raw_text.encode("utf-8")
        else:
            resp_body = raw_text.encode("utf-8")

        store.record_http_flow(
            method=req.get("method", "GET"),
            url=req.get("url", "http://unknown/"),
            http_version=req.get("httpVersion", "HTTP/1.1"),
            request_headers=req_headers,
            request_body=req_body,
            status_code=resp.get("status", 200),
            reason=resp.get("statusText", ""),
            response_headers=resp_headers,
            response_body=resp_body,
            duration_ms=float(entry.get("time") or 0.0),
            ssl_intercepted=str(req.get("url", "")).startswith("https://"),
            rules_applied=["imported_har"],
        )
        imported += 1

    return {"imported_count": imported, "session_dir": str(store.active_dir)}


def export_curl(store: SessionStore, flow_id: str | int) -> str:
    """Generate a clean executable cURL command from a captured flow."""
    loaded = _load_flow_for_replay(store, flow_id)
    meta = loaded["meta"]
    parts = ["curl", "-X", meta["method"], shlex.quote(meta["url"])]
    for k, v in _clean_replay_headers(loaded["headers"]).items():
        parts.extend(["-H", shlex.quote(f"{k}: {v}")])
    if loaded["body"]:
        body_str = loaded["body"].decode("utf-8", errors="replace")
        parts.extend(["--data-raw", shlex.quote(body_str)])
    return " \\\n  ".join(parts)


def parse_curl(curl_command: str) -> dict[str, Any]:
    """Parse a cURL command into method, url, headers, and body for Compose or Map Local."""
    tokens = shlex.split(curl_command.replace("\\\n", " "))
    method: str | None = None
    url: str | None = None
    headers: dict[str, str] = {}
    data_parts: list[str] = []

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "curl":
            i += 1
            continue
        if tok in ("-X", "--request") and i + 1 < len(tokens):
            method = tokens[i + 1].upper()
            i += 2
        elif tok in ("-H", "--header") and i + 1 < len(tokens):
            if ":" in tokens[i + 1]:
                k, v = tokens[i + 1].split(":", 1)
                headers[k.strip()] = v.strip()
            i += 2
        elif tok in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii") and i + 1 < len(tokens):
            data_parts.append(tokens[i + 1])
            i += 2
        elif tok in ("-A", "--user-agent") and i + 1 < len(tokens):
            headers["User-Agent"] = tokens[i + 1]
            i += 2
        elif tok in ("-b", "--cookie") and i + 1 < len(tokens):
            headers["Cookie"] = tokens[i + 1]
            i += 2
        elif tok.startswith("http://") or tok.startswith("https://"):
            url = tok
            i += 1
        elif tok == "--url" and i + 1 < len(tokens):
            url = tokens[i + 1]
            i += 2
        else:
            i += 1

    body = "&".join(data_parts) if data_parts else None
    if method is None:
        method = "POST" if body is not None else "GET"
    return {"method": method, "url": url, "headers": headers, "body": body}


def export_code_snippet(store: SessionStore, flow_id: str | int, language: str = "python") -> str:
    """Export a captured flow as runnable Python (httpx) or JavaScript (fetch) code."""
    loaded = _load_flow_for_replay(store, flow_id)
    meta = loaded["meta"]
    hdrs = _clean_replay_headers(loaded["headers"])
    body_text = loaded["body"].decode("utf-8", errors="replace") if loaded["body"] else None

    if language.lower() in ("js", "javascript", "fetch", "ts"):
        opts: dict[str, Any] = {"method": meta["method"], "headers": hdrs}
        if body_text is not None:
            opts["body"] = body_text
        return (
            f"const response = await fetch({json.dumps(meta['url'])}, "
            f"{json.dumps(opts, indent=2)});\n"
            f"console.log(response.status, await response.text());"
        )

    lines = [
        "import httpx",
        "",
        f"response = httpx.request(",
        f"    {meta['method']!r},",
        f"    {meta['url']!r},",
        f"    headers={json.dumps(hdrs, indent=4)},",
    ]
    if body_text is not None:
        lines.append(f"    content={body_text!r},")
    lines.extend([")", "print(response.status_code, response.text[:1000])"])
    return "\n".join(lines)
