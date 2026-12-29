"""Multi-format HTTP payload -> Dictionary converter, schema summarizer, dot-path query & custom transform runner."""

from __future__ import annotations

import base64
import json
import re
import xml.etree.ElementTree as ET
from email.parser import BytesParser
from email.policy import default as email_default_policy
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from bs4 import BeautifulSoup

from .protocols.grpc_proto import decode_grpc_body, is_grpc_content_type
from .redaction import REDACTED_MARKER_RE


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def decode_jwt_unverified(token: str) -> dict[str, Any] | None:
    """Decode a JWT header & payload into a dictionary for debugging (non-cryptographic inspection)."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        if isinstance(header, dict) and isinstance(payload, dict):
            return {"header": header, "payload": payload, "signature_present": bool(parts[2])}
    except Exception:
        return None
    return None


def parse_headers_metadata(
    headers_list: list[tuple[str, str]],
    url_query: str = "",
) -> dict[str, Any]:
    """Convert raw header pairs into structured dict, multi-map, cookies, query_params, and decoded JWTs."""
    single: dict[str, str] = {}
    multi: dict[str, list[str]] = {}
    cookies: dict[str, str] = {}
    set_cookies: list[dict[str, Any]] = []
    jwt_decoded: list[dict[str, Any]] = []

    for k, v in headers_list:
        kl = k.lower()
        single[k] = v
        multi.setdefault(k, []).append(v)

        if kl == "cookie":
            for part in v.split(";"):
                if "=" in part:
                    ck, cv = part.split("=", 1)
                    cookies[ck.strip()] = cv.strip()
        elif kl == "set-cookie":
            segs = [s.strip() for s in v.split(";") if s.strip()]
            if segs and "=" in segs[0]:
                name, val = segs[0].split("=", 1)
                attrs: dict[str, Any] = {}
                for attr in segs[1:]:
                    if "=" in attr:
                        ak, av = attr.split("=", 1)
                        attrs[ak.strip()] = av.strip()
                    else:
                        attrs[attr] = True
                set_cookies.append({"name": name.strip(), "value": val.strip(), "attributes": attrs})
        elif kl in ("authorization", "x-auth-token", "x-access-token"):
            candidate = v
            if candidate.lower().startswith("bearer "):
                candidate = candidate[7:].strip()
            decoded = decode_jwt_unverified(candidate)
            if decoded:
                jwt_decoded.append({"header_name": k, **decoded})

    query_dict: dict[str, Any] = {}
    if url_query:
        parsed_q = parse_qs(url_query, keep_blank_values=True)
        for qk, qv in parsed_q.items():
            query_dict[qk] = qv[0] if len(qv) == 1 else qv

    return {
        "headers": single,
        "headers_multi": multi,
        "cookies": cookies,
        "set_cookies": set_cookies,
        "query_params": query_dict,
        "jwt_decoded": jwt_decoded,
    }


def _xml_element_to_dict(elem: ET.Element) -> Any:
    result: dict[str, Any] = {}
    if elem.attrib:
        result["@attributes"] = dict(elem.attrib)
    children = list(elem)
    text = (elem.text or "").strip()
    if not children:
        if result:
            if text:
                result["#text"] = text
            return result
        return text
    grouped: dict[str, list[Any]] = {}
    for child in children:
        tag = child.tag.split("}", 1)[-1] if "}" in child.tag else child.tag
        grouped.setdefault(tag, []).append(_xml_element_to_dict(child))
    for tag, items in grouped.items():
        result[tag] = items[0] if len(items) == 1 else items
    if text:
        result["#text"] = text
    return result


def parse_sse_events(text: str) -> dict[str, Any]:
    """Parse Server-Sent Events stream into a list of event dicts + merged content summary."""
    events: list[dict[str, Any]] = []
    cur_event: dict[str, Any] = {}
    data_lines: list[str] = []

    def flush() -> None:
        nonlocal cur_event, data_lines
        if cur_event or data_lines:
            raw_data = "\n".join(data_lines)
            entry: dict[str, Any] = {
                "event": cur_event.get("event", "message"),
                "id": cur_event.get("id"),
                "data_raw": raw_data,
            }
            if raw_data and raw_data != "[DONE]":
                try:
                    entry["data_json"] = json.loads(raw_data)
                except Exception:
                    pass
            events.append(entry)
            cur_event = {}
            data_lines = []

    for line in text.splitlines():
        if line == "":
            flush()
            continue
        if line.startswith(":"):
            continue
        if ":" in line:
            field_name, field_val = line.split(":", 1)
            field_val = field_val.lstrip(" ")
        else:
            field_name, field_val = line, ""
        if field_name == "data":
            data_lines.append(field_val)
        elif field_name in ("event", "id", "retry"):
            cur_event[field_name] = field_val
    flush()

    return {
        "_format": "sse",
        "event_count": len(events),
        "events": events,
    }


def parse_html_to_dict(text: str) -> dict[str, Any]:
    """Convert an HTML page into an agent-friendly structured dictionary."""
    soup = BeautifulSoup(text, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else None

    meta: dict[str, str] = {}
    for m in soup.find_all("meta"):
        key = m.get("name") or m.get("property") or m.get("http-equiv")
        val = m.get("content")
        if key and val is not None:
            meta[str(key)] = str(val)

    headings: list[dict[str, str]] = []
    for level in ("h1", "h2", "h3"):
        for h in soup.find_all(level)[:20]:
            t = h.get_text(" ", strip=True)
            if t:
                headings.append({"tag": level, "text": t})

    links = [
        {"text": a.get_text(" ", strip=True)[:120], "href": str(a.get("href", ""))}
        for a in soup.find_all("a", href=True)[:50]
    ]

    forms: list[dict[str, Any]] = []
    for f in soup.find_all("form")[:20]:
        inputs = [
            {
                "name": inp.get("name"),
                "type": inp.get("type", inp.name),
                "id": inp.get("id"),
            }
            for inp in f.find_all(["input", "select", "textarea", "button"])
        ]
        forms.append({"action": f.get("action"), "method": (f.get("method") or "GET").upper(), "inputs": inputs})

    json_ld: list[Any] = []
    inline_json_states: dict[str, Any] = {}
    for sc in soup.find_all("script"):
        stype = (sc.get("type") or "").lower()
        sid = sc.get("id") or ""
        raw_sc = (sc.string or sc.get_text() or "").strip()
        if not raw_sc:
            continue
        if "ld+json" in stype:
            try:
                json_ld.append(json.loads(raw_sc))
            except Exception:
                pass
        elif sid == "__NEXT_DATA__" or stype == "application/json":
            try:
                inline_json_states[sid or "application_json"] = json.loads(raw_sc)
            except Exception:
                pass

    text_content = soup.get_text("\n", strip=True)
    return {
        "_format": "html",
        "title": title,
        "meta": meta,
        "headings": headings,
        "links_count": len(soup.find_all("a", href=True)),
        "links_sample": links,
        "forms": forms,
        "json_ld": json_ld,
        "inline_json_states": inline_json_states,
        "text_preview": text_content[:2000],
        "text_length": len(text_content),
    }


def parse_multipart_to_dict(content: bytes, content_type: str) -> dict[str, Any]:
    """Parse multipart/form-data payload into fields dict and file descriptors."""
    raw_msg = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + content
    msg = BytesParser(policy=email_default_policy).parsebytes(raw_msg)
    fields: dict[str, Any] = {}
    files: list[dict[str, Any]] = []
    if msg.is_multipart():
        for part in msg.iter_parts():
            disp = part.get_content_disposition()
            name = part.get_param("name", header="content-disposition") or "unnamed"
            filename = part.get_filename()
            payload = part.get_payload(decode=True) or b""
            if filename:
                files.append(
                    {
                        "name": name,
                        "filename": filename,
                        "content_type": part.get_content_type(),
                        "size_bytes": len(payload),
                        "disposition": disp,
                    }
                )
            else:
                text_val = payload.decode("utf-8", errors="replace")
                if name in fields:
                    existing = fields[name]
                    if isinstance(existing, list):
                        existing.append(text_val)
                    else:
                        fields[name] = [existing, text_val]
                else:
                    fields[name] = text_val
    return {"_format": "multipart", "fields": fields, "files": files}


def body_to_text_and_dict(
    content: bytes,
    content_type: str | None = None,
) -> tuple[str | None, Any, str]:
    """
    Convert raw (already decompressed) HTTP body bytes into:
      (pretty_text_for_grep_or_None, structured_dict_or_json, detected_format)
    """
    if not content:
        return "", None, "empty"

    ct = (content_type or "").split(";", 1)[0].strip().lower()
    full_ct = content_type or ""

    # gRPC & gRPC-Web (Protobuf wire decoding -> structured dictionary!)
    if is_grpc_content_type(ct):
        parsed_grpc = decode_grpc_body(content, full_ct)
        return json.dumps(parsed_grpc, indent=2, ensure_ascii=False), parsed_grpc, "grpc"

    # Multipart form-data
    if ct.startswith("multipart/"):
        parsed = parse_multipart_to_dict(content, full_ct)
        return json.dumps(parsed, indent=2, ensure_ascii=False), parsed, "multipart"

    # Attempt UTF-8 decode for textual formats or auto-detected JSON
    is_likely_binary = any(
        ct.startswith(prefix)
        for prefix in ("image/", "audio/", "video/", "font/", "application/octet-stream", "application/pdf", "application/zip")
    )
    if is_likely_binary:
        summary = {
            "_format": "binary",
            "content_type": ct,
            "size_bytes": len(content),
            "base64_preview": base64.b64encode(content[:256]).decode("ascii"),
        }
        return None, summary, "binary"

    text = content.decode("utf-8", errors="replace")
    stripped = text.strip()

    # JSON / GraphQL / NDJSON
    if ct in ("application/json", "text/json") or ct.endswith("+json") or (
        not ct and stripped[:1] in ("{", "[")
    ):
        try:
            obj = json.loads(text)
            pretty = json.dumps(obj, indent=2, ensure_ascii=False)
            fmt = "json"
            if isinstance(obj, dict) and "query" in obj and (
                "variables" in obj or "operationName" in obj
            ):
                fmt = "graphql"
            elif isinstance(obj, dict) and obj.get("jsonrpc") == "2.0":
                fmt = "jsonrpc"
            elif isinstance(obj, list) and obj and isinstance(obj[0], dict) and obj[0].get("jsonrpc") == "2.0":
                fmt = "jsonrpc"
            return pretty, obj, fmt
        except Exception:
            pass

    if ct in ("application/x-ndjson", "application/jsonl", "application/jsonlines") or (
        "\n" in stripped and all(line.strip()[:1] in ("{", "[") for line in stripped.splitlines()[:5] if line.strip())
    ):
        items: list[Any] = []
        ok = True
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except Exception:
                ok = False
                break
        if ok and items:
            pretty = json.dumps(items, indent=2, ensure_ascii=False)
            return pretty, {"_format": "ndjson", "count": len(items), "items": items}, "ndjson"

    # Server-Sent Events
    if ct == "text/event-stream":
        parsed_sse = parse_sse_events(text)
        return text, parsed_sse, "sse"

    # URL-encoded form
    if ct == "application/x-www-form-urlencoded":
        parsed_form = parse_qs(text, keep_blank_values=True)
        normalized = {k: (v[0] if len(v) == 1 else v) for k, v in parsed_form.items()}
        return json.dumps(normalized, indent=2, ensure_ascii=False), normalized, "form_urlencoded"

    # HTML
    if ct in ("text/html", "application/xhtml+xml") or stripped.lower().startswith(("<!doctype html", "<html")):
        parsed_html = parse_html_to_dict(text)
        return text, parsed_html, "html"

    # XML
    if ct in ("application/xml", "text/xml") or ct.endswith("+xml") or stripped.startswith("<?xml"):
        try:
            root = ET.fromstring(text)
            tag = root.tag.split("}", 1)[-1] if "}" in root.tag else root.tag
            parsed_xml = {tag: _xml_element_to_dict(root)}
            return text, parsed_xml, "xml"
        except Exception:
            pass

    # GraphQL raw query
    if ct == "application/graphql":
        return text, {"_format": "graphql_raw", "query": text}, "graphql"

    # Generic text (JS, CSS, plain text, CSV)
    if "\x00" in text[:1024]:
        summary = {
            "_format": "binary",
            "content_type": ct or "unknown",
            "size_bytes": len(content),
            "base64_preview": base64.b64encode(content[:256]).decode("ascii"),
        }
        return None, summary, "binary"

    lines = text.splitlines()
    return (
        text,
        {
            "_format": "text",
            "content_type": ct or "text/plain",
            "line_count": len(lines),
            "char_count": len(text),
            "preview": text[:2000],
        },
        "text",
    )


def infer_schema(obj: Any, max_depth: int = 5, max_keys: int = 60, _depth: int = 0) -> Any:
    """Produce a compact structural type schema for arbitrarily huge JSON/dict payloads."""
    if _depth >= max_depth:
        if isinstance(obj, dict):
            return f"object({len(obj)} keys)"
        if isinstance(obj, list):
            return f"array(len={len(obj)})"
        return type(obj).__name__

    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "boolean"
    if isinstance(obj, int):
        return "integer"
    if isinstance(obj, float):
        return "number"
    if isinstance(obj, str):
        rm = REDACTED_MARKER_RE.match(obj)
        if rm:
            return f"string(redacted, type={rm.group(1)}, len={rm.group(2)})"
        if len(obj) <= 60:
            return f"string(example={obj!r})"
        return f"string(len={len(obj)}, prefix={obj[:40]!r}...)"
    if isinstance(obj, list):
        n = len(obj)
        if n == 0:
            return "array(len=0)"
        sample_schema = infer_schema(obj[0], max_depth=max_depth, max_keys=max_keys, _depth=_depth + 1)
        return {"_array_len": n, "item_schema": sample_schema}
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        keys = list(obj.keys())
        for k in keys[:max_keys]:
            out[str(k)] = infer_schema(obj[k], max_depth=max_depth, max_keys=max_keys, _depth=_depth + 1)
        if len(keys) > max_keys:
            out["_truncated_keys"] = len(keys) - max_keys
        return out
    return type(obj).__name__


def flatten_dict(obj: Any, prefix: str = "", max_items: int = 5000) -> dict[str, Any]:
    """Flatten nested dict/list structures into dot/bracket key paths (e.g. data.users[0].id)."""
    out: dict[str, Any] = {}

    def _walk(cur: Any, path: str) -> None:
        if len(out) >= max_items:
            return
        if isinstance(cur, dict):
            if not cur and path:
                out[path] = {}
                return
            for k, v in cur.items():
                nxt = f"{path}.{k}" if path else str(k)
                _walk(v, nxt)
        elif isinstance(cur, list):
            if not cur and path:
                out[path] = []
                return
            for idx, v in enumerate(cur):
                if len(out) >= max_items:
                    break
                nxt = f"{path}[{idx}]"
                _walk(v, nxt)
        else:
            out[path or "$"] = cur

    _walk(obj, prefix)
    return out


_TOKEN_RE = re.compile(r"(\*\*)|([^.\[\]]+)|\[(\*|\d*:\d*|\d+)\]")


def _recursive_find_key(obj: Any, target_key: str) -> list[Any]:
    results: list[Any] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == target_key or (target_key.endswith("*") and k.startswith(target_key[:-1])):
                results.append(v)
            results.extend(_recursive_find_key(v, target_key))
    elif isinstance(obj, list):
        for item in obj:
            results.extend(_recursive_find_key(item, target_key))
    return results


def query_dict(obj: Any, path: str) -> Any:
    """
    Query a nested dictionary/list using expressive dot/bracket syntax:
      - 'data.users[0].email'
      - 'data.users[0:5].name'
      - 'data.users[*].id'
      - '**.token' (recursive key search)
      - '$' or '' (root)
    """
    q = (path or "").strip()
    if q in ("", "$"):
        return obj
    if q.startswith("$."):
        q = q[2:]
    elif q.startswith("$"):
        q = q[1:]

    tokens: list[tuple[str, str]] = []
    for m in _TOKEN_RE.finditer(q):
        if m.group(1):
            tokens.append(("rec", "**"))
        elif m.group(2):
            tokens.append(("key", m.group(2)))
        elif m.group(3):
            tokens.append(("idx", m.group(3)))

    def _apply(cur: Any, idx: int) -> Any:
        if idx >= len(tokens):
            return cur
        kind, val = tokens[idx]

        if kind == "rec":
            if idx + 1 >= len(tokens):
                return cur
            _, next_key = tokens[idx + 1]
            found = _recursive_find_key(cur, next_key)
            if idx + 2 >= len(tokens):
                return found
            return [_apply(item, idx + 2) for item in found]

        if kind == "key":
            if isinstance(cur, dict):
                if val == "*":
                    return [_apply(v, idx + 1) for v in cur.values()]
                if val in cur:
                    return _apply(cur[val], idx + 1)
                return None
            if isinstance(cur, list):
                return [_apply(item, idx) for item in cur]
            return None

        if kind == "idx":
            if not isinstance(cur, list):
                return None
            if val == "*":
                return [_apply(item, idx + 1) for item in cur]
            if ":" in val:
                s_start, s_end = val.split(":", 1)
                start = int(s_start) if s_start else None
                end = int(s_end) if s_end else None
                sliced = cur[start:end]
                if idx + 1 >= len(tokens):
                    return sliced
                return [_apply(item, idx + 1) for item in sliced]
            pos = int(val)
            if -len(cur) <= pos < len(cur):
                return _apply(cur[pos], idx + 1)
            return None
        return None

    return _apply(obj, 0)


def run_transform_script(
    flows: list[dict[str, Any]],
    script_code: str | None = None,
    script_path: str | None = None,
) -> Any:
    """
    Execute a Python conversion script over one or more captured flow dicts.

    Supported entrypoints in script_code / script_path:
      - `def transform_all(flows: list[dict]) -> Any` (called once with all flows)
      - `def transform(flow: dict) -> Any` (called per flow; results returned as list or single value)
      - Or an inline expression if no `def ` is present (evaluated with `flow` / `flows`).
    """
    if script_path:
        code = Path(script_path).expanduser().read_text(encoding="utf-8")
    elif script_code:
        code = script_code
    else:
        raise ValueError("Provide either script_code or script_path")

    safe_globals: dict[str, Any] = {
        "__builtins__": __builtins__,
        "json": json,
        "re": re,
        "base64": base64,
        "flatten_dict": flatten_dict,
        "query_dict": query_dict,
        "infer_schema": infer_schema,
    }
    local_ns: dict[str, Any] = {}

    if "def transform" in code or "\n" in code.strip() or "=" in code:
        exec(compile(code, "<charles_transform>", "exec"), safe_globals, local_ns)
        if "transform_all" in local_ns and callable(local_ns["transform_all"]):
            return local_ns["transform_all"](flows)
        if "transform" in local_ns and callable(local_ns["transform"]):
            return [local_ns["transform"](f) for f in flows]
        if "result" in local_ns:
            return local_ns["result"]
        raise ValueError("Transform script must define `transform(flow)`, `transform_all(flows)`, or assign `result`.")

    # Single-line expression
    expr = compile(code.strip(), "<charles_transform_expr>", "eval")
    return [eval(expr, safe_globals, {"flow": f, "flows": flows}) for f in flows]
