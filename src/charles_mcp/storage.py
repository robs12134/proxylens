"""Filesystem-first session & flow store with Sequence/Structure views, grep, and structural diffing."""

from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .config import AppPaths
from .dict_converter import (
    body_to_text_and_dict,
    flatten_dict,
    infer_schema,
    parse_headers_metadata,
)
from .protocols.ws_subprotocols import decode_websocket_payload
from .redaction import (
    redact_dict,
    redact_header_metadata,
    redact_headers,
    redact_inline_secrets,
    redact_url,
)


def _slugify(value: str, max_len: int = 42) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip("/"))
    s = re.sub(r"_+", "_", s).strip("_")
    return (s or "root")[:max_len]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class SessionStore:
    """Manages filesystem-backed capture sessions designed for both MCP tools and raw grep/jq/scripts."""

    def __init__(self, paths: AppPaths, active_session: str | None = None) -> None:
        self.paths = paths.ensure()
        self._lock = threading.RLock()
        self._active_file = self.paths.data_dir / "active_session.json"
        self._active_dir: Path = self._init_active_session(active_session)

    def _init_active_session(self, requested: str | None) -> Path:
        if requested:
            p = self._resolve_session_path(requested)
            if p.is_dir():
                self._set_active_dir(p)
                return p
            return self.create_session(name=requested)["session_dir_path"]

        if self._active_file.is_file():
            try:
                data = json.loads(self._active_file.read_text(encoding="utf-8"))
                saved = Path(data["session_dir"])
                if saved.is_dir():
                    return saved
            except Exception:
                pass

        # Reuse latest existing session or create default
        existing = sorted(
            [d for d in self.paths.sessions_dir.iterdir() if d.is_dir() and not d.is_symlink()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if existing:
            self._set_active_dir(existing[0])
            return existing[0]
        return self.create_session(name="default")["session_dir_path"]

    def _resolve_session_path(self, name_or_path: str) -> Path:
        candidate = Path(name_or_path).expanduser()
        if candidate.is_absolute() or "/" in name_or_path:
            return candidate.resolve()
        return (self.paths.sessions_dir / name_or_path).resolve()

    def _set_active_dir(self, session_dir: Path) -> None:
        self._active_dir = session_dir
        self._active_file.write_text(
            json.dumps({"session_dir": str(session_dir), "session_id": session_dir.name}, indent=2) + "\n",
            encoding="utf-8",
        )
        current_link = self.paths.sessions_dir / "current"
        try:
            if current_link.is_symlink() or current_link.exists():
                current_link.unlink()
            current_link.symlink_to(session_dir)
        except OSError:
            pass

    @property
    def active_dir(self) -> Path:
        # Re-read active_session.json in case another process switched sessions
        if self._active_file.is_file():
            try:
                data = json.loads(self._active_file.read_text(encoding="utf-8"))
                saved = Path(data["session_dir"])
                if saved.is_dir():
                    self._active_dir = saved
            except Exception:
                pass
        return self._active_dir

    @property
    def index_path(self) -> Path:
        return self.active_dir / "index.jsonl"

    @property
    def flows_dir(self) -> Path:
        return self.active_dir / "flows"

    @property
    def by_host_dir(self) -> Path:
        return self.active_dir / "by_host"

    @property
    def mocks_dir(self) -> Path:
        return self.active_dir / "mocks"

    @property
    def mirror_dir(self) -> Path:
        return self.active_dir / "mirror"

    @property
    def transforms_dir(self) -> Path:
        return self.active_dir / "transforms"

    def create_session(self, name: str = "session", custom_dir: str | None = None) -> dict[str, Any]:
        with self._lock:
            ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            slug = _slugify(name, max_len=36)
            session_id = f"{ts}_{slug}"
            if custom_dir:
                sdir = Path(custom_dir).expanduser().resolve() / session_id
            else:
                sdir = self.paths.sessions_dir / session_id

            for sub in ("flows", "by_host", "mocks", "mirror", "transforms"):
                (sdir / sub).mkdir(parents=True, exist_ok=True)

            meta = {
                "session_id": session_id,
                "name": name,
                "created_at": _utc_now(),
                "session_dir": str(sdir),
                "seq_counter": 0,
            }
            (sdir / "session.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
            (sdir / "index.jsonl").touch(exist_ok=True)
            self._set_active_dir(sdir)
            return {**meta, "session_dir_path": sdir}

    def list_sessions(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        active = self.active_dir.resolve()
        candidates: list[Path] = []
        if self.paths.sessions_dir.is_dir():
            candidates.extend(
                d for d in self.paths.sessions_dir.iterdir() if d.is_dir() and not d.is_symlink()
            )
        if active.is_dir() and active not in [c.resolve() for c in candidates]:
            candidates.append(active)

        for d in sorted(candidates, key=lambda p: p.stat().st_mtime, reverse=True):
            meta_file = d / "session.json"
            meta = {}
            if meta_file.is_file():
                try:
                    meta = json.loads(meta_file.read_text(encoding="utf-8"))
                except Exception:
                    pass
            idx = d / "index.jsonl"
            flow_count = 0
            if idx.is_file():
                with idx.open("r", encoding="utf-8") as fh:
                    flow_count = sum(1 for line in fh if line.strip())
            out.append(
                {
                    "session_id": meta.get("session_id", d.name),
                    "name": meta.get("name", d.name),
                    "created_at": meta.get("created_at"),
                    "session_dir": str(d),
                    "flow_count": flow_count,
                    "active": d.resolve() == active,
                }
            )
        return out

    def switch_session(self, session_id_or_path: str) -> dict[str, Any]:
        with self._lock:
            target = self._resolve_session_path(session_id_or_path)
            if not target.is_dir():
                raise FileNotFoundError(f"Session directory not found: {target}")
            self._set_active_dir(target)
            return {"session_id": target.name, "session_dir": str(target), "active": True}

    def clear_active_session(self) -> dict[str, Any]:
        with self._lock:
            sdir = self.active_dir
            for sub in ("flows", "by_host", "transforms"):
                sub_p = sdir / sub
                if sub_p.is_dir():
                    shutil.rmtree(sub_p)
                sub_p.mkdir(parents=True, exist_ok=True)
            (sdir / "index.jsonl").write_text("", encoding="utf-8")
            meta_p = sdir / "session.json"
            if meta_p.is_file():
                meta = json.loads(meta_p.read_text(encoding="utf-8"))
                meta["seq_counter"] = 0
                meta["cleared_at"] = _utc_now()
                meta_p.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
            return {"cleared": True, "session_dir": str(sdir)}

    def delete_session(self, session_id_or_path: str) -> dict[str, Any]:
        with self._lock:
            target = self._resolve_session_path(session_id_or_path)
            if not target.is_dir():
                raise FileNotFoundError(f"Session not found: {target}")
            was_active = target.resolve() == self.active_dir.resolve()
            shutil.rmtree(target)
            if was_active:
                self.create_session(name="default")
            return {"deleted": str(target), "active_session_dir": str(self.active_dir)}

    def _next_seq(self, sdir: Path) -> int:
        meta_p = sdir / "session.json"
        meta: dict[str, Any] = {}
        if meta_p.is_file():
            try:
                meta = json.loads(meta_p.read_text(encoding="utf-8"))
            except Exception:
                meta = {}
        seq = int(meta.get("seq_counter", 0)) + 1
        meta["seq_counter"] = seq
        meta_p.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        return seq

    def _create_by_host_symlink(self, sdir: Path, host: str, flow_dir: Path, short_label: str) -> None:
        host_dir = sdir / "by_host" / _slugify(host or "unknown", max_len=80)
        host_dir.mkdir(parents=True, exist_ok=True)
        link_path = host_dir / short_label
        try:
            if link_path.is_symlink() or link_path.exists():
                link_path.unlink()
            rel_target = os.path.relpath(flow_dir, host_dir)
            link_path.symlink_to(rel_target)
        except OSError:
            pass

    def record_connect_passthrough(
        self,
        *,
        host: str,
        port: int,
        client_addr: str = "",
        sni: str | None = None,
        reason: str = "ssl_proxying_not_enabled",
    ) -> dict[str, Any]:
        """Record an encrypted HTTPS CONNECT passthrough tunnel without decrypting."""
        with self._lock:
            sdir = self.active_dir
            seq = self._next_seq(sdir)
            flow_id = f"f{seq:06d}_{uuid.uuid4().hex[:6]}"
            eff_host = sni or host or "unknown"
            dir_name = f"{seq:06d}_CONNECT_{_slugify(eff_host, 50)}_{port}"
            flow_dir = sdir / "flows" / dir_name
            flow_dir.mkdir(parents=True, exist_ok=True)

            ts = _utc_now()
            url = f"https://{eff_host}:{port}"
            meta = {
                "seq": seq,
                "flow_id": flow_id,
                "timestamp": ts,
                "method": "CONNECT",
                "scheme": "https",
                "host": eff_host,
                "port": port,
                "path": "",
                "query": "",
                "url": url,
                "status_code": 200,
                "reason": "Tunnel Established (SSL Passthrough)",
                "mime_type": "tunnel/tls",
                "ssl_intercepted": False,
                "passthrough_reason": reason,
                "client_addr": client_addr,
                "request_size": 0,
                "response_size": 0,
                "duration_ms": 0.0,
                "rules_applied": [],
                "tags": ["ssl-passthrough"],
                "notes": "",
                "flow_dir": str(flow_dir),
            }
            (flow_dir / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
            self._create_by_host_symlink(sdir, eff_host, flow_dir, f"{seq:06d}_CONNECT_{port}")

            index_row = {
                "seq": seq,
                "flow_id": flow_id,
                "ts": ts,
                "method": "CONNECT",
                "scheme": "https",
                "host": eff_host,
                "port": port,
                "path": "",
                "url": url,
                "status": 200,
                "mime": "tunnel/tls",
                "req_bytes": 0,
                "resp_bytes": 0,
                "duration_ms": 0.0,
                "ssl_intercepted": False,
                "rules_applied": [],
                "flow_dir": str(flow_dir),
            }
            with (sdir / "index.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(index_row, ensure_ascii=False) + "\n")
            return index_row

    def record_http_flow(
        self,
        *,
        flow_id: str | None = None,
        method: str,
        url: str,
        http_version: str = "HTTP/1.1",
        request_headers: list[tuple[str, str]],
        request_body: bytes,
        status_code: int | None,
        reason: str = "",
        response_headers: list[tuple[str, str]],
        response_body: bytes,
        duration_ms: float = 0.0,
        timings: dict[str, Any] | None = None,
        ssl_intercepted: bool = False,
        tls_info: dict[str, Any] | None = None,
        client_addr: str = "",
        server_addr: str = "",
        rules_applied: list[str] | None = None,
        error_message: str | None = None,
        max_body_bytes: int = 25 * 1024 * 1024,
        existing_flow_dir: Path | None = None,
        redaction_config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Persist a complete HTTP/HTTPS flow to the filesystem session store."""
        with self._lock:
            sdir = self.active_dir
            redact_on = bool(redaction_config and redaction_config.get("enabled", False))
            redact_stats: dict[str, int] = {}
            stored_url = redact_url(url, redaction_config, redact_stats) if redact_on and redaction_config else url
            parsed = urlsplit(stored_url)
            scheme = parsed.scheme or "http"
            host = parsed.hostname or "unknown"
            port = parsed.port or (443 if scheme == "https" else 80)
            path = parsed.path or "/"
            query = parsed.query or ""

            if existing_flow_dir and existing_flow_dir.is_dir():
                flow_dir = existing_flow_dir
                old_meta = json.loads((flow_dir / "meta.json").read_text(encoding="utf-8"))
                seq = old_meta["seq"]
                fid = old_meta["flow_id"]
            else:
                seq = self._next_seq(sdir)
                fid = flow_id or f"f{seq:06d}_{uuid.uuid4().hex[:6]}"
                dir_name = f"{seq:06d}_{method.upper()}_{_slugify(host, 36)}_{_slugify(path, 36)}"
                flow_dir = sdir / "flows" / dir_name
                flow_dir.mkdir(parents=True, exist_ok=True)

            req_ct = next((v for k, v in request_headers if k.lower() == "content-type"), "")
            resp_ct = next((v for k, v in response_headers if k.lower() == "content-type"), "")
            resp_mime = resp_ct.split(";", 1)[0].strip().lower() if resp_ct else ""

            req_truncated = len(request_body) > max_body_bytes
            resp_truncated = len(response_body) > max_body_bytes
            req_bytes = request_body[:max_body_bytes]
            resp_bytes = response_body[:max_body_bytes]

            # Parse raw headers before masking so JWT header metadata can be extracted safely
            raw_req_hdr_meta = parse_headers_metadata(request_headers, urlsplit(url).query or "")
            raw_resp_hdr_meta = parse_headers_metadata(response_headers)

            if redact_on and redaction_config:
                stored_req_headers = redact_headers(request_headers, redaction_config, redact_stats)
                stored_resp_headers = redact_headers(response_headers, redaction_config, redact_stats)
                req_hdr_meta = parse_headers_metadata(stored_req_headers, query)
                req_hdr_meta["jwt_decoded"] = raw_req_hdr_meta.get("jwt_decoded", [])
                req_hdr_meta = redact_header_metadata(req_hdr_meta, redaction_config, redact_stats)
                resp_hdr_meta = parse_headers_metadata(stored_resp_headers)
                resp_hdr_meta["jwt_decoded"] = raw_resp_hdr_meta.get("jwt_decoded", [])
                resp_hdr_meta = redact_header_metadata(resp_hdr_meta, redaction_config, redact_stats)
            else:
                stored_req_headers = request_headers
                stored_resp_headers = response_headers
                req_hdr_meta = raw_req_hdr_meta
                resp_hdr_meta = raw_resp_hdr_meta

            # Raw HTTP headers (grep-friendly)
            req_line = f"{method.upper()} {path}{('?' + query) if query else ''} {http_version}"
            req_raw = req_line + "\n" + "\n".join(f"{k}: {v}" for k, v in stored_req_headers) + "\n"
            (flow_dir / "request_raw.http").write_text(req_raw, encoding="utf-8")

            (flow_dir / "request_headers.json").write_text(
                json.dumps(req_hdr_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )

            resp_line = f"{http_version} {status_code or 0} {reason}"
            resp_raw = resp_line + "\n" + "\n".join(f"{k}: {v}" for k, v in stored_resp_headers) + "\n"
            (flow_dir / "response_raw.http").write_text(resp_raw, encoding="utf-8")

            (flow_dir / "response_headers.json").write_text(
                json.dumps(resp_hdr_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )

            # Bodies & automatic dictionary + schema conversion
            req_text, req_dict, req_fmt = body_to_text_and_dict(req_bytes, req_ct)
            if redact_on and redaction_config:
                if req_dict is not None:
                    req_dict = redact_dict(req_dict, redaction_config, redact_stats)
                if req_text is not None:
                    if req_fmt in ("json", "graphql", "jsonrpc", "form_urlencoded", "multipart", "grpc") and req_dict is not None:
                        req_text = json.dumps(req_dict, indent=2, ensure_ascii=False)
                    elif redaction_config.get("mask_value_patterns", True):
                        req_text = redact_inline_secrets(req_text, redact_stats)
                if redaction_config.get("redact_raw_files", True) and req_text is not None:
                    req_bytes_to_write = req_text.encode("utf-8")
                else:
                    req_bytes_to_write = req_bytes
            else:
                req_bytes_to_write = req_bytes

            (flow_dir / "request_body.bin").write_bytes(req_bytes_to_write)
            if req_text is not None:
                (flow_dir / "request_body.txt").write_text(req_text, encoding="utf-8")
            if req_dict is not None:
                (flow_dir / "request_dict.json").write_text(
                    json.dumps(req_dict, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                )

            resp_text, resp_dict, resp_fmt = body_to_text_and_dict(resp_bytes, resp_ct)
            if redact_on and redaction_config:
                if resp_dict is not None:
                    resp_dict = redact_dict(resp_dict, redaction_config, redact_stats)
                if resp_text is not None:
                    if resp_fmt in ("json", "graphql", "jsonrpc", "form_urlencoded", "multipart", "grpc") and resp_dict is not None:
                        resp_text = json.dumps(resp_dict, indent=2, ensure_ascii=False)
                    elif redaction_config.get("mask_value_patterns", True):
                        resp_text = redact_inline_secrets(resp_text, redact_stats)
                if redaction_config.get("redact_raw_files", True) and resp_text is not None:
                    resp_bytes_to_write = resp_text.encode("utf-8")
                else:
                    resp_bytes_to_write = resp_bytes
            else:
                resp_bytes_to_write = resp_bytes

            (flow_dir / "response_body.bin").write_bytes(resp_bytes_to_write)
            if resp_text is not None:
                (flow_dir / "response_body.txt").write_text(resp_text, encoding="utf-8")
            if resp_dict is not None:
                (flow_dir / "response_dict.json").write_text(
                    json.dumps(resp_dict, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                )
                schema = infer_schema(resp_dict)
                (flow_dir / "response_schema.json").write_text(
                    json.dumps(schema, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                )
            if resp_fmt == "sse" and isinstance(resp_dict, dict):
                with (flow_dir / "sse_events.jsonl").open("w", encoding="utf-8") as sfh:
                    for ev in resp_dict.get("events", []):
                        sfh.write(json.dumps(ev, ensure_ascii=False) + "\n")

            ts = _utc_now()
            files_map = {
                "meta": str(flow_dir / "meta.json"),
                "request_raw": str(flow_dir / "request_raw.http"),
                "request_headers": str(flow_dir / "request_headers.json"),
                "request_body_bin": str(flow_dir / "request_body.bin"),
                "request_body_txt": str(flow_dir / "request_body.txt") if req_text is not None else None,
                "request_dict": str(flow_dir / "request_dict.json") if req_dict is not None else None,
                "response_raw": str(flow_dir / "response_raw.http"),
                "response_headers": str(flow_dir / "response_headers.json"),
                "response_body_bin": str(flow_dir / "response_body.bin"),
                "response_body_txt": str(flow_dir / "response_body.txt") if resp_text is not None else None,
                "response_dict": str(flow_dir / "response_dict.json") if resp_dict is not None else None,
                "response_schema": str(flow_dir / "response_schema.json") if resp_dict is not None else None,
            }

            meta = {
                "seq": seq,
                "flow_id": fid,
                "timestamp": ts,
                "method": method.upper(),
                "http_version": http_version,
                "scheme": scheme,
                "host": host,
                "port": port,
                "path": path,
                "query": query,
                "url": stored_url,
                "status_code": status_code,
                "reason": reason,
                "request_content_type": req_ct,
                "response_content_type": resp_ct,
                "mime_type": resp_mime,
                "request_format": req_fmt,
                "response_format": resp_fmt,
                "request_size": len(request_body),
                "response_size": len(response_body),
                "request_truncated": req_truncated,
                "response_truncated": resp_truncated,
                "duration_ms": round(duration_ms, 2),
                "timings": timings or {},
                "ssl_intercepted": ssl_intercepted,
                "tls_info": tls_info or {},
                "client_addr": client_addr,
                "server_addr": server_addr,
                "rules_applied": rules_applied or [],
                "redacted": redact_on,
                "redaction_stats": redact_stats if redact_on else {},
                "error": error_message,
                "tags": [],
                "notes": "",
                "flow_dir": str(flow_dir),
                "files": files_map,
            }
            (flow_dir / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            self._create_by_host_symlink(
                sdir, host, flow_dir, f"{seq:06d}_{method.upper()}_{_slugify(path, 36)}"
            )

            index_row = {
                "seq": seq,
                "flow_id": fid,
                "ts": ts,
                "method": method.upper(),
                "scheme": scheme,
                "host": host,
                "port": port,
                "path": path,
                "url": stored_url,
                "status": status_code,
                "mime": resp_mime,
                "req_bytes": len(request_body),
                "resp_bytes": len(response_body),
                "duration_ms": round(duration_ms, 2),
                "ssl_intercepted": ssl_intercepted,
                "redacted": redact_on,
                "rules_applied": rules_applied or [],
                "error": error_message,
                "flow_dir": str(flow_dir),
            }
            if not existing_flow_dir:
                with (sdir / "index.jsonl").open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(index_row, ensure_ascii=False) + "\n")
            return index_row

    def append_websocket_frame(
        self,
        flow_dir: str | Path,
        *,
        direction: str,
        is_text: bool,
        content: bytes,
        rules_applied: list[str] | None = None,
    ) -> dict[str, Any]:
        """Append a live WebSocket message frame (with Socket.IO/SignalR/GraphQL-WS/STOMP/MQTT-WS auto-decoding)."""
        fdir = Path(flow_dir)
        fdir.mkdir(parents=True, exist_ok=True)
        entry: dict[str, Any] = {
            "ts": _utc_now(),
            "direction": direction,
            "is_text": is_text,
            "size_bytes": len(content),
        }
        if rules_applied:
            entry["rules_applied"] = rules_applied
        decoded = decode_websocket_payload(content, is_text)
        if decoded:
            entry["subprotocol"] = decoded.get("subprotocol")
            entry["decoded"] = decoded
        if is_text:
            text = content.decode("utf-8", errors="replace")
            entry["text"] = text
            try:
                entry["parsed_dict"] = json.loads(text)
            except Exception:
                pass
        else:
            import base64

            entry["base64"] = base64.b64encode(content[:1024]).decode("ascii")
        with self._lock:
            with (fdir / "websocket_frames.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def start_protocol_flow(
        self,
        *,
        protocol: str,
        transport: str,
        host: str,
        port: int,
        client_addr: str = "",
        ssl_intercepted: bool = False,
        rules_applied: list[str] | None = None,
    ) -> dict[str, Any]:
        """Create a filesystem flow directory and index entry for a non-HTTP protocol connection (MQTT/Redis/CoAP/TCP/UDP)."""
        with self._lock:
            sdir = self.active_dir
            seq = self._next_seq(sdir)
            flow_id = f"f{seq:06d}_{uuid.uuid4().hex[:6]}"
            proto_upper = protocol.upper()
            dir_name = f"{seq:06d}_{proto_upper}_{_slugify(host, 40)}_{port}"
            flow_dir = sdir / "flows" / dir_name
            flow_dir.mkdir(parents=True, exist_ok=True)

            ts = _utc_now()
            url = f"{protocol.lower()}://{host}:{port}"
            meta = {
                "seq": seq,
                "flow_id": flow_id,
                "timestamp": ts,
                "method": proto_upper,
                "protocol": protocol.lower(),
                "transport": transport.lower(),
                "scheme": protocol.lower(),
                "host": host,
                "port": port,
                "path": "",
                "query": "",
                "url": url,
                "status_code": 200,
                "reason": f"{proto_upper} Stream",
                "mime_type": f"protocol/{protocol.lower()}",
                "ssl_intercepted": ssl_intercepted,
                "client_addr": client_addr,
                "request_size": 0,
                "response_size": 0,
                "duration_ms": 0.0,
                "rules_applied": rules_applied or [],
                "tags": [protocol.lower(), transport.lower()],
                "notes": "",
                "flow_dir": str(flow_dir),
                "files": {
                    "meta": str(flow_dir / "meta.json"),
                    "protocol_frames": str(flow_dir / "protocol_frames.jsonl"),
                },
            }
            (flow_dir / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            (flow_dir / "protocol_frames.jsonl").touch(exist_ok=True)
            self._create_by_host_symlink(sdir, host, flow_dir, f"{seq:06d}_{proto_upper}_{port}")

            index_row = {
                "seq": seq,
                "flow_id": flow_id,
                "ts": ts,
                "method": proto_upper,
                "protocol": protocol.lower(),
                "scheme": protocol.lower(),
                "host": host,
                "port": port,
                "path": "",
                "url": url,
                "status": 200,
                "mime": f"protocol/{protocol.lower()}",
                "req_bytes": 0,
                "resp_bytes": 0,
                "duration_ms": 0.0,
                "ssl_intercepted": ssl_intercepted,
                "rules_applied": rules_applied or [],
                "flow_dir": str(flow_dir),
            }
            with (sdir / "index.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(index_row, ensure_ascii=False) + "\n")
            return index_row

    def append_protocol_frame(
        self,
        flow_dir: str | Path,
        *,
        direction: str,
        protocol: str,
        decoded: dict[str, Any],
        size_bytes: int,
        rules_applied: list[str] | None = None,
    ) -> dict[str, Any]:
        """Append a decoded TCP/TLS/UDP/MQTT/Redis/CoAP frame to protocol_frames.jsonl and keep response_body.txt/dict synced."""
        fdir = Path(flow_dir)
        fdir.mkdir(parents=True, exist_ok=True)
        entry: dict[str, Any] = {
            "ts": _utc_now(),
            "direction": direction,
            "protocol": protocol.lower(),
            "size_bytes": size_bytes,
            "decoded": decoded,
        }
        if rules_applied:
            entry["rules_applied"] = rules_applied
        with self._lock:
            pfile = fdir / "protocol_frames.jsonl"
            with pfile.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            # Also maintain grep-friendly & Inspector-friendly pretty text + dict snapshot
            all_frames = [json.loads(l) for l in pfile.read_text(encoding="utf-8").splitlines() if l.strip()]
            pretty = json.dumps(all_frames, indent=2, ensure_ascii=False)
            (fdir / "response_body.txt").write_text(pretty + "\n", encoding="utf-8")
            summary_dict = {"_format": protocol.lower(), "frame_count": len(all_frames), "frames": all_frames}
            (fdir / "response_dict.json").write_text(json.dumps(summary_dict, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            (fdir / "response_schema.json").write_text(
                json.dumps(infer_schema(summary_dict), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
            meta_p = fdir / "meta.json"
            if meta_p.is_file():
                meta = json.loads(meta_p.read_text(encoding="utf-8"))
                if direction == "client->server":
                    meta["request_size"] = int(meta.get("request_size", 0)) + size_bytes
                else:
                    meta["response_size"] = int(meta.get("response_size", 0)) + size_bytes
                if rules_applied:
                    meta["rules_applied"] = sorted(set(meta.get("rules_applied", [])) | set(rules_applied))
                meta["frame_count"] = len(all_frames)
                meta_p.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return entry

    def record_dns_flow(
        self,
        *,
        qname: str,
        qtype: str,
        answers: list[dict[str, Any]],
        response_code: str = "NOERROR",
        duration_ms: float = 0.0,
        client_addr: str = "",
        rules_applied: list[str] | None = None,
    ) -> dict[str, Any]:
        """Persist a captured DNS Proxy query/response into the session store."""
        payload = {
            "_format": "dns",
            "query": {"name": qname, "type": qtype},
            "response_code": response_code,
            "answers": answers,
        }
        return self.record_http_flow(
            method="DNS",
            url=f"dns://{qname}/{qtype}",
            http_version="DNS",
            request_headers=[("Query-Name", qname), ("Query-Type", qtype)],
            request_body=json.dumps({"name": qname, "type": qtype}).encode("utf-8"),
            status_code=200 if response_code == "NOERROR" else 404,
            reason=response_code,
            response_headers=[("Content-Type", "application/json")],
            response_body=json.dumps(payload, indent=2).encode("utf-8"),
            duration_ms=duration_ms,
            ssl_intercepted=False,
            client_addr=client_addr,
            rules_applied=rules_applied,
        )

    def load_index(self, session_dir: Path | None = None) -> list[dict[str, Any]]:
        sdir = session_dir or self.active_dir
        idx = sdir / "index.jsonl"
        if not idx.is_file():
            return []
        rows: list[dict[str, Any]] = []
        with idx.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except Exception:
                    continue
        return rows

    def find_flow_dir(self, flow_id_or_seq: str | int) -> Path:
        rows = self.load_index()
        key = str(flow_id_or_seq).strip()
        for row in reversed(rows):
            if row.get("flow_id") == key or str(row.get("seq")) == key:
                return Path(row["flow_dir"])
        # Allow passing direct path
        p = Path(key).expanduser()
        if p.is_dir() and (p / "meta.json").is_file():
            return p
        raise FileNotFoundError(f"Flow '{flow_id_or_seq}' not found in active session {self.active_dir}")

    def list_sequence(
        self,
        *,
        host: str | None = None,
        url_regex: str | None = None,
        method: str | None = None,
        status: int | None = None,
        status_min: int | None = None,
        status_max: int | None = None,
        mime: str | None = None,
        ssl_only: bool | None = None,
        modified_only: bool = False,
        min_duration_ms: float | None = None,
        focused_hosts: list[str] | None = None,
        limit: int = 50,
        offset: int = 0,
        reverse: bool = True,
    ) -> dict[str, Any]:
        rows = self.load_index()
        filtered: list[dict[str, Any]] = []
        url_re = re.compile(url_regex) if url_regex else None

        for r in rows:
            if host and host.lower() not in (r.get("host") or "").lower():
                continue
            if focused_hosts:
                rh = (r.get("host") or "").lower()
                if not any(fh.lower() in rh for fh in focused_hosts):
                    continue
            if method and (r.get("method") or "").upper() != method.upper():
                continue
            st = r.get("status")
            if status is not None and st != status:
                continue
            if status_min is not None and (st is None or st < status_min):
                continue
            if status_max is not None and (st is None or st > status_max):
                continue
            if mime and mime.lower() not in (r.get("mime") or "").lower():
                continue
            if ssl_only is True and not r.get("ssl_intercepted"):
                continue
            if modified_only and not r.get("rules_applied"):
                continue
            if min_duration_ms is not None and (r.get("duration_ms") or 0) < min_duration_ms:
                continue
            if url_re and not url_re.search(r.get("url") or ""):
                continue
            filtered.append(r)

        if reverse:
            filtered.reverse()

        total = len(filtered)
        page = filtered[offset : offset + limit]
        return {
            "session_dir": str(self.active_dir),
            "total_matching": total,
            "offset": offset,
            "limit": limit,
            "flows": page,
        }

    def get_structure(self, focused_hosts: list[str] | None = None) -> dict[str, Any]:
        """Build Charles-style Structure View grouped by scheme://host -> path with stats."""
        rows = self.load_index()
        hosts: dict[str, dict[str, Any]] = {}
        for r in rows:
            h = r.get("host") or "unknown"
            if focused_hosts and not any(fh.lower() in h.lower() for fh in focused_hosts):
                continue
            key = f"{r.get('scheme', 'http')}://{h}"
            bucket = hosts.setdefault(
                key,
                {
                    "host": h,
                    "scheme": r.get("scheme", "http"),
                    "count": 0,
                    "errors": 0,
                    "ssl_intercepted": 0,
                    "ssl_passthrough": 0,
                    "total_resp_bytes": 0,
                    "durations": [],
                    "paths": {},
                },
            )
            bucket["count"] += 1
            st = r.get("status")
            if st is None or st >= 400 or r.get("error"):
                bucket["errors"] += 1
            if r.get("method") == "CONNECT" and not r.get("ssl_intercepted"):
                bucket["ssl_passthrough"] += 1
            elif r.get("ssl_intercepted"):
                bucket["ssl_intercepted"] += 1
            bucket["total_resp_bytes"] += int(r.get("resp_bytes") or 0)
            bucket["durations"].append(float(r.get("duration_ms") or 0.0))

            p = r.get("path") or "/"
            p_info = bucket["paths"].setdefault(p, {"count": 0, "methods": set(), "statuses": set()})
            p_info["count"] += 1
            p_info["methods"].add(r.get("method", ""))
            if st is not None:
                p_info["statuses"].add(st)

        result_hosts: list[dict[str, Any]] = []
        for origin, b in sorted(hosts.items(), key=lambda kv: kv[1]["count"], reverse=True):
            durs = sorted(b["durations"])
            avg_ms = round(sum(durs) / len(durs), 2) if durs else 0.0
            p95_ms = round(durs[int(len(durs) * 0.95)], 2) if durs else 0.0
            paths_list = [
                {
                    "path": p,
                    "count": info["count"],
                    "methods": sorted(info["methods"]),
                    "statuses": sorted(info["statuses"]),
                }
                for p, info in sorted(b["paths"].items(), key=lambda kv: kv[1]["count"], reverse=True)
            ]
            result_hosts.append(
                {
                    "origin": origin,
                    "host": b["host"],
                    "count": b["count"],
                    "errors": b["errors"],
                    "ssl_intercepted": b["ssl_intercepted"],
                    "ssl_passthrough": b["ssl_passthrough"],
                    "total_resp_bytes": b["total_resp_bytes"],
                    "avg_duration_ms": avg_ms,
                    "p95_duration_ms": p95_ms,
                    "paths": paths_list[:40],
                }
            )
        return {"session_dir": str(self.active_dir), "host_count": len(result_hosts), "hosts": result_hosts}

    def get_flow(
        self,
        flow_id_or_seq: str | int,
        *,
        include_headers: bool = True,
        include_schema: bool = True,
        body_start_line: int = 1,
        body_max_lines: int = 80,
        body_target: str = "response",
    ) -> dict[str, Any]:
        """Inspect a flow safely without overflowing context on huge bodies."""
        fdir = self.find_flow_dir(flow_id_or_seq)
        meta = json.loads((fdir / "meta.json").read_text(encoding="utf-8"))
        out: dict[str, Any] = {"meta": meta}

        if include_headers:
            for name in ("request_headers.json", "response_headers.json"):
                p = fdir / name
                if p.is_file():
                    out[name.replace(".json", "")] = json.loads(p.read_text(encoding="utf-8"))

        if include_schema:
            sp = fdir / "response_schema.json"
            if sp.is_file():
                out["response_schema"] = json.loads(sp.read_text(encoding="utf-8"))

        body_file = fdir / ("request_body.txt" if body_target == "request" else "response_body.txt")
        if body_file.is_file():
            lines = body_file.read_text(encoding="utf-8", errors="replace").splitlines()
            start = max(1, body_start_line) - 1
            end = min(len(lines), start + max(1, body_max_lines))
            out[f"{body_target}_body_preview"] = {
                "path": str(body_file),
                "total_lines": len(lines),
                "start_line": start + 1,
                "end_line": end,
                "truncated": end < len(lines),
                "content": "\n".join(lines[start:end]),
            }

        ws_file = fdir / "websocket_frames.jsonl"
        if ws_file.is_file():
            with ws_file.open("r", encoding="utf-8") as fh:
                out["websocket_frame_count"] = sum(1 for l in fh if l.strip())
        return out

    def annotate_flow(
        self, flow_id_or_seq: str | int, *, tags: list[str] | None = None, notes: str | None = None
    ) -> dict[str, Any]:
        fdir = self.find_flow_dir(flow_id_or_seq)
        meta_p = fdir / "meta.json"
        meta = json.loads(meta_p.read_text(encoding="utf-8"))
        if tags is not None:
            meta["tags"] = sorted(set(tags))
        if notes is not None:
            meta["notes"] = notes
        meta_p.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return {"flow_id": meta["flow_id"], "tags": meta["tags"], "notes": meta["notes"]}

    def grep_session(
        self,
        pattern: str,
        *,
        regex: bool = True,
        case_sensitive: bool = False,
        scope: str = "all",
        host: str | None = None,
        context_lines: int = 2,
        max_matches: int = 50,
    ) -> dict[str, Any]:
        """Search across captured files on disk with exact file:line pointers and context."""
        flags = 0 if case_sensitive else re.IGNORECASE
        compiled = re.compile(pattern if regex else re.escape(pattern), flags)

        target_files_by_scope = {
            "all": ["request_raw.http", "request_body.txt", "response_raw.http", "response_body.txt", "websocket_frames.jsonl", "protocol_frames.jsonl"],
            "headers": ["request_raw.http", "response_raw.http"],
            "request": ["request_raw.http", "request_body.txt"],
            "response": ["response_raw.http", "response_body.txt"],
            "response_body": ["response_body.txt"],
            "request_body": ["request_body.txt"],
            "ws": ["websocket_frames.jsonl"],
            "protocol": ["protocol_frames.jsonl"],
        }
        filenames = target_files_by_scope.get(scope, target_files_by_scope["all"])

        rows = self.load_index()
        matches: list[dict[str, Any]] = []
        searched_flows = 0

        for r in reversed(rows):
            if host and host.lower() not in (r.get("host") or "").lower():
                continue
            fdir = Path(r["flow_dir"])
            if not fdir.is_dir():
                continue
            searched_flows += 1

            for fname in filenames:
                fpath = fdir / fname
                if not fpath.is_file():
                    continue
                try:
                    lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                except Exception:
                    continue
                for idx, line in enumerate(lines):
                    if compiled.search(line):
                        lo = max(0, idx - context_lines)
                        hi = min(len(lines), idx + context_lines + 1)
                        snippet = [f"{ln + 1}: {lines[ln][:300]}" for ln in range(lo, hi)]
                        matches.append(
                            {
                                "flow_id": r["flow_id"],
                                "seq": r["seq"],
                                "method": r["method"],
                                "url": r["url"],
                                "status": r.get("status"),
                                "file": str(fpath),
                                "line": idx + 1,
                                "match_line": line[:400],
                                "context": snippet,
                            }
                        )
                        if len(matches) >= max_matches:
                            return {
                                "session_dir": str(self.active_dir),
                                "pattern": pattern,
                                "searched_flows": searched_flows,
                                "truncated": True,
                                "match_count": len(matches),
                                "matches": matches,
                            }

        return {
            "session_dir": str(self.active_dir),
            "pattern": pattern,
            "searched_flows": searched_flows,
            "truncated": False,
            "match_count": len(matches),
            "matches": matches,
        }

    def diff_flows(self, flow_a: str | int, flow_b: str | int) -> dict[str, Any]:
        """Compare two captured flows (URL, status, headers, and dictionary/text bodies)."""
        dir_a = self.find_flow_dir(flow_a)
        dir_b = self.find_flow_dir(flow_b)
        meta_a = json.loads((dir_a / "meta.json").read_text(encoding="utf-8"))
        meta_b = json.loads((dir_b / "meta.json").read_text(encoding="utf-8"))

        def _load_json(p: Path) -> Any:
            return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None

        def _dict_diff(da: dict[str, Any], db: dict[str, Any]) -> dict[str, Any]:
            keys = sorted(set(da.keys()) | set(db.keys()))
            added, removed, changed = {}, {}, {}
            for k in keys:
                if k not in da:
                    added[k] = db[k]
                elif k not in db:
                    removed[k] = da[k]
                elif da[k] != db[k]:
                    changed[k] = {"a": da[k], "b": db[k]}
            return {"added": added, "removed": removed, "changed": changed}

        req_h_a = (_load_json(dir_a / "request_headers.json") or {}).get("headers", {})
        req_h_b = (_load_json(dir_b / "request_headers.json") or {}).get("headers", {})
        resp_h_a = (_load_json(dir_a / "response_headers.json") or {}).get("headers", {})
        resp_h_b = (_load_json(dir_b / "response_headers.json") or {}).get("headers", {})

        body_dict_a = _load_json(dir_a / "response_dict.json")
        body_dict_b = _load_json(dir_b / "response_dict.json")
        body_diff: Any = None
        if isinstance(body_dict_a, (dict, list)) and isinstance(body_dict_b, (dict, list)):
            fa = flatten_dict(body_dict_a)
            fb = flatten_dict(body_dict_b)
            body_diff = _dict_diff(fa, fb)
        else:
            ta = (dir_a / "response_body.txt").read_text(encoding="utf-8", errors="replace").splitlines() if (dir_a / "response_body.txt").is_file() else []
            tb = (dir_b / "response_body.txt").read_text(encoding="utf-8", errors="replace").splitlines() if (dir_b / "response_body.txt").is_file() else []
            body_diff = "\n".join(list(difflib.unified_diff(ta, tb, fromfile=meta_a["flow_id"], tofile=meta_b["flow_id"], lineterm=""))[:200])

        return {
            "flow_a": {"flow_id": meta_a["flow_id"], "method": meta_a["method"], "url": meta_a["url"], "status": meta_a.get("status_code"), "duration_ms": meta_a.get("duration_ms")},
            "flow_b": {"flow_id": meta_b["flow_id"], "method": meta_b["method"], "url": meta_b["url"], "status": meta_b.get("status_code"), "duration_ms": meta_b.get("duration_ms")},
            "request_headers_diff": _dict_diff(req_h_a, req_h_b),
            "response_headers_diff": _dict_diff(resp_h_a, resp_h_b),
            "response_body_diff": body_diff,
        }

    def summary_stats(self) -> dict[str, Any]:
        """Charles Summary tab statistics for the active session."""
        rows = self.load_index()
        by_status: dict[str, int] = {}
        by_method: dict[str, int] = {}
        total_req = 0
        total_resp = 0
        ssl_dec = 0
        ssl_pass = 0
        modified = 0
        durations: list[float] = []

        for r in rows:
            st = str(r.get("status") or "error")
            by_status[st] = by_status.get(st, 0) + 1
            m = r.get("method", "UNKNOWN")
            by_method[m] = by_method.get(m, 0) + 1
            total_req += int(r.get("req_bytes") or 0)
            total_resp += int(r.get("resp_bytes") or 0)
            if r.get("method") == "CONNECT" and not r.get("ssl_intercepted"):
                ssl_pass += 1
            elif r.get("ssl_intercepted"):
                ssl_dec += 1
            if r.get("rules_applied"):
                modified += 1
            if r.get("duration_ms"):
                durations.append(float(r["duration_ms"]))

        durations.sort()
        slowest = sorted(rows, key=lambda x: float(x.get("duration_ms") or 0), reverse=True)[:5]
        return {
            "session_dir": str(self.active_dir),
            "total_flows": len(rows),
            "ssl_intercepted_flows": ssl_dec,
            "ssl_passthrough_tunnels": ssl_pass,
            "rule_modified_flows": modified,
            "total_request_bytes": total_req,
            "total_response_bytes": total_resp,
            "by_status": by_status,
            "by_method": by_method,
            "p50_duration_ms": round(durations[len(durations) // 2], 2) if durations else 0.0,
            "p95_duration_ms": round(durations[int(len(durations) * 0.95)], 2) if durations else 0.0,
            "slowest_flows": [
                {"flow_id": r["flow_id"], "method": r["method"], "url": r["url"], "duration_ms": r["duration_ms"], "status": r.get("status")}
                for r in slowest
            ],
        }
