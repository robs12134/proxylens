"""CoAP (RFC 7252 — Constrained Application Protocol over UDP) wire decoder & builder."""

from __future__ import annotations

import base64
import json
import struct
from typing import Any


COAP_TYPES = {0: "CON", 1: "NON", 2: "ACK", 3: "RST"}

COAP_METHODS = {
    (0, 0): "EMPTY",
    (0, 1): "GET",
    (0, 2): "POST",
    (0, 3): "PUT",
    (0, 4): "DELETE",
    (0, 5): "FETCH",
    (0, 6): "PATCH",
    (0, 7): "iPATCH",
}

COAP_OPTIONS = {
    1: "If-Match",
    3: "Uri-Host",
    4: "ETag",
    5: "If-None-Match",
    6: "Observe",
    7: "Uri-Port",
    8: "Location-Path",
    11: "Uri-Path",
    12: "Content-Format",
    14: "Max-Age",
    15: "Uri-Query",
    17: "Accept",
    20: "Location-Query",
    35: "Proxy-Uri",
    39: "Proxy-Scheme",
    60: "Size1",
}


def is_likely_coap(data: bytes) -> bool:
    if len(data) < 4:
        return False
    ver = (data[0] >> 6) & 0x03
    tkl = data[0] & 0x0F
    if ver != 1 or tkl > 8:
        return False
    return len(data) >= 4 + tkl


def decode_coap_packet(data: bytes) -> dict[str, Any] | None:
    if not is_likely_coap(data):
        return None
    b0 = data[0]
    ver = (b0 >> 6) & 0x03
    msg_type = (b0 >> 4) & 0x03
    tkl = b0 & 0x0F
    code_raw = data[1]
    code_cls = (code_raw >> 5) & 0x07
    code_det = code_raw & 0x1F
    msg_id = struct.unpack("!H", data[2:4])[0]
    token = data[4 : 4 + tkl]
    pos = 4 + tkl

    options: dict[str, list[str]] = {}
    uri_paths: list[str] = []
    uri_queries: list[str] = []
    cur_opt = 0
    payload = b""

    while pos < len(data):
        if data[pos] == 0xFF:
            payload = data[pos + 1 :]
            break
        delta = (data[pos] >> 4) & 0x0F
        opt_len = data[pos] & 0x0F
        pos += 1
        if delta == 13:
            if pos >= len(data):
                break
            delta = 13 + data[pos]
            pos += 1
        elif delta == 14:
            if pos + 2 > len(data):
                break
            delta = 269 + struct.unpack("!H", data[pos : pos + 2])[0]
            pos += 2
        elif delta == 15:
            break

        if opt_len == 13:
            if pos >= len(data):
                break
            opt_len = 13 + data[pos]
            pos += 1
        elif opt_len == 14:
            if pos + 2 > len(data):
                break
            opt_len = 269 + struct.unpack("!H", data[pos : pos + 2])[0]
            pos += 2
        elif opt_len == 15:
            break

        cur_opt += delta
        if pos + opt_len > len(data):
            break
        opt_bytes = data[pos : pos + opt_len]
        pos += opt_len

        opt_name = COAP_OPTIONS.get(cur_opt, f"Option-{cur_opt}")
        opt_str = opt_bytes.decode("utf-8", errors="replace")
        options.setdefault(opt_name, []).append(opt_str)
        if cur_opt == 11:
            uri_paths.append(opt_str)
        elif cur_opt == 15:
            uri_queries.append(opt_str)

    code_label = COAP_METHODS.get((code_cls, code_det), f"{code_cls}.{code_det:02d}")
    out: dict[str, Any] = {
        "protocol": "coap",
        "version": ver,
        "type": COAP_TYPES.get(msg_type, str(msg_type)),
        "code": code_label,
        "message_id": msg_id,
        "token_hex": token.hex(),
        "uri_path": "/" + "/".join(uri_paths) if uri_paths else "/",
        "uri_query": "&".join(uri_queries),
        "options": options,
        "payload_size": len(payload),
    }
    if payload:
        try:
            txt = payload.decode("utf-8")
            out["payload_text"] = txt
            if txt.strip()[:1] in ("{", "["):
                try:
                    out["payload_dict"] = json.loads(txt)
                except Exception:
                    pass
        except UnicodeDecodeError:
            out["payload_base64"] = base64.b64encode(payload[:512]).decode("ascii")
    return out


def build_coap_packet(
    *,
    msg_type: int = 0,
    code_cls: int = 0,
    code_det: int = 1,
    message_id: int = 1,
    token: bytes = b"",
    uri_path: str = "/",
    payload: bytes | str | dict[str, Any] | None = None,
) -> bytes:
    """Build a minimal RFC 7252 CoAP UDP packet (CON/NON GET/POST/2.05)."""
    header = bytes([((1 << 6) | ((msg_type & 3) << 4) | (len(token) & 0x0F)), ((code_cls << 5) | (code_det & 0x1F))])
    header += struct.pack("!H", message_id & 0xFFFF) + token

    opts = bytearray()
    prev_opt = 0
    for seg in [s for s in uri_path.strip("/").split("/") if s]:
        seg_b = seg.encode("utf-8")
        delta = 11 - prev_opt
        prev_opt = 11
        if delta < 13 and len(seg_b) < 13:
            opts.append((delta << 4) | len(seg_b))
        else:
            opts.append((13 << 4) | min(12, len(seg_b)))
            opts.append(delta - 13)
        opts.extend(seg_b)

    body = b""
    if payload is not None:
        if isinstance(payload, dict):
            raw_p = json.dumps(payload).encode("utf-8")
        elif isinstance(payload, str):
            raw_p = payload.encode("utf-8")
        else:
            raw_p = payload
        body = b"\xff" + raw_p
    return header + bytes(opts) + body
