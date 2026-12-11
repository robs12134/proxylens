"""Native gRPC, gRPC-Web & schemaless Protobuf wire-format decoder -> structured Python dictionaries."""

from __future__ import annotations

import base64
import gzip
import struct
from typing import Any


def _decode_proto_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf) and shift < 70:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    raise ValueError("Invalid Protobuf varint")


def _looks_like_utf8_text(raw: bytes) -> str | None:
    if not raw:
        return ""
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # Printable text heuristic (tabs/newlines + printable chars)
    printable = sum(1 for ch in s if ch in "\r\n\t" or (32 <= ord(ch) < 127) or ord(ch) >= 160)
    if printable / max(1, len(s)) >= 0.92:
        return s
    return None


def decode_protobuf_wire(buf: bytes, max_depth: int = 5, _depth: int = 0) -> dict[str, Any]:
    """
    Schemaless Protobuf wire decoder (no .proto required!).
    Decodes wire types 0 (varint), 1 (64-bit/double), 2 (string / nested message / bytes), 5 (32-bit/float).
    """
    fields: dict[str, Any] = {}
    pos = 0
    n = len(buf)

    while pos < n:
        tag, pos = _decode_proto_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num <= 0 or field_num > 536870911:
            raise ValueError(f"Invalid protobuf field number: {field_num}")
        key = f"field_{field_num}"

        if wire_type == 0:  # Varint
            val, pos = _decode_proto_varint(buf, pos)
            entry: Any = val
        elif wire_type == 1:  # 64-bit
            if pos + 8 > n:
                raise ValueError("Truncated fixed64")
            raw8 = buf[pos : pos + 8]
            pos += 8
            entry = {
                "fixed64": struct.unpack("<Q", raw8)[0],
                "double": struct.unpack("<d", raw8)[0],
            }
        elif wire_type == 2:  # Length-delimited (string, embedded message, packed, or bytes)
            length, pos = _decode_proto_varint(buf, pos)
            if pos + length > n:
                raise ValueError("Truncated length-delimited field")
            chunk = buf[pos : pos + length]
            pos += length
            txt = _looks_like_utf8_text(chunk)
            if txt is not None:
                entry = txt
            elif _depth < max_depth and len(chunk) >= 2:
                try:
                    nested = decode_protobuf_wire(chunk, max_depth=max_depth, _depth=_depth + 1)
                    entry = nested if nested else {"bytes_b64": base64.b64encode(chunk).decode("ascii")}
                except ValueError:
                    entry = {"bytes_b64": base64.b64encode(chunk[:512]).decode("ascii"), "bytes_len": len(chunk)}
            else:
                entry = {"bytes_b64": base64.b64encode(chunk[:512]).decode("ascii"), "bytes_len": len(chunk)}
        elif wire_type == 5:  # 32-bit
            if pos + 4 > n:
                raise ValueError("Truncated fixed32")
            raw4 = buf[pos : pos + 4]
            pos += 4
            entry = {
                "fixed32": struct.unpack("<I", raw4)[0],
                "float": round(struct.unpack("<f", raw4)[0], 6),
            }
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wire_type}")

        if key in fields:
            existing = fields[key]
            if isinstance(existing, list):
                existing.append(entry)
            else:
                fields[key] = [existing, entry]
        else:
            fields[key] = entry

    return fields


def encode_protobuf_string_field(field_num: int, text: str) -> bytes:
    """Helper to encode a Protobuf length-delimited UTF-8 string field (wire type 2)."""
    raw = text.encode("utf-8")
    return _encode_proto_varint((field_num << 3) | 2) + _encode_proto_varint(len(raw)) + raw


def encode_protobuf_varint_field(field_num: int, value: int) -> bytes:
    """Helper to encode a Protobuf varint field (wire type 0)."""
    return _encode_proto_varint((field_num << 3) | 0) + _encode_proto_varint(value)


def _encode_proto_varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def pack_grpc_frame(payload: bytes, compressed: bool = False) -> bytes:
    """Pack raw Protobuf payload into a 5-byte length-prefixed gRPC frame."""
    data = gzip.compress(payload) if compressed else payload
    return struct.pack("!BI", 1 if compressed else 0, len(data)) + data


def is_grpc_content_type(content_type: str | None) -> bool:
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    return ct.startswith("application/grpc")


def decode_grpc_body(content: bytes, content_type: str = "application/grpc") -> dict[str, Any]:
    """Decode gRPC / gRPC-Web / gRPC-Web-Text HTTP body into framed messages + decoded Protobuf dicts."""
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    raw = content
    if "grpc-web-text" in ct:
        try:
            raw = base64.b64decode(content.strip())
        except Exception:
            pass

    messages: list[dict[str, Any]] = []
    trailers: dict[str, str] = {}
    pos = 0
    n = len(raw)

    while pos + 5 <= n:
        flag = raw[pos]
        frame_len = struct.unpack("!I", raw[pos + 1 : pos + 5])[0]
        pos += 5
        if pos + frame_len > n:
            break
        frame_data = raw[pos : pos + frame_len]
        pos += frame_len

        # gRPC-Web trailer frame has MSB set (0x80)
        if flag & 0x80:
            trailer_text = frame_data.decode("utf-8", errors="replace")
            for line in trailer_text.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    trailers[k.strip()] = v.strip()
            continue

        compressed = bool(flag & 0x01)
        if compressed:
            try:
                frame_data = gzip.decompress(frame_data)
            except Exception:
                pass

        msg_entry: dict[str, Any] = {
            "compressed": compressed,
            "size_bytes": len(frame_data),
        }
        try:
            msg_entry["protobuf_dict"] = decode_protobuf_wire(frame_data)
        except Exception:
            txt = _looks_like_utf8_text(frame_data)
            if txt is not None:
                msg_entry["text"] = txt
            else:
                msg_entry["base64"] = base64.b64encode(frame_data[:512]).decode("ascii")
        messages.append(msg_entry)

    return {
        "_format": "grpc",
        "content_type": ct,
        "message_count": len(messages),
        "messages": messages,
        "grpc_web_trailers": trailers,
    }
