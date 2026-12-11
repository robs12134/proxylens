"""Redis RESP2 / RESP3 wire protocol decoder."""

from __future__ import annotations

from typing import Any


def is_likely_resp(data: bytes) -> bool:
    if len(data) < 3 or b"\r\n" not in data:
        return False
    return data[:1] in (b"*", b"+", b"-", b":", b"$", b"_", b"#", b",", b"%", b"~")


def _parse_one(buf: bytes, pos: int) -> tuple[Any, int]:
    if pos >= len(buf):
        raise ValueError("EOF")
    prefix = buf[pos : pos + 1]
    eol = buf.find(b"\r\n", pos)
    if eol == -1:
        raise ValueError("Missing CRLF")
    header = buf[pos + 1 : eol].decode("utf-8", errors="replace")
    nxt = eol + 2

    if prefix == b"+":
        return {"type": "simple_string", "value": header}, nxt
    if prefix == b"-":
        return {"type": "error", "value": header}, nxt
    if prefix == b":":
        return {"type": "integer", "value": int(header)}, nxt
    if prefix == b"_":
        return None, nxt
    if prefix == b"#":
        return header == "t", nxt
    if prefix == b",":
        return float(header), nxt
    if prefix == b"$":
        length = int(header)
        if length < 0:
            return None, nxt
        end = nxt + length
        if end + 2 > len(buf):
            raise ValueError("Truncated bulk string")
        raw = buf[nxt:end]
        return raw.decode("utf-8", errors="replace"), end + 2
    if prefix in (b"*", b"~"):
        count = int(header)
        if count < 0:
            return None, nxt
        items: list[Any] = []
        cur = nxt
        for _ in range(count):
            val, cur = _parse_one(buf, cur)
            items.append(val)
        return items, cur
    if prefix == b"%":
        pairs = int(header)
        out: dict[str, Any] = {}
        cur = nxt
        for _ in range(pairs):
            k, cur = _parse_one(buf, cur)
            v, cur = _parse_one(buf, cur)
            out[str(k)] = v
        return out, cur
    raise ValueError(f"Unknown RESP prefix: {prefix!r}")


def decode_resp_frames(data: bytes) -> list[dict[str, Any]]:
    """Decode one or more RESP2/RESP3 commands or replies."""
    frames: list[dict[str, Any]] = []
    pos = 0
    while pos < len(data):
        try:
            val, nxt = _parse_one(data, pos)
        except ValueError:
            break
        entry: dict[str, Any] = {"protocol": "redis"}
        if isinstance(val, list) and val and isinstance(val[0], str):
            entry["command"] = val[0].upper()
            entry["args"] = val[1:]
        else:
            entry["reply"] = val
        frames.append(entry)
        pos = nxt
    return frames
