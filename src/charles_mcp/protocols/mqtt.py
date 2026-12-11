"""Native wire-level MQTT 3.1.1 & 5.0 decoder, encoder, topic wildcard matcher, and live payload rewriter."""

from __future__ import annotations

import base64
import json
import struct
from typing import Any


PACKET_TYPES: dict[int, str] = {
    1: "CONNECT",
    2: "CONNACK",
    3: "PUBLISH",
    4: "PUBACK",
    5: "PUBREC",
    6: "PUBREL",
    7: "PUBCOMP",
    8: "SUBSCRIBE",
    9: "SUBACK",
    10: "UNSUBSCRIBE",
    11: "UNSUBACK",
    12: "PINGREQ",
    13: "PINGRESP",
    14: "DISCONNECT",
    15: "AUTH",
}


def encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value % 128
        value //= 128
        if value > 0:
            byte |= 0x80
        out.append(byte)
        if value == 0:
            break
    return bytes(out)


def decode_varint(buf: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode MQTT Variable Byte Integer starting at offset -> (value, new_offset)."""
    multiplier = 1
    value = 0
    pos = offset
    for _ in range(4):
        if pos >= len(buf):
            raise ValueError("Truncated MQTT varint")
        encoded = buf[pos]
        pos += 1
        value += (encoded & 0x7F) * multiplier
        if (encoded & 0x80) == 0:
            return value, pos
        multiplier *= 128
    raise ValueError("Malformed MQTT varint (>4 bytes)")


def _read_utf8(buf: bytes, offset: int) -> tuple[str, int]:
    if offset + 2 > len(buf):
        raise ValueError("Truncated MQTT string length")
    slen = struct.unpack("!H", buf[offset : offset + 2])[0]
    end = offset + 2 + slen
    if end > len(buf):
        raise ValueError("Truncated MQTT string payload")
    return buf[offset + 2 : end].decode("utf-8", errors="replace"), end


def _encode_utf8(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("!H", len(raw)) + raw


def mqtt_topic_matches(topic: str, pattern: str) -> bool:
    """Match an MQTT topic against a standard MQTT wildcard filter (+ single-level, # multi-level)."""
    if pattern in ("#", "*"):
        return True
    t_parts = topic.split("/")
    p_parts = pattern.split("/")
    for idx, p in enumerate(p_parts):
        if p == "#":
            return True
        if idx >= len(t_parts):
            return False
        if p != "+" and p != t_parts[idx]:
            return False
    return len(t_parts) == len(p_parts)


def is_likely_mqtt(data: bytes) -> bool:
    """Quick structural validation that a TCP/WS buffer starts with a valid MQTT control packet."""
    if len(data) < 2:
        return False
    ptype = (data[0] >> 4) & 0x0F
    if ptype not in PACKET_TYPES:
        return False
    try:
        rem_len, pos = decode_varint(data, 1)
    except ValueError:
        return False
    if pos + rem_len > len(data):
        return False
    # Extra sanity check on CONNECT protocol name or known flags
    if ptype == 1:
        if pos + 6 <= len(data) and data[pos + 2 : pos + 6] in (b"MQTT", b"MQIs"):
            return True
        return False
    if ptype in (2, 12, 13):
        return (data[0] & 0x0F) == 0
    if ptype in (8, 10, 6):
        return (data[0] & 0x0F) == 0x02
    if ptype == 3:
        qos = (data[0] >> 1) & 0x03
        if qos == 3:
            return False
        try:
            topic, _ = _read_utf8(data, pos)
            return bool(topic) and all(32 <= ord(c) < 127 for c in topic[:64])
        except ValueError:
            return False
    return True


def _decode_payload(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
        out: dict[str, Any] = {"payload_text": text, "payload_size": len(raw)}
        stripped = text.strip()
        if stripped[:1] in ("{", "["):
            try:
                out["payload_dict"] = json.loads(stripped)
            except Exception:
                pass
        return out
    except UnicodeDecodeError:
        return {
            "payload_size": len(raw),
            "payload_base64": base64.b64encode(raw[:512]).decode("ascii"),
        }


def decode_mqtt_packets(data: bytes, protocol_version: int = 4) -> list[dict[str, Any]]:
    """Decode one or more concatenated MQTT 3.1.1 / 5.0 packets from a raw byte buffer."""
    packets: list[dict[str, Any]] = []
    pos = 0
    n = len(data)

    while pos < n:
        start = pos
        if pos + 2 > n:
            break
        header = data[pos]
        ptype = (header >> 4) & 0x0F
        flags = header & 0x0F
        if ptype not in PACKET_TYPES:
            break
        try:
            rem_len, body_start = decode_varint(data, pos + 1)
        except ValueError:
            break
        pkt_end = body_start + rem_len
        if pkt_end > n:
            break

        body = data[body_start:pkt_end]
        pkt_name = PACKET_TYPES[ptype]
        info: dict[str, Any] = {
            "protocol": "mqtt",
            "packet_type": pkt_name,
            "packet_code": ptype,
            "flags": flags,
            "remaining_length": rem_len,
            "raw_offset": start,
            "raw_length": pkt_end - start,
        }

        try:
            p = 0
            if ptype == 1:  # CONNECT
                proto_name, p = _read_utf8(body, p)
                proto_level = body[p]
                connect_flags = body[p + 1]
                keep_alive = struct.unpack("!H", body[p + 2 : p + 4])[0]
                p += 4
                info.update(
                    {
                        "protocol_name": proto_name,
                        "protocol_level": proto_level,
                        "mqtt_version": "5.0" if proto_level == 5 else ("3.1.1" if proto_level == 4 else "3.1"),
                        "clean_session": bool(connect_flags & 0x02),
                        "will_flag": bool(connect_flags & 0x04),
                        "will_qos": (connect_flags >> 3) & 0x03,
                        "will_retain": bool(connect_flags & 0x20),
                        "has_password": bool(connect_flags & 0x40),
                        "has_username": bool(connect_flags & 0x80),
                        "keep_alive": keep_alive,
                    }
                )
                if proto_level == 5 and p < len(body):
                    prop_len, p = decode_varint(body, p)
                    info["properties_bytes"] = prop_len
                    p += prop_len
                if p < len(body):
                    client_id, p = _read_utf8(body, p)
                    info["client_id"] = client_id
                if info["will_flag"] and p < len(body):
                    if proto_level == 5:
                        wprop_len, p = decode_varint(body, p)
                        p += wprop_len
                    will_topic, p = _read_utf8(body, p)
                    will_payload_len = struct.unpack("!H", body[p : p + 2])[0]
                    will_payload = body[p + 2 : p + 2 + will_payload_len]
                    p += 2 + will_payload_len
                    info["will_topic"] = will_topic
                    info["will_payload"] = will_payload.decode("utf-8", errors="replace")
                if info["has_username"] and p < len(body):
                    username, p = _read_utf8(body, p)
                    info["username"] = username

            elif ptype == 2 and len(body) >= 2:  # CONNACK
                info["session_present"] = bool(body[0] & 0x01)
                info["return_code"] = body[1]

            elif ptype == 3:  # PUBLISH
                dup = bool(flags & 0x08)
                qos = (flags >> 1) & 0x03
                retain = bool(flags & 0x01)
                topic, p = _read_utf8(body, p)
                packet_id = None
                if qos > 0 and p + 2 <= len(body):
                    packet_id = struct.unpack("!H", body[p : p + 2])[0]
                    p += 2
                if protocol_version == 5 and p < len(body):
                    prop_len, p2 = decode_varint(body, p)
                    if p2 + prop_len <= len(body):
                        info["properties_bytes"] = prop_len
                        p = p2 + prop_len
                payload = body[p:]
                info.update(
                    {
                        "topic": topic,
                        "qos": qos,
                        "retain": retain,
                        "dup": dup,
                        "packet_id": packet_id,
                        **_decode_payload(payload),
                    }
                )

            elif ptype in (4, 5, 6, 7) and len(body) >= 2:  # PUBACK/REC/REL/COMP
                info["packet_id"] = struct.unpack("!H", body[0:2])[0]

            elif ptype == 8 and len(body) >= 2:  # SUBSCRIBE
                info["packet_id"] = struct.unpack("!H", body[0:2])[0]
                p = 2
                if protocol_version == 5 and p < len(body):
                    prop_len, p = decode_varint(body, p)
                    p += prop_len
                subs: list[dict[str, Any]] = []
                while p < len(body):
                    t_filter, p = _read_utf8(body, p)
                    req_qos = body[p] & 0x03 if p < len(body) else 0
                    p += 1
                    subs.append({"topic_filter": t_filter, "qos": req_qos})
                info["subscriptions"] = subs

            elif ptype == 9 and len(body) >= 2:  # SUBACK
                info["packet_id"] = struct.unpack("!H", body[0:2])[0]
                info["return_codes"] = list(body[2:])

            elif ptype == 10 and len(body) >= 2:  # UNSUBSCRIBE
                info["packet_id"] = struct.unpack("!H", body[0:2])[0]
                p = 2
                topics: list[str] = []
                while p < len(body):
                    t_filter, p = _read_utf8(body, p)
                    topics.append(t_filter)
                info["topics"] = topics

            elif ptype == 11 and len(body) >= 2:  # UNSUBACK
                info["packet_id"] = struct.unpack("!H", body[0:2])[0]

            elif ptype == 14 and len(body) >= 1:  # DISCONNECT (MQTT 5.0 reason code)
                info["reason_code"] = body[0]
        except Exception as exc:
            info["decode_warning"] = str(exc)

        packets.append(info)
        pos = pkt_end

    return packets


def build_connect_packet(
    client_id: str = "proxylens-client",
    keep_alive: int = 30,
    username: str | None = None,
    password: str | None = None,
) -> bytes:
    """Encode an MQTT 3.1.1 CONNECT packet."""
    flags = 0x02  # Clean Session
    payload = _encode_utf8(client_id)
    if username is not None:
        flags |= 0x80
        payload += _encode_utf8(username)
    if password is not None:
        flags |= 0x40
        payload += _encode_utf8(password)
    var_header = _encode_utf8("MQTT") + bytes([4, flags]) + struct.pack("!H", keep_alive)
    body = var_header + payload
    return bytes([0x10]) + encode_varint(len(body)) + body


def build_publish_packet(
    topic: str,
    payload: bytes | str | dict[str, Any] | list[Any],
    *,
    qos: int = 0,
    retain: bool = False,
    dup: bool = False,
    packet_id: int | None = None,
) -> bytes:
    """Encode a spec-compliant MQTT 3.1.1 PUBLISH packet."""
    if isinstance(payload, (dict, list)):
        payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    elif isinstance(payload, str):
        payload_bytes = payload.encode("utf-8")
    else:
        payload_bytes = payload

    header = 0x30 | ((1 if dup else 0) << 3) | ((qos & 0x03) << 1) | (1 if retain else 0)
    var_header = _encode_utf8(topic)
    if qos > 0:
        var_header += struct.pack("!H", int(packet_id or 1))
    body = var_header + payload_bytes
    return bytes([header]) + encode_varint(len(body)) + body


def build_disconnect_packet() -> bytes:
    return b"\xe0\x00"


def rewrite_mqtt_publish_bytes(
    data: bytes,
    *,
    topic_filter: str = "#",
    match_text: str | None = None,
    replace_text: str | None = None,
    replace_payload: Any = None,
    regex: bool = False,
    drop: bool = False,
) -> tuple[bytes, bool, list[str]]:
    """
    Inspect concatenated MQTT packets in `data`; rewrite or drop matching PUBLISH packets
    while recalculating MQTT Remaining Length cleanly.
    Returns (new_bytes, modified, matched_topics).
    """
    import re

    out = bytearray()
    modified = False
    matched_topics: list[str] = []
    pos = 0
    n = len(data)

    while pos < n:
        if pos + 2 > n:
            out.extend(data[pos:])
            break
        header = data[pos]
        ptype = (header >> 4) & 0x0F
        flags = header & 0x0F
        try:
            rem_len, body_start = decode_varint(data, pos + 1)
        except ValueError:
            out.extend(data[pos:])
            break
        pkt_end = body_start + rem_len
        if pkt_end > n:
            out.extend(data[pos:])
            break

        raw_pkt = data[pos:pkt_end]
        if ptype == 3:  # PUBLISH
            body = data[body_start:pkt_end]
            qos = (flags >> 1) & 0x03
            retain = bool(flags & 0x01)
            dup = bool(flags & 0x08)
            try:
                topic, p = _read_utf8(body, 0)
                packet_id = None
                if qos > 0 and p + 2 <= len(body):
                    packet_id = struct.unpack("!H", body[p : p + 2])[0]
                    p += 2
                payload_bytes = body[p:]
                if mqtt_topic_matches(topic, topic_filter):
                    matched_topics.append(topic)
                    if drop:
                        modified = True
                        pos = pkt_end
                        continue
                    new_payload: bytes | None = None
                    if replace_payload is not None:
                        if isinstance(replace_payload, (dict, list)):
                            new_payload = json.dumps(replace_payload, ensure_ascii=False).encode("utf-8")
                        else:
                            new_payload = str(replace_payload).encode("utf-8")
                    elif match_text is not None:
                        text = payload_bytes.decode("utf-8", errors="replace")
                        if regex:
                            updated = re.sub(match_text, str(replace_text or ""), text)
                        else:
                            updated = text.replace(match_text, str(replace_text or ""))
                        if updated != text:
                            new_payload = updated.encode("utf-8")

                    if new_payload is not None:
                        out.extend(
                            build_publish_packet(
                                topic, new_payload, qos=qos, retain=retain, dup=dup, packet_id=packet_id
                            )
                        )
                        modified = True
                        pos = pkt_end
                        continue
            except Exception:
                pass

        out.extend(raw_pkt)
        pos = pkt_end

    return bytes(out), modified, matched_topics
