"""Unified multi-protocol auto-detection & decode dispatcher for TCP, TLS, UDP, and WebSocket payloads."""

from __future__ import annotations

import base64
import json
from typing import Any

from .coap import decode_coap_packet, is_likely_coap
from .mqtt import decode_mqtt_packets, is_likely_mqtt
from .resp import decode_resp_frames, is_likely_resp
from .ws_subprotocols import decode_stomp


def decode_tcp_payload(data: bytes, protocol_hint: str | None = None) -> dict[str, Any]:
    """
    Decode raw TCP/TLS message bytes into a structured dictionary using an optional hint
    ('mqtt', 'redis', 'stomp', 'json', 'tcp') or automatic wire-signature detection.
    """
    hint = (protocol_hint or "auto").lower().strip()

    if hint in ("mqtt", "mqtts") or (hint == "auto" and is_likely_mqtt(data)):
        pkts = decode_mqtt_packets(data)
        if pkts:
            return {"protocol": "mqtt", "packet_count": len(pkts), "packets": pkts}

    if hint in ("redis", "resp") or (hint == "auto" and is_likely_resp(data)):
        frames = decode_resp_frames(data)
        if frames:
            return {"protocol": "redis", "frame_count": len(frames), "frames": frames}

    # Textual protocols (STOMP, NDJSON/JSON-RPC over TCP)
    try:
        text = data.decode("utf-8")
        if hint == "stomp" or hint == "auto":
            stomp = decode_stomp(text)
            if stomp:
                return {"protocol": "stomp", **stomp}
        stripped = text.strip()
        if stripped[:1] in ("{", "["):
            try:
                parsed = json.loads(stripped)
                proto = "jsonrpc" if isinstance(parsed, dict) and parsed.get("jsonrpc") == "2.0" else "json-tcp"
                return {"protocol": proto, "data": parsed}
            except Exception:
                pass
        return {
            "protocol": hint if hint != "auto" else "tcp",
            "text": text[:4000],
            "size_bytes": len(data),
        }
    except UnicodeDecodeError:
        return {
            "protocol": hint if hint != "auto" else "tcp-binary",
            "size_bytes": len(data),
            "hex_preview": data[:128].hex(" "),
            "base64_preview": base64.b64encode(data[:256]).decode("ascii"),
        }


def decode_udp_payload(data: bytes, protocol_hint: str | None = None) -> dict[str, Any]:
    """Decode raw UDP datagram bytes (CoAP, JSON-over-UDP, text, or binary hex)."""
    hint = (protocol_hint or "auto").lower().strip()
    if hint == "coap" or (hint == "auto" and is_likely_coap(data)):
        parsed = decode_coap_packet(data)
        if parsed:
            return parsed

    try:
        text = data.decode("utf-8")
        stripped = text.strip()
        if stripped[:1] in ("{", "["):
            try:
                return {"protocol": "json-udp", "data": json.loads(stripped), "size_bytes": len(data)}
            except Exception:
                pass
        return {"protocol": hint if hint != "auto" else "udp", "text": text[:4000], "size_bytes": len(data)}
    except UnicodeDecodeError:
        return {
            "protocol": hint if hint != "auto" else "udp-binary",
            "size_bytes": len(data),
            "hex_preview": data[:128].hex(" "),
            "base64_preview": base64.b64encode(data[:256]).decode("ascii"),
        }
