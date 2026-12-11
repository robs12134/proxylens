"""WebSocket subprotocol decoders: Socket.IO / Engine.IO, SignalR, GraphQL-WS, STOMP, and MQTT-over-WS."""

from __future__ import annotations

import json
import re
from typing import Any

from .mqtt import decode_mqtt_packets, is_likely_mqtt


ENGINEIO_TYPES = {
    "0": "open",
    "1": "close",
    "2": "ping",
    "3": "pong",
    "4": "message",
    "5": "upgrade",
    "6": "noop",
}

SOCKETIO_TYPES = {
    "0": "CONNECT",
    "1": "DISCONNECT",
    "2": "EVENT",
    "3": "ACK",
    "4": "CONNECT_ERROR",
    "5": "BINARY_EVENT",
    "6": "BINARY_ACK",
}

STOMP_COMMANDS = {
    "CONNECT", "STOMP", "CONNECTED", "SEND", "SUBSCRIBE", "UNSUBSCRIBE",
    "ACK", "NACK", "BEGIN", "COMMIT", "ABORT", "DISCONNECT", "MESSAGE", "RECEIPT", "ERROR",
}

_SIO_RE = re.compile(r"^4([0-6])(?:(/[^\s,\[]+),)?(\d+)?(.*)$", re.DOTALL)


def decode_socketio(text: str) -> dict[str, Any] | None:
    if not text:
        return None
    if len(text) == 1 and text in ENGINEIO_TYPES:
        return {"subprotocol": "engine.io", "engineio_type": ENGINEIO_TYPES[text]}
    if text[0] == "0" and text[1:2] == "{":
        try:
            return {"subprotocol": "engine.io", "engineio_type": "open", "handshake": json.loads(text[1:])}
        except Exception:
            return None
    m = _SIO_RE.match(text)
    if not m:
        return None
    sio_code, namespace, ack_id, rest = m.groups()
    out: dict[str, Any] = {
        "subprotocol": "socket.io",
        "packet_type": SOCKETIO_TYPES.get(sio_code, sio_code),
        "namespace": namespace or "/",
    }
    if ack_id:
        out["ack_id"] = int(ack_id)
    rest = rest.strip()
    if rest:
        try:
            parsed = json.loads(rest)
            if isinstance(parsed, list) and parsed and isinstance(parsed[0], str):
                out["event"] = parsed[0]
                out["args"] = parsed[1:]
            else:
                out["payload"] = parsed
        except Exception:
            out["raw_payload"] = rest
    return out


def decode_signalr(text: str) -> dict[str, Any] | None:
    if "\x1e" not in text:
        return None
    chunks = [c for c in text.split("\x1e") if c.strip()]
    if not chunks:
        return None
    frames: list[Any] = []
    for c in chunks:
        try:
            frames.append(json.loads(c))
        except Exception:
            return None
    signalr_types = {1: "Invocation", 2: "StreamItem", 3: "Completion", 4: "StreamInvocation", 5: "CancelInvocation", 6: "Ping", 7: "Close"}
    for f in frames:
        if isinstance(f, dict) and "type" in f and f["type"] in signalr_types:
            f["_signalr_type"] = signalr_types[f["type"]]
    return {"subprotocol": "signalr", "frame_count": len(frames), "frames": frames}


def decode_stomp(text: str) -> dict[str, Any] | None:
    stripped = text.rstrip("\x00")
    lines = stripped.split("\n")
    if not lines:
        return None
    cmd = lines[0].strip().upper()
    if cmd not in STOMP_COMMANDS:
        return None
    headers: dict[str, str] = {}
    body_start = len(lines)
    for idx in range(1, len(lines)):
        line = lines[idx].rstrip("\r")
        if line == "":
            body_start = idx + 1
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    body_text = "\n".join(lines[body_start:])
    out: dict[str, Any] = {"subprotocol": "stomp", "command": cmd, "headers": headers, "body_text": body_text}
    if body_text.strip()[:1] in ("{", "["):
        try:
            out["body_dict"] = json.loads(body_text)
        except Exception:
            pass
    return out


def decode_graphql_ws(obj: Any) -> dict[str, Any] | None:
    if not isinstance(obj, dict):
        return None
    gql_types = {
        "connection_init", "connection_ack", "ping", "pong",
        "subscribe", "next", "error", "complete",
        "start", "data", "stop", "connection_terminate",
    }
    t = obj.get("type")
    if isinstance(t, str) and t in gql_types and ("payload" in obj or "id" in obj or t.startswith("connection_")):
        return {
            "subprotocol": "graphql-ws",
            "message_type": t,
            "operation_id": obj.get("id"),
            "payload": obj.get("payload"),
        }
    return None


def decode_websocket_payload(content: bytes, is_text: bool) -> dict[str, Any] | None:
    """Auto-detect and decode structured WebSocket subprotocols (MQTT-over-WS, Socket.IO, SignalR, STOMP, GraphQL-WS, JSON-RPC)."""
    if not is_text:
        if is_likely_mqtt(content):
            pkts = decode_mqtt_packets(content)
            if pkts:
                return {"subprotocol": "mqtt-ws", "packets": pkts}
        return None

    text = content.decode("utf-8", errors="replace")

    sio = decode_socketio(text)
    if sio:
        return sio

    sr = decode_signalr(text)
    if sr:
        return sr

    stomp = decode_stomp(text)
    if stomp:
        return stomp

    stripped = text.strip()
    if stripped[:1] in ("{", "["):
        try:
            obj = json.loads(stripped)
            gql = decode_graphql_ws(obj)
            if gql:
                return gql
            if isinstance(obj, dict) and obj.get("jsonrpc") == "2.0":
                return {
                    "subprotocol": "jsonrpc-ws",
                    "method": obj.get("method"),
                    "id": obj.get("id"),
                    "params": obj.get("params"),
                    "result": obj.get("result"),
                    "error": obj.get("error"),
                }
            return {"subprotocol": "json", "data": obj}
        except Exception:
            pass

    return None
