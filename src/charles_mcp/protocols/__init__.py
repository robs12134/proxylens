"""Multi-protocol wire decoders & encoders for ProxyLens (MQTT, gRPC/Protobuf, Socket.IO, SignalR, GraphQL-WS, STOMP, Redis RESP, CoAP)."""

from .coap import build_coap_packet, decode_coap_packet, is_likely_coap
from .dispatcher import decode_tcp_payload, decode_udp_payload
from .grpc_proto import (
    decode_grpc_body,
    decode_protobuf_wire,
    encode_protobuf_string_field,
    encode_protobuf_varint_field,
    is_grpc_content_type,
    pack_grpc_frame,
)
from .mqtt import (
    build_connect_packet,
    build_disconnect_packet,
    build_publish_packet,
    decode_mqtt_packets,
    is_likely_mqtt,
    mqtt_topic_matches,
    rewrite_mqtt_publish_bytes,
)
from .resp import decode_resp_frames, is_likely_resp
from .ws_subprotocols import decode_websocket_payload

__all__ = [
    "build_coap_packet",
    "build_connect_packet",
    "build_disconnect_packet",
    "build_publish_packet",
    "decode_coap_packet",
    "decode_grpc_body",
    "decode_mqtt_packets",
    "decode_protobuf_wire",
    "decode_resp_frames",
    "decode_tcp_payload",
    "decode_udp_payload",
    "decode_websocket_payload",
    "encode_protobuf_string_field",
    "encode_protobuf_varint_field",
    "is_grpc_content_type",
    "is_likely_coap",
    "is_likely_mqtt",
    "is_likely_resp",
    "mqtt_topic_matches",
    "pack_grpc_frame",
    "rewrite_mqtt_publish_bytes",
]
