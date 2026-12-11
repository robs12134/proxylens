"""End-to-end multi-protocol tests: MQTT (TCP + live topic rewrite), gRPC/Protobuf, Socket.IO/WS, Redis RESP, CoAP/UDP, DNS Proxy, and SOCKS5."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web
import httpx
import pytest

from charles_mcp.config import AppPaths
from charles_mcp.controller import CharlesController
from charles_mcp.protocols import (
    build_coap_packet,
    build_publish_packet,
    decode_coap_packet,
    decode_mqtt_packets,
    decode_resp_frames,
    decode_websocket_payload,
    encode_protobuf_string_field,
    encode_protobuf_varint_field,
    mqtt_topic_matches,
    pack_grpc_frame,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_protocol_wire_decoders_unit() -> None:
    # MQTT topic wildcards
    assert mqtt_topic_matches("sensors/kitchen/temp", "sensors/+/temp")
    assert mqtt_topic_matches("sensors/kitchen/temp/c", "sensors/#")
    assert not mqtt_topic_matches("alerts/fire", "sensors/+/temp")

    # WebSocket subprotocols: Socket.IO, SignalR, GraphQL-WS, STOMP, MQTT-over-WS
    sio = decode_websocket_payload(b'42["order_update",{"order_id":42,"status":"shipped"}]', True)
    assert sio and sio["subprotocol"] == "socket.io" and sio["event"] == "order_update"
    assert sio["args"][0]["order_id"] == 42

    sig = decode_websocket_payload(b'{"type":1,"target":"SendMessage","arguments":["hi"]}\x1e', True)
    assert sig and sig["subprotocol"] == "signalr" and sig["frames"][0]["_signalr_type"] == "Invocation"

    gql = decode_websocket_payload(b'{"id":"1","type":"next","payload":{"data":{"price":199}}}', True)
    assert gql and gql["subprotocol"] == "graphql-ws" and gql["message_type"] == "next"

    stomp = decode_websocket_payload(b'MESSAGE\ndestination:/topic/chat\n\n{"msg":"hello"}\x00', True)
    assert stomp and stomp["subprotocol"] == "stomp" and stomp["body_dict"]["msg"] == "hello"

    mqtt_ws = decode_websocket_payload(build_publish_packet("iot/dev1", {"bat": 95}), False)
    assert mqtt_ws and mqtt_ws["subprotocol"] == "mqtt-ws"
    assert mqtt_ws["packets"][0]["payload_dict"]["bat"] == 95


@pytest.mark.asyncio
async def test_multi_protocol_proxy_end_to_end(tmp_path: Path) -> None:
    # 1. Start mock upstream MQTT broker (TCP)
    broker_received_publishes: list[dict[str, Any]] = []

    async def handle_mqtt_broker(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                for pkt in decode_mqtt_packets(data):
                    if pkt["packet_type"] == "CONNECT":
                        writer.write(b"\x20\x02\x00\x00")  # CONNACK accepted
                        await writer.drain()
                    elif pkt["packet_type"] == "PUBLISH":
                        broker_received_publishes.append(pkt)
                        if pkt.get("qos", 0) == 1 and pkt.get("packet_id") is not None:
                            writer.write(b"\x40\x02" + struct.pack("!H", pkt["packet_id"]))
                            await writer.drain()
                    elif pkt["packet_type"] == "DISCONNECT":
                        return
        finally:
            writer.close()

    mqtt_broker_port = _free_port()
    mqtt_srv = await asyncio.start_server(handle_mqtt_broker, "127.0.0.1", mqtt_broker_port)

    # 2. Start mock upstream Redis RESP server (TCP)
    async def handle_redis_server(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await reader.read(4096)
            frames = decode_resp_frames(data)
            if frames and frames[0].get("command") == "GET":
                writer.write(b"$11\r\nalice_admin\r\n")
            else:
                writer.write(b"+OK\r\n")
            await writer.drain()
        finally:
            writer.close()

    redis_srv_port = _free_port()
    redis_srv = await asyncio.start_server(handle_redis_server, "127.0.0.1", redis_srv_port)

    # 3. Start mock upstream CoAP UDP server
    class CoapProto(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.DatagramTransport) -> None:
            self.transport = transport

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            pkt = decode_coap_packet(data)
            if pkt:
                reply = build_coap_packet(
                    msg_type=2,  # ACK
                    code_cls=2,
                    code_det=5,  # 2.05 Content
                    message_id=pkt["message_id"],
                    uri_path=pkt["uri_path"],
                    payload={"humidity": 61.5, "sensor": "coap-lab-1"},
                )
                self.transport.sendto(reply, addr)

    loop = asyncio.get_running_loop()
    coap_transport, _ = await loop.create_datagram_endpoint(CoapProto, local_addr=("127.0.0.1", 0))
    coap_srv_port = coap_transport.get_extra_info("sockname")[1]

    # 4. Start mock upstream gRPC + Socket.IO WebSocket HTTP server
    app = web.Application()

    async def handle_grpc(req: web.Request) -> web.Response:
        _ = await req.read()
        proto_bytes = encode_protobuf_string_field(1, "proxylens-grpc-ok") + encode_protobuf_varint_field(2, 2026)
        framed = pack_grpc_frame(proto_bytes, compressed=False)
        return web.Response(
            body=framed,
            headers={"Content-Type": "application/grpc+proto", "grpc-status": "0"},
        )

    async def handle_sio_ws(req: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(req)
        async for msg in ws:
            if msg.type == aiohttp.WSMsgType.TEXT:
                await ws.send_str(msg.data)
                break
        await ws.close()
        return ws

    app.router.add_post("/acme.Billing/GetQuote", handle_grpc)
    app.router.add_get("/socket.io/", handle_sio_ws)
    runner = web.AppRunner(app)
    await runner.setup()
    http_up_port = _free_port()
    await web.TCPSite(runner, "127.0.0.1", http_up_port).start()

    # 5. Start ProxyLens daemon with multi-protocol listeners
    paths = AppPaths(data_dir=tmp_path / "data", cache_dir=tmp_path / "cache").ensure()
    ctrl = CharlesController(paths)
    proxy_port = _free_port()
    control_port = _free_port()
    mqtt_proxy_port = _free_port()
    redis_proxy_port = _free_port()
    coap_proxy_port = _free_port()
    dns_proxy_port = _free_port()
    socks5_proxy_port = _free_port()

    try:
        ctrl.protocol_listeners(action="add", name="mqtt_dev", protocol="mqtt", local_port=mqtt_proxy_port, target_host="127.0.0.1", target_port=mqtt_broker_port)
        ctrl.protocol_listeners(action="add", name="redis_dev", protocol="redis", local_port=redis_proxy_port, target_host="127.0.0.1", target_port=redis_srv_port)
        ctrl.protocol_listeners(action="add", name="coap_dev", protocol="coap", local_port=coap_proxy_port, target_host="127.0.0.1", target_port=coap_srv_port)
        ctrl.protocol_listeners(action="enable_dns", port=dns_proxy_port)
        ctrl.protocol_listeners(action="enable_socks5", port=socks5_proxy_port)

        st = ctrl.proxy_control(action="start", host="127.0.0.1", port=proxy_port, control_port=control_port)
        assert st["running"] is True
        proxy_url = f"http://127.0.0.1:{proxy_port}"

        # --- TEST A: MQTT capture + wildcard query + LIVE topic payload rewrite ---
        pub1 = await asyncio.to_thread(
            ctrl.protocol_inspect_replay,
            action="mqtt_publish",
            host="127.0.0.1",
            port=mqtt_proxy_port,
            topic="sensors/room1/temp",
            payload={"temp": 22.5, "unit": "C"},
            qos=1,
        )
        assert pub1["published"] is True
        assert pub1["connack"]["packets"][0]["packet_type"] == "CONNACK"
        assert pub1["puback"]["packets"][0]["packet_type"] == "PUBACK"

        await asyncio.sleep(0.25)
        mqtt_frames = ctrl.protocol_inspect_replay(action="list_frames", protocol="mqtt", topic="sensors/+/temp")
        assert mqtt_frames["count"] >= 1
        assert broker_received_publishes[-1]["payload_dict"]["temp"] == 22.5

        # Add live MQTT topic rewrite rule!
        rw_mqtt = ctrl.protocol_rules(
            action="add",
            name="spoof_temp_sensor",
            protocol="mqtt",
            direction="client->server",
            topic="sensors/+/temp",
            rule_action="rewrite",
            replace_payload={"temp": 99.9, "mocked_by": "proxylens"},
        )
        await asyncio.to_thread(
            ctrl.protocol_inspect_replay,
            action="mqtt_publish",
            host="127.0.0.1",
            port=mqtt_proxy_port,
            topic="sensors/room1/temp",
            payload={"temp": 21.0},
            qos=1,
        )
        assert broker_received_publishes[-1]["payload_dict"] == {"temp": 99.9, "mocked_by": "proxylens"}
        ctrl.protocol_rules(action="remove", rule_id=rw_mqtt["id"])

        # --- TEST B: Redis RESP capture & decode ---
        redis_res = await asyncio.to_thread(
            ctrl.protocol_inspect_replay,
            action="tcp_send",
            host="127.0.0.1",
            port=redis_proxy_port,
            protocol="redis",
            payload="*2\r\n$3\r\nGET\r\n$4\r\nuser\r\n",
        )
        assert redis_res["decoded_response"]["frames"][0]["reply"] == "alice_admin"
        await asyncio.sleep(0.2)
        assert ctrl.traffic_grep(pattern="alice_admin", scope="protocol")["match_count"] >= 1

        # --- TEST C: CoAP UDP capture & decode ---
        coap_res = await asyncio.to_thread(
            ctrl.protocol_inspect_replay,
            action="udp_send",
            host="127.0.0.1",
            port=coap_proxy_port,
            protocol="coap",
            coap_path="/sensors/humidity",
        )
        assert coap_res["decoded_response"]["protocol"] == "coap"
        assert coap_res["decoded_response"]["payload_dict"]["humidity"] == 61.5

        # --- TEST D: DNS Proxy + Live DNS Spoofing ---
        ctrl.dns_spoof(action="add", host="iot.internal.test", target_ip="10.42.0.99")
        dns_res = await asyncio.to_thread(
            ctrl.protocol_inspect_replay,
            action="dns_query",
            host="127.0.0.1",
            port=dns_proxy_port,
            qname="iot.internal.test",
            qtype="A",
        )
        assert dns_res["response_code"] == "NOERROR"
        assert dns_res["answers"][0]["data"] == "10.42.0.99"
        await asyncio.sleep(0.2)
        assert ctrl.traffic_sequence(method="DNS")["total_matching"] >= 1

        # --- TEST E: SOCKS5 listener live handshake ---
        def _socks5_handshake() -> bytes:
            with socket.create_connection(("127.0.0.1", socks5_proxy_port), timeout=3.0) as s5:
                s5.sendall(b"\x05\x01\x00")
                return s5.recv(2)

        assert await asyncio.to_thread(_socks5_handshake) == b"\x05\x00"

        # --- TEST F: gRPC Protobuf wire decoding over HTTP ---
        req_proto = encode_protobuf_string_field(1, "req-item-42")
        async with httpx.AsyncClient(proxy=proxy_url, timeout=10.0) as client:
            r_grpc = await client.post(
                f"http://127.0.0.1:{http_up_port}/acme.Billing/GetQuote",
                headers={"Content-Type": "application/grpc+proto"},
                content=pack_grpc_frame(req_proto),
            )
            assert r_grpc.status_code == 200
        await asyncio.sleep(0.2)
        grpc_grep = ctrl.traffic_grep(pattern="proxylens-grpc-ok", scope="response_body")
        assert grpc_grep["match_count"] >= 1
        grpc_fid = grpc_grep["matches"][0]["flow_id"]
        assert ctrl.traffic_query_dict(flow_id=grpc_fid, query="messages[0].protobuf_dict.field_2")["result"] == 2026

        # --- TEST G: Socket.IO WebSocket subprotocol decode + live event rewrite ---
        rw_sio = ctrl.protocol_rules(
            action="add",
            name="rewrite_chat",
            protocol="socket.io",
            direction="client->server",
            event="chat_message",
            match_text="hello",
            replace_text="HI_FROM_PROXYLENS",
        )
        async with aiohttp.ClientSession() as ws_sess:
            async with ws_sess.ws_connect(f"http://127.0.0.1:{http_up_port}/socket.io/", proxy=proxy_url) as ws:
                await ws.send_str('42["chat_message",{"text":"hello"}]')
                echoed = await ws.receive_str(timeout=5.0)
                assert "HI_FROM_PROXYLENS" in echoed
        ctrl.protocol_rules(action="remove", rule_id=rw_sio["id"])

        await asyncio.sleep(0.2)
        sio_frames = ctrl.protocol_inspect_replay(action="list_frames", protocol="socket.io", event="chat_message")
        assert sio_frames["count"] >= 1
    finally:
        ctrl.proxy_control(action="stop")
        mqtt_srv.close()
        redis_srv.close()
        coap_transport.close()
        await runner.cleanup()
