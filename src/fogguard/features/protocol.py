"""Edge-IIoTset-compatible protocol-field extractor (edgeiiot-v1)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fogguard.features.pcap import ParsedPacket, iter_pcap_packets


def _parse_http_fields(payload: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {
        "http.content_length": 0.0,
        "http.request.method": "0",
        "http.referer": "0",
        "http.request.version": "0",
        "http.response": 0.0,
        "http.request.full_uri": "0",
        "http.request.uri.query": "0",
        "http.file_data": "0",
    }
    if not payload:
        return out
    try:
        text = payload.decode("utf-8", errors="ignore")
    except Exception:
        return out

    if text.startswith(("GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ")):
        first_line = text.split("\r\n", 1)[0]
        parts = first_line.split(" ")
        if len(parts) >= 3:
            out["http.request.method"] = parts[0]
            uri = parts[1]
            out["http.request.full_uri"] = uri
            if "?" in uri:
                out["http.request.uri.query"] = uri.split("?", 1)[1]
            out["http.request.version"] = parts[2]
    elif text.startswith("HTTP/"):
        out["http.response"] = 1.0
        m = re.search(r"Content-Length:\s*(\d+)", text, flags=re.IGNORECASE)
        if m:
            out["http.content_length"] = float(m.group(1))
    m_ref = re.search(r"Referer:\s*([^\r\n]+)", text, flags=re.IGNORECASE)
    if m_ref:
        out["http.referer"] = m_ref.group(1).strip()
    if "\r\n\r\n" in text:
        body = text.split("\r\n\r\n", 1)[1]
        if body:
            out["http.file_data"] = body[:128]
    return out


def _parse_mqtt_fields(payload: bytes, port_match: bool) -> dict[str, Any]:
    out: dict[str, Any] = {
        "mqtt.conack.flags": "0",
        "mqtt.conflag.cleansess": 0.0,
        "mqtt.conflags": 0.0,
        "mqtt.hdrflags": 0.0,
        "mqtt.len": 0.0,
        "mqtt.msg_decoded_as": 0.0,
        "mqtt.msg": "0",
        "mqtt.msgtype": 0.0,
        "mqtt.proto_len": 0.0,
        "mqtt.protoname": "0",
        "mqtt.topic": "0",
        "mqtt.topic_len": 0.0,
        "mqtt.ver": 0.0,
    }
    if not port_match or len(payload) < 2:
        return out
    hdr = payload[0]
    msgtype = (hdr >> 4) & 0x0F
    rem_len = payload[1]
    out["mqtt.hdrflags"] = float(hdr)
    out["mqtt.msgtype"] = float(msgtype)
    out["mqtt.len"] = float(rem_len)
    if msgtype == 1 and len(payload) >= 10:
        proto_len = int.from_bytes(payload[2:4], "big")
        if 4 + proto_len + 2 <= len(payload):
            pname = payload[4 : 4 + proto_len].decode("ascii", errors="ignore")
            ver = payload[4 + proto_len]
            cflags = payload[5 + proto_len]
            out["mqtt.proto_len"] = float(proto_len)
            out["mqtt.protoname"] = pname or "0"
            out["mqtt.ver"] = float(ver)
            out["mqtt.conflags"] = float(cflags)
            out["mqtt.conflag.cleansess"] = float(1 if (cflags & 0x02) else 0)
    elif msgtype == 2 and len(payload) >= 4:
        out["mqtt.conack.flags"] = f"0x{payload[2]:02x}"
    elif msgtype == 3 and len(payload) >= 4:
        tlen = int.from_bytes(payload[2:4], "big")
        if 4 + tlen <= len(payload):
            topic = payload[4 : 4 + tlen].decode("utf-8", errors="ignore")
            out["mqtt.topic_len"] = float(tlen)
            out["mqtt.topic"] = topic or "0"
            out["mqtt.msg"] = payload[4 + tlen :].decode("utf-8", errors="ignore")[:128] or "0"
    return out


class EdgeIIoTProtocolExtractor:
    """Extract edgeiiot-v1 protocol-level records from ParsedPacket streams."""

    def extract_packets(self, packets: Iterable[ParsedPacket]) -> list[dict[str, Any]]:
        """Convert ParsedPacket stream into edgeiiot-v1 feature dictionaries."""
        records: list[dict[str, Any]] = []
        udp_streams: dict[tuple[str, str, int, int], tuple[int, float]] = {}
        next_udp_stream = 1
        seen_dns_qnames: set[str] = set()

        for pkt in packets:
            ts_str = datetime.fromtimestamp(pkt.ts, tz=UTC).isoformat()
            is_tcp = pkt.protocol == 6
            is_udp = pkt.protocol == 17
            is_icmp = pkt.protocol == 1

            udp_stream_id = 0.0
            udp_delta = 0.0
            if is_udp:
                ep1 = (pkt.src_ip, pkt.src_port)
                ep2 = (pkt.dst_ip, pkt.dst_port)
                ukey = (
                    (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port)
                    if ep1 <= ep2
                    else (pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port)
                )
                if ukey in udp_streams:
                    sid, prev_ts = udp_streams[ukey]
                    udp_stream_id = float(sid)
                    udp_delta = max(0.0, pkt.ts - prev_ts)
                    udp_streams[ukey] = (sid, pkt.ts)
                else:
                    sid = next_udp_stream
                    next_udp_stream += 1
                    udp_streams[ukey] = (sid, pkt.ts)
                    udp_stream_id = float(sid)

            http_fields = (
                _parse_http_fields(pkt.payload)
                if is_tcp and (pkt.src_port in (80, 8080) or pkt.dst_port in (80, 8080))
                else _parse_http_fields(b"")
            )
            mqtt_fields = _parse_mqtt_fields(
                pkt.payload, is_tcp and (pkt.src_port == 1883 or pkt.dst_port == 1883)
            )

            dns_len_str = "0"
            dns_name_num = 0.0
            dns_qtype = 0.0
            dns_retrans = 0.0
            if is_udp and (pkt.src_port == 53 or pkt.dst_port == 53) and len(pkt.payload) > 12:
                # Parse first DNS QNAME label length sequence
                idx = 12
                labels: list[str] = []
                while idx < len(pkt.payload):
                    ln = pkt.payload[idx]
                    if ln == 0 or ln >= 64:
                        break
                    labels.append(
                        pkt.payload[idx + 1 : idx + 1 + ln].decode("ascii", errors="ignore")
                    )
                    idx += 1 + ln
                qname = ".".join(labels)
                if qname:
                    dns_len_str = str(len(qname))
                    dns_name_num = float(len(qname))
                    if qname in seen_dns_qnames:
                        dns_retrans = 1.0
                    seen_dns_qnames.add(qname)
                if idx + 3 <= len(pkt.payload):
                    dns_qtype = float(int.from_bytes(pkt.payload[idx + 1 : idx + 3], "big"))

            rec: dict[str, Any] = {
                "frame.time": ts_str,
                "ip.src_host": pkt.src_ip,
                "ip.dst_host": pkt.dst_ip,
                "arp.dst.proto_ipv4": "0",
                "arp.opcode": 0.0,
                "arp.hw.size": 0.0,
                "arp.src.proto_ipv4": "0",
                "icmp.checksum": float(pkt.icmp_checksum if is_icmp else 0),
                "icmp.seq_le": float(pkt.icmp_seq if is_icmp else 0),
                "icmp.transmit_timestamp": 0.0,
                "icmp.unused": 0.0,
                **http_fields,
                "http.tls_port": float(pkt.dst_port if is_tcp and pkt.dst_port == 443 else 0),
                "tcp.ack": float(pkt.tcp_ack if is_tcp else 0),
                "tcp.ack_raw": float(pkt.tcp_ack if is_tcp else 0),
                "tcp.checksum": float(pkt.tcp_checksum if is_tcp else 0),
                "tcp.connection.fin": float(1 if (is_tcp and (pkt.tcp_flags & 0x01)) else 0),
                "tcp.connection.rst": float(1 if (is_tcp and (pkt.tcp_flags & 0x04)) else 0),
                "tcp.connection.syn": float(1 if (is_tcp and (pkt.tcp_flags & 0x02)) else 0),
                "tcp.connection.synack": float(
                    1 if (is_tcp and ((pkt.tcp_flags & 0x12) == 0x12)) else 0
                ),
                "tcp.dstport": float(pkt.dst_port if is_tcp else 0),
                "tcp.flags": float(pkt.tcp_flags if is_tcp else 0),
                "tcp.flags.ack": float(1 if (is_tcp and (pkt.tcp_flags & 0x10)) else 0),
                "tcp.len": float(pkt.payload_len if is_tcp else 0),
                "tcp.options": "0",
                "tcp.payload": pkt.payload[:32].hex() if (is_tcp and pkt.payload) else "0",
                "tcp.seq": float(pkt.tcp_seq if is_tcp else 0),
                "tcp.srcport": float(pkt.src_port if is_tcp else 0),
                "udp.port": float(pkt.dst_port if is_udp else 0),
                "udp.stream": udp_stream_id,
                "udp.time_delta": round(udp_delta, 6),
                "dns.qry.name": dns_name_num,
                "dns.qry.name.len": dns_len_str,
                "dns.qry.qu": 0.0,
                "dns.qry.type": dns_qtype,
                "dns.retransmission": dns_retrans,
                "dns.retransmit_request": 0.0,
                "dns.retransmit_request_in": 0.0,
                **mqtt_fields,
                "mbtcp.len": 0.0,
                "mbtcp.trans_id": 0.0,
                "mbtcp.unit_id": 0.0,
            }
            records.append(rec)
        return records

    def extract_pcap(self, pcap_path: Path) -> list[dict[str, Any]]:
        """Extract edgeiiot-v1 records directly from a libpcap capture file."""
        return self.extract_packets(iter_pcap_packets(pcap_path))
