"""Deterministic synthetic IDS datasets and pure-Python golden PCAP generator."""

from __future__ import annotations

import ipaddress
import socket
import struct
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from fogguard.data.contracts import load_contract


def _build_ipv4_tcp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload: bytes,
) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    tcp_hdr_len = 20
    ip_total_len = 20 + tcp_hdr_len + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total_len,
        1,
        0,
        64,
        socket.IPPROTO_TCP,
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        (tcp_hdr_len // 4) << 4,
        flags,
        window,
        0,
        0,
    )
    return eth + ip_hdr + tcp_hdr + payload


def _build_ipv4_udp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    udp_len = 8 + len(payload)
    ip_total_len = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total_len,
        2,
        0,
        64,
        socket.IPPROTO_UDP,
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    return eth + ip_hdr + udp_hdr + payload


def _build_ipv4_icmp_packet(
    src_ip: str,
    dst_ip: str,
    icmp_type: int,
    code: int,
    seq: int,
    payload: bytes,
) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    icmp_len = 8 + len(payload)
    ip_total_len = 20 + icmp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total_len,
        3,
        0,
        64,
        socket.IPPROTO_ICMP,
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    icmp_hdr = struct.pack("!BBHHH", icmp_type, code, 0x1234, 1, seq)
    return eth + ip_hdr + icmp_hdr + payload


def write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> Path:
    """Write standard libpcap little-endian Ethernet capture file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    global_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with path.open("wb") as f:
        f.write(global_hdr)
        for ts, raw in sorted(packets, key=lambda x: x[0]):
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec >= 1_000_000:
                sec += 1
                usec -= 1_000_000
            rec_hdr = struct.pack("<IIII", sec, usec, len(raw), len(raw))
            f.write(rec_hdr)
            f.write(raw)
    return path


def generate_golden_pcap(path: Path) -> Path:
    """Generate a deterministic multi-protocol golden PCAP for feature parity & demo replay."""
    base_ts = 1_700_000_000.0
    packets: list[tuple[float, bytes]] = []

    # 1. Benign HTTP GET + response flow
    packets.append(
        (
            base_ts + 0.000,
            _build_ipv4_tcp_packet("192.168.10.20", "10.0.1.50", 51000, 80, 1, 0, 0x02, 29200, b""),
        )
    )
    packets.append(
        (
            base_ts + 0.005,
            _build_ipv4_tcp_packet(
                "10.0.1.50", "192.168.10.20", 80, 51000, 100, 2, 0x12, 28960, b""
            ),
        )
    )
    packets.append(
        (
            base_ts + 0.010,
            _build_ipv4_tcp_packet(
                "192.168.10.20",
                "10.0.1.50",
                51000,
                80,
                2,
                101,
                0x18,
                29200,
                b"GET /api/status HTTP/1.1\r\nHost: edge\r\n\r\n",
            ),
        )
    )
    packets.append(
        (
            base_ts + 0.025,
            _build_ipv4_tcp_packet(
                "10.0.1.50",
                "192.168.10.20",
                80,
                51000,
                101,
                40,
                0x18,
                28960,
                b'HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{"status":"ok"}',
            ),
        )
    )
    packets.append(
        (
            base_ts + 0.040,
            _build_ipv4_tcp_packet(
                "192.168.10.20", "10.0.1.50", 51000, 80, 40, 155, 0x11, 29200, b""
            ),
        )
    )

    # 2. Benign UDP DNS flow
    dns_query = (
        b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06sensor\x03iot\x00\x00\x01\x00\x01"
    )
    dns_resp = dns_query + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x01\x02"
    packets.append(
        (
            base_ts + 0.100,
            _build_ipv4_udp_packet("192.168.10.21", "10.0.1.53", 43210, 53, dns_query),
        )
    )
    packets.append(
        (base_ts + 0.112, _build_ipv4_udp_packet("10.0.1.53", "192.168.10.21", 53, 43210, dns_resp))
    )

    # 3. Benign IoT MQTT CONNECT + PUBLISH flow
    mqtt_connect = b"\x10\x12\x00\x04MQTT\x04\x02\x00\x3c\x00\x06edge01"
    mqtt_connack = b"\x20\x02\x00\x00"
    mqtt_pub = b"\x30\x16\x00\x0bsensor/temp23.5C"
    packets.append(
        (
            base_ts + 0.200,
            _build_ipv4_tcp_packet(
                "192.168.20.10", "10.0.2.10", 52001, 1883, 1, 1, 0x18, 8192, mqtt_connect
            ),
        )
    )
    packets.append(
        (
            base_ts + 0.206,
            _build_ipv4_tcp_packet(
                "10.0.2.10", "192.168.20.10", 1883, 52001, 1, 21, 0x18, 16384, mqtt_connack
            ),
        )
    )
    packets.append(
        (
            base_ts + 0.250,
            _build_ipv4_tcp_packet(
                "192.168.20.10", "10.0.2.10", 52001, 1883, 21, 5, 0x18, 8192, mqtt_pub
            ),
        )
    )

    # 4. Scripted DDoS-HOIC-like HTTP flood flow (isolated lab traffic pattern)
    for k in range(25):
        packets.append(
            (
                base_ts + 0.500 + k * 0.001,
                _build_ipv4_tcp_packet(
                    "10.99.0.100",
                    "10.0.1.50",
                    60000,
                    80,
                    1 + k * 64,
                    1,
                    0x18 if k > 0 else 0x02,
                    65535,
                    b"GET /?flood=1 HTTP/1.1\r\nHost: target\r\n\r\n" if k > 0 else b"",
                ),
            )
        )

    # 5. Scripted UDP flood burst (LOIC-UDP pattern)
    for k in range(20):
        packets.append(
            (
                base_ts + 0.800 + k * 0.0015,
                _build_ipv4_udp_packet("10.99.0.101", "10.0.1.50", 61000, 9999, b"X" * 256),
            )
        )

    # 6. Scripted ICMP burst
    for k in range(10):
        packets.append(
            (
                base_ts + 1.000 + k * 0.002,
                _build_ipv4_icmp_packet("10.99.0.102", "10.0.1.50", 8, 0, k + 1, b"ICMPFLOOD" * 4),
            )
        )

    return write_pcap(path, packets)


def generate_synthetic_cicids2018(out_csv: Path, *, n_rows: int = 6000, seed: int = 42) -> Path:
    """Generate deterministic 3-class synthetic CSE-CIC-IDS2018-compatible CSV."""
    rng = np.random.RandomState(seed)
    contract = load_contract("cicflow-v1")

    # Imbalanced proportions mirroring Paper B Table 1 (65% HOIC, 34% Benign, ~1% LOIC-UDP)
    n_udp = max(min(20, max(1, n_rows // 10)), int(round(n_rows * 0.03)))
    n_benign = int(round((n_rows - n_udp) * 0.35))
    n_hoic = max(1, n_rows - n_benign - n_udp)

    labels = (
        ["DDOS attack-HOIC"] * n_hoic + ["Benign"] * n_benign + ["DDOS attack-LOIC-UDP"] * n_udp
    )
    total = len(labels)
    data: dict[str, Any] = {}

    for spec in contract.features:
        if spec.name == "Timestamp":
            data[spec.name] = [
                f"21/02/2018 08:{(i // 60) % 60:02d}:{i % 60:02d}" for i in range(total)
            ]
            continue
        if spec.name == "Dst Port":
            ports = np.concatenate(
                [
                    np.full(n_hoic, 80),
                    rng.choice([80, 443, 53], size=n_benign),
                    np.full(n_udp, 80),
                ]
            )
            data[spec.name] = ports
            continue
        if spec.name == "Protocol":
            protos = np.concatenate(
                [np.full(n_hoic, 6), rng.choice([6, 17], size=n_benign), np.full(n_udp, 17)]
            )
            data[spec.name] = protos
            continue

        # Class-conditioned distributions with realistic overlap (avoids trivial 100% separation)
        b_vals = rng.lognormal(mean=2.5, sigma=0.9, size=n_benign)
        h_vals = rng.lognormal(mean=3.6, sigma=1.1, size=n_hoic)
        u_vals = rng.lognormal(mean=4.2, sigma=0.8, size=n_udp)

        if "Pkt" in spec.name and "Len" not in spec.name:
            b_vals = rng.poisson(6, size=n_benign).astype(float)
            h_vals = rng.poisson(18, size=n_hoic).astype(float)
            u_vals = rng.poisson(45, size=n_udp).astype(float)
        elif "Flag" in spec.name or "PSH" in spec.name or "SYN" in spec.name:
            b_vals = rng.binomial(2, 0.35, size=n_benign).astype(float)
            h_vals = rng.binomial(4, 0.65, size=n_hoic).astype(float)
            u_vals = np.zeros(n_udp, dtype=float)
        elif (
            ("Avg" in spec.name and "Byts/b" in spec.name)
            or "Blk" in spec.name
            or "Pkts/b" in spec.name
        ):
            b_vals = np.zeros(n_benign, dtype=float)
            h_vals = np.zeros(n_hoic, dtype=float)
            u_vals = np.zeros(n_udp, dtype=float)

        combined = np.concatenate([h_vals, b_vals, u_vals])
        if spec.min_value is not None:
            combined = np.maximum(combined, max(0.0, spec.min_value))
        if spec.max_value is not None:
            combined = np.minimum(combined, spec.max_value)
        data[spec.name] = np.round(combined, 4)

    data[contract.label_column] = labels
    df = pd.DataFrame(data).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out_csv, index=False)
    return out_csv


def generate_synthetic_edgeiiot(out_csv: Path, *, n_rows: int = 6000, seed: int = 42) -> Path:
    """Generate deterministic 15-class synthetic Edge-IIoTset-compatible CSV."""
    rng = np.random.RandomState(seed)
    contract = load_contract("edgeiiot-v1")
    weights = np.array(
        [
            0.64,
            0.06,
            0.05,
            0.03,
            0.03,
            0.03,
            0.03,
            0.03,
            0.02,
            0.02,
            0.02,
            0.015,
            0.01,
            0.008,
            0.007,
        ]
    )
    weights = weights / weights.sum()
    counts = np.maximum(15, np.round(weights * n_rows).astype(int))
    labels: list[str] = []
    for cls_name, cnt in zip(contract.classes, counts, strict=True):
        labels.extend([cls_name] * int(cnt))
    total = len(labels)

    cls_idx = np.concatenate([np.full(int(cnt), i) for i, cnt in enumerate(counts)])
    data: dict[str, Any] = {}
    for f_i, spec in enumerate(contract.features):
        if spec.dtype == "string":
            if "ip" in spec.name:
                data[spec.name] = [f"10.0.{int(c)}.{(i % 200) + 1}" for i, c in enumerate(cls_idx)]
            elif spec.name == "http.request.method":
                methods = np.where(np.isin(cls_idx, [3, 7, 11]), "POST", "GET")
                data[spec.name] = methods.tolist()
            elif spec.name == "mqtt.protoname":
                data[spec.name] = ["MQTT" if i % 4 == 0 else "0" for i in range(total)]
            else:
                data[spec.name] = [f"val_{int(c) % 4}" for c in cls_idx]
        else:
            # Generate structured multi-class protocol signatures with natural class overlap
            means = (cls_idx + 1) * 0.45 + (f_i % 5) * 0.3
            vals = np.abs(rng.normal(loc=means, scale=1.1, size=total))
            if spec.min_value is not None:
                vals = np.maximum(vals, spec.min_value)
            if spec.max_value is not None:
                vals = np.minimum(vals, spec.max_value)
            data[spec.name] = np.round(vals, 4)

    data[contract.label_column] = labels
    df = pd.DataFrame(data).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out_csv, index=False)
    return out_csv
