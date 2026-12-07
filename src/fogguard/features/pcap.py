"""Pure-Python libpcap parser for offline golden and captured packet streams."""

from __future__ import annotations

import ipaddress
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ParsedPacket:
    """Normalized packet representation extracted from Ethernet/IPv4 captures."""

    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    ip_len: int
    l4_header_len: int
    payload: bytes
    tcp_flags: int = 0
    tcp_seq: int = 0
    tcp_ack: int = 0
    tcp_window: int = 0
    tcp_checksum: int = 0
    icmp_checksum: int = 0
    icmp_seq: int = 0

    @property
    def payload_len(self) -> int:
        return len(self.payload)


def parse_ethernet_ipv4_frame(ts: float, frame: bytes) -> ParsedPacket | None:
    """Parse an Ethernet + IPv4 (+ TCP/UDP/ICMP) frame into a ParsedPacket."""
    if len(frame) < 34:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype != 0x0800:
        return None

    ip_offset = 14
    ver_ihl = frame[ip_offset]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(frame) < ip_offset + ihl:
        return None

    ip_total_len = struct.unpack("!H", frame[ip_offset + 2 : ip_offset + 4])[0]
    proto = frame[ip_offset + 9]
    src_ip = str(ipaddress.IPv4Address(frame[ip_offset + 12 : ip_offset + 16]))
    dst_ip = str(ipaddress.IPv4Address(frame[ip_offset + 16 : ip_offset + 20]))

    l4_offset = ip_offset + ihl
    end_offset = min(len(frame), ip_offset + ip_total_len) if ip_total_len > 0 else len(frame)

    if proto == 6 and end_offset >= l4_offset + 20:
        src_port, dst_port, seq, ack, data_off_res, flags, window, checksum, _ = struct.unpack(
            "!HHIIBBHHH", frame[l4_offset : l4_offset + 20]
        )
        tcp_hdr_len = max(20, (data_off_res >> 4) * 4)
        payload = frame[min(end_offset, l4_offset + tcp_hdr_len) : end_offset]
        return ParsedPacket(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=proto,
            ip_len=ip_total_len,
            l4_header_len=tcp_hdr_len,
            payload=payload,
            tcp_flags=flags,
            tcp_seq=seq,
            tcp_ack=ack,
            tcp_window=window,
            tcp_checksum=checksum,
        )

    if proto == 17 and end_offset >= l4_offset + 8:
        src_port, dst_port, _udp_len, _checksum = struct.unpack(
            "!HHHH", frame[l4_offset : l4_offset + 8]
        )
        payload = frame[l4_offset + 8 : end_offset]
        return ParsedPacket(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=proto,
            ip_len=ip_total_len,
            l4_header_len=8,
            payload=payload,
        )

    if proto == 1 and end_offset >= l4_offset + 8:
        _itype, _icode, icmp_csum, _ident, icmp_seq = struct.unpack(
            "!BBHHH", frame[l4_offset : l4_offset + 8]
        )
        payload = frame[l4_offset + 8 : end_offset]
        return ParsedPacket(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=0,
            dst_port=0,
            protocol=proto,
            ip_len=ip_total_len,
            l4_header_len=8,
            payload=payload,
            icmp_checksum=icmp_csum,
            icmp_seq=icmp_seq,
        )

    return None


def iter_pcap_packets(pcap_path: Path) -> Iterator[ParsedPacket]:
    """Yield ParsedPacket records from a libpcap capture file."""
    with pcap_path.open("rb") as f:
        ghdr = f.read(24)
        if len(ghdr) < 24:
            return
        magic = ghdr[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"
            nano = False
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"
            nano = False
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian = "<"
            nano = True
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian = ">"
            nano = True
        else:
            raise ValueError(f"Unsupported pcap magic header: {magic!r}")

        _v_maj, _v_min, _tz, _sigfigs, _snaplen, linktype = struct.unpack(
            f"{endian}HHIIII", ghdr[4:]
        )
        if linktype != 1:
            raise ValueError(f"Only Ethernet (DLT_EN10MB=1) pcaps supported, got {linktype}")

        rec_fmt = f"{endian}IIII"
        while True:
            rhdr = f.read(16)
            if len(rhdr) < 16:
                break
            sec, subsec, incl_len, _orig_len = struct.unpack(rec_fmt, rhdr)
            raw = f.read(incl_len)
            if len(raw) < incl_len:
                break
            ts = float(sec) + (subsec / 1e9 if nano else subsec / 1e6)
            pkt = parse_ethernet_ipv4_frame(ts, raw)
            if pkt is not None:
                yield pkt
