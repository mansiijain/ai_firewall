"""CICFlowMeter-compatible bidirectional flow feature extractor (cicflow-v1)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np

from fogguard.features.pcap import ParsedPacket, iter_pcap_packets


def _stats(vals: list[float]) -> tuple[float, float, float, float]:
    """Return (min, max, mean, std) using sample std when n > 1 else 0."""
    if not vals:
        return 0.0, 0.0, 0.0, 0.0
    arr = np.asarray(vals, dtype=np.float64)
    std = float(np.std(arr, ddof=1)) if len(arr) > 1 else 0.0
    return float(np.min(arr)), float(np.max(arr)), float(np.mean(arr)), std


@dataclass
class _FlowState:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    start_ts: float
    last_ts: float
    fwd_last_ts: float | None = None
    bwd_last_ts: float | None = None
    fwd_lens: list[float] = field(default_factory=list)
    bwd_lens: list[float] = field(default_factory=list)
    all_lens: list[float] = field(default_factory=list)
    flow_iats_us: list[float] = field(default_factory=list)
    fwd_iats_us: list[float] = field(default_factory=list)
    bwd_iats_us: list[float] = field(default_factory=list)
    fwd_hdr_bytes: int = 0
    bwd_hdr_bytes: int = 0
    fwd_hdr_lens: list[int] = field(default_factory=list)
    fwd_act_data_pkts: int = 0
    init_fwd_win: int = -1
    init_bwd_win: int = -1
    fwd_psh: int = 0
    bwd_psh: int = 0
    fwd_urg: int = 0
    bwd_urg: int = 0
    fin_cnt: int = 0
    syn_cnt: int = 0
    rst_cnt: int = 0
    psh_cnt: int = 0
    ack_cnt: int = 0
    urg_cnt: int = 0
    cwe_cnt: int = 0
    ece_cnt: int = 0
    subflows: int = 1
    active_durations_us: list[float] = field(default_factory=list)
    idle_durations_us: list[float] = field(default_factory=list)
    _active_start_ts: float = 0.0

    def __post_init__(self) -> None:
        self._active_start_ts = self.start_ts


class CICFlowExtractor:
    """Extract bidirectional CICFlowMeter-compatible flow features from packets."""

    def __init__(self, *, flow_timeout_s: float = 120.0, idle_threshold_s: float = 1.0):
        self.flow_timeout_s = flow_timeout_s
        self.idle_threshold_s = idle_threshold_s

    @staticmethod
    def _flow_key(pkt: ParsedPacket) -> tuple[str, str, int, int, int]:
        ep1 = (pkt.src_ip, pkt.src_port)
        ep2 = (pkt.dst_ip, pkt.dst_port)
        if ep1 <= ep2:
            return (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.protocol)
        return (pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port, pkt.protocol)

    def extract_flows(self, packets: Iterable[ParsedPacket]) -> list[dict[str, Any]]:
        """Accumulate packets into bidirectional flows and return cicflow-v1 records."""
        active: dict[tuple[str, str, int, int, int], _FlowState] = {}
        completed: list[_FlowState] = []

        for pkt in packets:
            key = self._flow_key(pkt)
            st = active.get(key)
            if st is not None and (pkt.ts - st.start_ts) > self.flow_timeout_s:
                completed.append(st)
                st = None

            if st is None:
                st = _FlowState(
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    protocol=pkt.protocol,
                    start_ts=pkt.ts,
                    last_ts=pkt.ts,
                )
                active[key] = st
            else:
                gap_s = max(0.0, pkt.ts - st.last_ts)
                st.flow_iats_us.append(gap_s * 1_000_000.0)
                if gap_s >= self.idle_threshold_s:
                    active_us = max(0.0, st.last_ts - st._active_start_ts) * 1_000_000.0
                    if active_us > 0:
                        st.active_durations_us.append(active_us)
                    st.idle_durations_us.append(gap_s * 1_000_000.0)
                    st._active_start_ts = pkt.ts
                    st.subflows += 1
                st.last_ts = pkt.ts

            is_fwd = pkt.src_ip == st.src_ip and pkt.src_port == st.src_port
            plen = float(pkt.payload_len)
            st.all_lens.append(plen)

            if is_fwd:
                if st.fwd_last_ts is not None:
                    st.fwd_iats_us.append(max(0.0, pkt.ts - st.fwd_last_ts) * 1_000_000.0)
                st.fwd_last_ts = pkt.ts
                st.fwd_lens.append(plen)
                st.fwd_hdr_bytes += pkt.l4_header_len
                st.fwd_hdr_lens.append(pkt.l4_header_len)
                if plen > 0:
                    st.fwd_act_data_pkts += 1
                if st.init_fwd_win == -1 and pkt.protocol == 6:
                    st.init_fwd_win = pkt.tcp_window
            else:
                if st.bwd_last_ts is not None:
                    st.bwd_iats_us.append(max(0.0, pkt.ts - st.bwd_last_ts) * 1_000_000.0)
                st.bwd_last_ts = pkt.ts
                st.bwd_lens.append(plen)
                st.bwd_hdr_bytes += pkt.l4_header_len
                if st.init_bwd_win == -1 and pkt.protocol == 6:
                    st.init_bwd_win = pkt.tcp_window

            if pkt.protocol == 6:
                flags = pkt.tcp_flags
                if flags & 0x01:
                    st.fin_cnt += 1
                if flags & 0x02:
                    st.syn_cnt += 1
                if flags & 0x04:
                    st.rst_cnt += 1
                if flags & 0x08:
                    st.psh_cnt += 1
                    if is_fwd:
                        st.fwd_psh += 1
                    else:
                        st.bwd_psh += 1
                if flags & 0x10:
                    st.ack_cnt += 1
                if flags & 0x20:
                    st.urg_cnt += 1
                    if is_fwd:
                        st.fwd_urg += 1
                    else:
                        st.bwd_urg += 1
                if flags & 0x40:
                    st.ece_cnt += 1
                if flags & 0x80:
                    st.cwe_cnt += 1

        completed.extend(active.values())
        return [self._finalize_flow(st) for st in completed]

    def extract_pcap(self, pcap_path: Path) -> list[dict[str, Any]]:
        """Extract cicflow-v1 records directly from a libpcap file."""
        return self.extract_flows(iter_pcap_packets(pcap_path))

    @staticmethod
    def _finalize_flow(st: _FlowState) -> dict[str, Any]:
        dur_us = max(0.0, (st.last_ts - st.start_ts) * 1_000_000.0)
        dur_s = max(dur_us / 1_000_000.0, 1e-6)

        tot_fwd = len(st.fwd_lens)
        tot_bwd = len(st.bwd_lens)
        tot_pkts = tot_fwd + tot_bwd
        totlen_fwd = float(sum(st.fwd_lens))
        totlen_bwd = float(sum(st.bwd_lens))

        fwd_min, fwd_max, fwd_mean, fwd_std = _stats(st.fwd_lens)
        bwd_min, bwd_max, bwd_mean, bwd_std = _stats(st.bwd_lens)
        pkt_min, pkt_max, pkt_mean, pkt_std = _stats(st.all_lens)
        pkt_var = pkt_std**2

        fiat_min, fiat_max, fiat_mean, fiat_std = _stats(st.flow_iats_us)
        fwdiat_min, fwdiat_max, fwdiat_mean, fwdiat_std = _stats(st.fwd_iats_us)
        bwdiat_min, bwdiat_max, bwdiat_mean, bwdiat_std = _stats(st.bwd_iats_us)
        act_min, act_max, act_mean, act_std = _stats(st.active_durations_us)
        idle_min, idle_max, idle_mean, idle_std = _stats(st.idle_durations_us)

        ts_str = datetime.fromtimestamp(st.start_ts, tz=UTC).strftime("%d/%m/%Y %H:%M:%S")
        sf = max(1, st.subflows)
        down_up = float(tot_bwd // tot_fwd) if tot_fwd > 0 else 0.0

        return {
            "src_ip": st.src_ip,
            "dst_ip": st.dst_ip,
            "src_port": st.src_port,
            "Dst Port": int(st.dst_port),
            "Protocol": int(st.protocol),
            "Timestamp": ts_str,
            "Flow Duration": round(dur_us, 4),
            "Tot Fwd Pkts": float(tot_fwd),
            "Tot Bwd Pkts": float(tot_bwd),
            "TotLen Fwd Pkts": totlen_fwd,
            "TotLen Bwd Pkts": totlen_bwd,
            "Fwd Pkt Len Max": fwd_max,
            "Fwd Pkt Len Min": fwd_min,
            "Fwd Pkt Len Mean": round(fwd_mean, 6),
            "Fwd Pkt Len Std": round(fwd_std, 6),
            "Bwd Pkt Len Max": bwd_max,
            "Bwd Pkt Len Min": bwd_min,
            "Bwd Pkt Len Mean": round(bwd_mean, 6),
            "Bwd Pkt Len Std": round(bwd_std, 6),
            "Flow Byts/s": round((totlen_fwd + totlen_bwd) / dur_s, 6),
            "Flow Pkts/s": round(tot_pkts / dur_s, 6),
            "Flow IAT Mean": round(fiat_mean, 6),
            "Flow IAT Std": round(fiat_std, 6),
            "Flow IAT Max": fiat_max,
            "Flow IAT Min": fiat_min,
            "Fwd IAT Tot": float(sum(st.fwd_iats_us)),
            "Fwd IAT Mean": round(fwdiat_mean, 6),
            "Fwd IAT Std": round(fwdiat_std, 6),
            "Fwd IAT Max": fwdiat_max,
            "Fwd IAT Min": fwdiat_min,
            "Bwd IAT Tot": float(sum(st.bwd_iats_us)),
            "Bwd IAT Mean": round(bwdiat_mean, 6),
            "Bwd IAT Std": round(bwdiat_std, 6),
            "Bwd IAT Max": bwdiat_max,
            "Bwd IAT Min": bwdiat_min,
            "Fwd PSH Flags": float(st.fwd_psh),
            "Bwd PSH Flags": float(st.bwd_psh),
            "Fwd URG Flags": float(st.fwd_urg),
            "Bwd URG Flags": float(st.bwd_urg),
            "Fwd Header Len": float(st.fwd_hdr_bytes),
            "Bwd Header Len": float(st.bwd_hdr_bytes),
            "Fwd Pkts/s": round(tot_fwd / dur_s, 6),
            "Bwd Pkts/s": round(tot_bwd / dur_s, 6),
            "Pkt Len Min": pkt_min,
            "Pkt Len Max": pkt_max,
            "Pkt Len Mean": round(pkt_mean, 6),
            "Pkt Len Std": round(pkt_std, 6),
            "Pkt Len Var": round(pkt_var, 6),
            "FIN Flag Cnt": float(st.fin_cnt),
            "SYN Flag Cnt": float(st.syn_cnt),
            "RST Flag Cnt": float(st.rst_cnt),
            "PSH Flag Cnt": float(st.psh_cnt),
            "ACK Flag Cnt": float(st.ack_cnt),
            "URG Flag Cnt": float(st.urg_cnt),
            "CWE Flag Count": float(st.cwe_cnt),
            "ECE Flag Cnt": float(st.ece_cnt),
            "Down/Up Ratio": down_up,
            "Pkt Size Avg": round((totlen_fwd + totlen_bwd) / max(tot_pkts, 1), 6),
            "Fwd Seg Size Avg": round(totlen_fwd / max(tot_fwd, 1), 6),
            "Bwd Seg Size Avg": round(totlen_bwd / max(tot_bwd, 1), 6),
            "Fwd Byts/b Avg": 0.0,
            "Fwd Pkts/b Avg": 0.0,
            "Fwd Blk Rate Avg": 0.0,
            "Bwd Byts/b Avg": 0.0,
            "Bwd Pkts/b Avg": 0.0,
            "Bwd Blk Rate Avg": 0.0,
            "Subflow Fwd Pkts": round(tot_fwd / sf, 6),
            "Subflow Fwd Byts": round(totlen_fwd / sf, 6),
            "Subflow Bwd Pkts": round(tot_bwd / sf, 6),
            "Subflow Bwd Byts": round(totlen_bwd / sf, 6),
            "Init Fwd Win Byts": float(st.init_fwd_win),
            "Init Bwd Win Byts": float(st.init_bwd_win),
            "Fwd Act Data Pkts": float(st.fwd_act_data_pkts),
            "Fwd Seg Size Min": float(min(st.fwd_hdr_lens)) if st.fwd_hdr_lens else -1.0,
            "Active Mean": round(act_mean, 6),
            "Active Std": round(act_std, 6),
            "Active Max": act_max,
            "Active Min": act_min,
            "Idle Mean": round(idle_mean, 6),
            "Idle Std": round(idle_std, 6),
            "Idle Max": idle_max,
            "Idle Min": idle_min,
        }
