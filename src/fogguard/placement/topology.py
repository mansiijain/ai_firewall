"""Cloud-IoT-Fog continuum topology model with shortest-path latency & chaos mutators."""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field

import numpy as np


@dataclass
class FogNode:
    """Compute node situated in the IoT-Edge-Fog-Cloud continuum."""

    node_id: str
    tier: str  # iot | edge | fog | cloud
    trust_level: int  # 0..3
    privacy_zones: list[str]
    cpu_cores: float
    ram_mb: int
    free_ram_mb: int
    has_onnx_acc: bool = False
    reliability: float = 0.995
    cost_per_ms: float = 0.001
    region: str = "campus-a"
    online: bool = True
    active_load: float = 0.0

    def can_host(self, *, memory_mb: int, trust_min: int, privacy_zone: str) -> tuple[bool, str]:
        if not self.online:
            return False, "offline"
        if self.trust_level < trust_min:
            return False, f"trust {self.trust_level} < {trust_min}"
        if privacy_zone not in self.privacy_zones:
            return False, f"privacy_zone '{privacy_zone}' disallowed"
        if self.free_ram_mb < memory_mb:
            return False, f"free_ram {self.free_ram_mb}MB < {memory_mb}MB"
        return True, "ok"


@dataclass
class NetworkLink:
    """Bidirectional network link between two FogNodes."""

    src: str
    dst: str
    rtt_ms: float
    bandwidth_mbps: float
    up: bool = True


@dataclass
class FogTopology:
    """Graph of FogNodes and weighted NetworkLinks supporting partition & failure injection."""

    nodes: dict[str, FogNode] = field(default_factory=dict)
    links: list[NetworkLink] = field(default_factory=list)
    cloud_reachable: bool = True
    _adj: dict[str, list[tuple[str, float, float]]] = field(default_factory=dict, repr=False)
    _dist_cache: dict[tuple[str, str], tuple[float, float]] = field(
        default_factory=dict, repr=False
    )

    def rebuild_index(self) -> None:
        self._adj = {nid: [] for nid in self.nodes}
        for lk in self.links:
            if not lk.up:
                continue
            src_n = self.nodes.get(lk.src)
            dst_n = self.nodes.get(lk.dst)
            if src_n is None or dst_n is None or not src_n.online or not dst_n.online:
                continue
            if not self.cloud_reachable and (src_n.tier == "cloud" or dst_n.tier == "cloud"):
                continue
            self._adj[lk.src].append((lk.dst, lk.rtt_ms, lk.bandwidth_mbps))
            self._adj[lk.dst].append((lk.src, lk.rtt_ms, lk.bandwidth_mbps))
        self._dist_cache.clear()

    def shortest_path(self, src_id: str, dst_id: str) -> tuple[float, float]:
        """Return (min_rtt_ms, bottleneck_bw_mbps); (inf, 0.0) if unreachable."""
        if src_id == dst_id:
            n = self.nodes.get(src_id)
            return (0.2, 10000.0) if (n and n.online) else (float("inf"), 0.0)
        cached = self._dist_cache.get((src_id, dst_id))
        if cached is not None:
            return cached
        if src_id not in self._adj or dst_id not in self._adj:
            return (float("inf"), 0.0)

        dist: dict[str, float] = {src_id: 0.0}
        bw_map: dict[str, float] = {src_id: 10000.0}
        pq: list[tuple[float, str]] = [(0.0, src_id)]
        while pq:
            d, u = heapq.heappop(pq)
            if d > dist.get(u, float("inf")):
                continue
            if u == dst_id:
                res = (d, bw_map[u])
                self._dist_cache[(src_id, dst_id)] = res
                return res
            for v, rtt, bw in self._adj.get(u, []):
                nd = d + rtt
                if nd < dist.get(v, float("inf")):
                    dist[v] = nd
                    bw_map[v] = min(bw_map[u], bw)
                    heapq.heappush(pq, (nd, v))
        res = (float("inf"), 0.0)
        self._dist_cache[(src_id, dst_id)] = res
        return res

    def partition_cloud(self, *, disconnected: bool = True) -> None:
        self.cloud_reachable = not disconnected
        for n in self.nodes.values():
            if n.tier == "cloud":
                n.online = not disconnected
        self.rebuild_index()

    def set_node_online(self, node_id: str, *, online: bool) -> None:
        if node_id in self.nodes:
            self.nodes[node_id].online = online
            self.rebuild_index()

    def iot_sources(self) -> list[str]:
        return [nid for nid, n in self.nodes.items() if n.tier == "iot" and n.online]


def build_synthetic_topology(n_nodes: int = 24, *, seed: int = 42) -> FogTopology:
    """Create a realistic IoT-Edge-Fog-Cloud mesh of size n_nodes (>= 6)."""
    count = max(6, n_nodes)
    rng = np.random.Generator(np.random.PCG64(seed))

    n_cloud = max(1, count // 10)
    n_fog = max(2, count // 5)
    n_edge = max(2, count // 3)
    n_iot = max(1, count - n_cloud - n_fog - n_edge)

    topo = FogTopology()
    cloud_ids: list[str] = []
    fog_ids: list[str] = []
    edge_ids: list[str] = []
    iot_ids: list[str] = []

    for i in range(n_cloud):
        nid = f"cloud-{i}"
        cloud_ids.append(nid)
        topo.nodes[nid] = FogNode(
            node_id=nid,
            tier="cloud",
            trust_level=2 if i % 2 == 0 else 1,
            privacy_zones=["cloud-audit", "fog-dmz"],
            cpu_cores=16.0,
            ram_mb=16384,
            free_ram_mb=16384,
            has_onnx_acc=True,
            reliability=0.999,
            cost_per_ms=0.004,
            region="cloud-eu",
        )

    for i in range(n_fog):
        nid = f"fog-{i}"
        fog_ids.append(nid)
        topo.nodes[nid] = FogNode(
            node_id=nid,
            tier="fog",
            trust_level=3 if i == 0 else int(rng.choice([1, 2, 3], p=[0.2, 0.4, 0.4])),
            privacy_zones=["fog-dmz", "edge-local"] if i % 2 == 0 else ["fog-dmz"],
            cpu_cores=8.0,
            ram_mb=4096,
            free_ram_mb=4096,
            has_onnx_acc=True,
            reliability=0.995,
            cost_per_ms=0.002,
            region="campus-fog",
        )

    for i in range(n_edge):
        nid = f"edge-{i}"
        edge_ids.append(nid)
        # Ensure at least one high-trust edge node guarantees deployability for strict trust_min=3
        trust = 3 if i < max(2, n_edge // 2) else int(rng.choice([1, 2, 3], p=[0.2, 0.4, 0.4]))
        ram = 1024 if i == 0 else int(rng.choice([512, 1024, 2048]))
        topo.nodes[nid] = FogNode(
            node_id=nid,
            tier="edge",
            trust_level=trust,
            privacy_zones=["edge-local", "fog-dmz", "iot-sensor"],
            cpu_cores=4.0,
            ram_mb=ram,
            free_ram_mb=ram,
            has_onnx_acc=(i % 2 == 0),
            reliability=0.99,
            cost_per_ms=0.001,
            region="campus-edge",
        )

    for i in range(n_iot):
        nid = f"iot-{i}"
        iot_ids.append(nid)
        topo.nodes[nid] = FogNode(
            node_id=nid,
            tier="iot",
            trust_level=2 if i == 0 else int(rng.choice([1, 2])),
            privacy_zones=["iot-sensor", "edge-local"],
            cpu_cores=2.0,
            ram_mb=256,
            free_ram_mb=256,
            has_onnx_acc=False,
            reliability=0.985,
            cost_per_ms=0.0005,
            region="campus-edge",
        )

    # Connect IoT -> Edge mesh -> Fog -> Cloud
    for idx, iid in enumerate(iot_ids):
        primary_e = edge_ids[idx % len(edge_ids)]
        topo.links.append(
            NetworkLink(
                src=iid,
                dst=primary_e,
                rtt_ms=float(rng.uniform(1.5, 4.5)),
                bandwidth_mbps=200.0,
            )
        )
        if len(edge_ids) > 1:
            sec_e = edge_ids[(idx + 1) % len(edge_ids)]
            topo.links.append(
                NetworkLink(
                    src=iid,
                    dst=sec_e,
                    rtt_ms=float(rng.uniform(3.0, 8.0)),
                    bandwidth_mbps=100.0,
                )
            )

    for i in range(len(edge_ids) - 1):
        topo.links.append(
            NetworkLink(
                src=edge_ids[i],
                dst=edge_ids[i + 1],
                rtt_ms=float(rng.uniform(2.0, 5.0)),
                bandwidth_mbps=500.0,
            )
        )

    for idx, eid in enumerate(edge_ids):
        for f_off in range(min(2, len(fog_ids))):
            fid = fog_ids[(idx + f_off) % len(fog_ids)]
            topo.links.append(
                NetworkLink(
                    src=eid,
                    dst=fid,
                    rtt_ms=float(rng.uniform(8.0, 18.0)),
                    bandwidth_mbps=250.0,
                )
            )

    for fid in fog_ids:
        for cid in cloud_ids:
            topo.links.append(
                NetworkLink(
                    src=fid,
                    dst=cid,
                    rtt_ms=float(rng.uniform(38.0, 68.0)),
                    bandwidth_mbps=80.0,
                )
            )

    topo.rebuild_index()
    return topo
