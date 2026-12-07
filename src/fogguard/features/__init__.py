"""Live and offline network traffic feature extractors and parity auditing."""

from fogguard.features.flow import CICFlowExtractor
from fogguard.features.parity import FeatureParityEntry, run_feature_parity_audit
from fogguard.features.pcap import ParsedPacket, iter_pcap_packets, parse_ethernet_ipv4_frame
from fogguard.features.protocol import EdgeIIoTProtocolExtractor

__all__ = [
    "CICFlowExtractor",
    "EdgeIIoTProtocolExtractor",
    "FeatureParityEntry",
    "ParsedPacket",
    "iter_pcap_packets",
    "parse_ethernet_ipv4_frame",
    "run_feature_parity_audit",
]
