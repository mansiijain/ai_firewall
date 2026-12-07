"""Tests for live PCAP parsing, CICFlow/EdgeIIoT extractors, and feature parity audit."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fogguard.cli.main import app
from fogguard.data.contracts import load_contract
from fogguard.data.synthetic import generate_golden_pcap
from fogguard.features.flow import CICFlowExtractor
from fogguard.features.parity import run_feature_parity_audit
from fogguard.features.pcap import iter_pcap_packets
from fogguard.features.protocol import EdgeIIoTProtocolExtractor

runner = CliRunner()


def test_golden_pcap_extractors_satisfy_contracts(tmp_path: Path):
    pcap_path = tmp_path / "golden.pcap"
    generate_golden_pcap(pcap_path)

    pkts = list(iter_pcap_packets(pcap_path))
    assert len(pkts) == 65  # 5 HTTP + 2 DNS + 3 MQTT + 25 HOIC + 20 UDP + 10 ICMP

    flows = CICFlowExtractor().extract_pcap(pcap_path)
    assert len(flows) == 6  # 6 distinct bidirectional 5-tuples

    proto_rows = EdgeIIoTProtocolExtractor().extract_pcap(pcap_path)
    assert len(proto_rows) == len(pkts)
    assert any(r["mqtt.protoname"] == "MQTT" for r in proto_rows)
    assert any(r["http.request.method"] == "GET" for r in proto_rows)
    assert any(float(r["dns.qry.type"]) == 1.0 for r in proto_rows)

    # Validate extracted deployable numeric vectors against cicflow-v1 contract
    cic = load_contract("cicflow-v1")
    deployable_num = cic.feature_names(deployable_only=True, numeric_only=True)
    for flow in flows:
        vec = [float(flow[name]) for name in deployable_num]
        arr = cic.validate_vector(vec, feature_names=deployable_num, strict_ranges=True)
        assert arr.shape == (1, len(deployable_num))


def test_feature_parity_audit_and_cli(tmp_path: Path):
    out_dir = tmp_path / "parity"
    report = run_feature_parity_audit(output_dir=out_dir)
    assert report["cicflow_v1"]["all_deployable_matched"] is True
    assert report["edgeiiot_v1"]["all_deployable_matched"] is True
    assert (out_dir / "parity_report.json").exists()
    assert (out_dir / "parity_report.md").exists()

    cli_dir = tmp_path / "cli_parity"
    res = runner.invoke(app, ["data", "parity", "--out-dir", str(cli_dir), "--json"])
    assert res.exit_code == 0, res.stdout
    parsed = json.loads(res.stdout)
    assert parsed["flows_extracted"] == 6
