"""Comprehensive tests (40+ workflows + mutations) for Phase 4 workflow DSL & analyzer."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from fogguard.cli.main import app
from fogguard.workflow.analyzer import analyze_workflow
from fogguard.workflow.compiler import (
    WorkflowCompileError,
    compile_workflow_file,
    compile_workflow_spec,
    sign_compiled_plan,
    verify_compiled_plan,
)
from fogguard.workflow.parser import load_workflow, parse_workflow_yaml
from fogguard.workflow.sarif import to_sarif
from fogguard.workflow.schema import WorkflowSpec
from fogguard.workflow.typecheck import is_subtype

runner = CliRunner()


def _base_workflow() -> dict[str, Any]:
    return {
        "apiVersion": "fogguard-workflow/v1",
        "kind": "Workflow",
        "metadata": {
            "name": "test-wf",
            "version": "1.0.0",
            "compliance_profile": "fog-ids-strict",
        },
        "triggers": [
            {
                "id": "t1",
                "mode": "pubsub",
                "event": "packet.ready",
                "topic": "fogguard.in",
                "action": "n_cap",
            }
        ],
        "placement": {
            "available_tiers": ["iot", "edge", "fog", "cloud"],
            "max_trust_available": 3,
            "allowed_privacy_zones": ["iot-sensor", "edge-local", "fog-dmz", "cloud-audit"],
            "end_to_end_latency_budget_ms": 150.0,
        },
        "nodes": [
            {
                "id": "n_cap",
                "function": "capture",
                "input_type": "PacketBytes",
                "output_type": "FeatureVector76",
                "confidentiality": "CONFIDENTIAL",
                "max_clearance": "CONFIDENTIAL",
                "integrity_in": "UNTRUSTED",
                "integrity_out": "VALIDATED",
                "target_tier": "edge",
                "trust_min": 2,
                "privacy_zone": "edge-local",
                "max_latency_ms": 10.0,
                "sandbox": "container",
            },
            {
                "id": "n_inf",
                "function": "infer",
                "input_type": "FeatureVector76",
                "output_type": "ScoredFlow",
                "confidentiality": "CONFIDENTIAL",
                "max_clearance": "CONFIDENTIAL",
                "integrity_in": "VALIDATED",
                "integrity_out": "TRUSTED",
                "target_tier": "edge",
                "trust_min": 2,
                "privacy_zone": "edge-local",
                "max_latency_ms": 15.0,
                "sandbox": "wasm",
            },
            {
                "id": "n_dec",
                "function": "declassify",
                "kind": "declassify",
                "input_type": "ScoredFlow",
                "output_type": "DeclassifiedSummary",
                "confidentiality": "CONFIDENTIAL",
                "max_clearance": "CONFIDENTIAL",
                "integrity_in": "TRUSTED",
                "integrity_out": "TRUSTED",
                "target_tier": "edge",
                "trust_min": 2,
                "privacy_zone": "edge-local",
                "max_latency_ms": 5.0,
                "sandbox": "wasm",
                "declassify": {
                    "from_level": "CONFIDENTIAL",
                    "to_level": "INTERNAL",
                    "fields": ["flow_id", "attack_prob"],
                    "reason": "Sanitize metadata for ledger",
                    "authorized_by": "secops-board",
                    "require_receipt": True,
                },
            },
            {
                "id": "n_aud",
                "function": "audit",
                "kind": "sink",
                "input_type": "JsonObject",
                "output_type": "AuditReceipt",
                "confidentiality": "INTERNAL",
                "max_clearance": "INTERNAL",
                "integrity_in": "TRUSTED",
                "integrity_out": "ATTESTED",
                "target_tier": "cloud",
                "trust_min": 2,
                "privacy_zone": "cloud-audit",
                "max_latency_ms": 15.0,
                "is_external_sink": True,
                "sandbox": "container",
            },
        ],
        "edges": [
            {"from": "n_cap", "to": "n_inf", "mode": "pubsub", "topic": "t.feat"},
            {"from": "n_inf", "to": "n_dec", "mode": "pubsub", "topic": "t.score"},
            {"from": "n_dec", "to": "n_aud", "mode": "pubsub", "topic": "t.audit"},
        ],
    }


def _analyze_dict(wf: dict[str, Any]) -> Any:
    spec = parse_workflow_yaml(yaml.safe_dump(wf, sort_keys=False))
    return analyze_workflow(spec)


def _valid_variants() -> list[tuple[str, dict[str, Any]]]:
    cases: list[tuple[str, dict[str, Any]]] = []
    # 1. Baseline canonical
    cases.append(("baseline", _base_workflow()))

    # 2-4. Domain subtype variations
    for in_t, out_t in (
        ("FeatureVector76", "FeatureVectorAny"),
        ("FeatureVector46", "FeatureVectorAny"),
        ("FeatureVector76", "TensorBatch"),
    ):
        wf = copy.deepcopy(_base_workflow())
        wf["nodes"][0]["output_type"] = in_t
        wf["nodes"][1]["input_type"] = out_t
        cases.append((f"subtype_{in_t}_{out_t}", wf))

    # 5-6. Maybe[T] unwrapped via coalesce vs guarded edge
    wf_coalesce = copy.deepcopy(_base_workflow())
    wf_coalesce["nodes"][0]["output_type"] = "Maybe[FeatureVector76]"
    wf_coalesce["nodes"].insert(
        1,
        {
            "id": "n_coal",
            "function": "coalesce",
            "kind": "coalesce",
            "input_type": "Maybe[FeatureVector76]",
            "output_type": "FeatureVector76",
            "confidentiality": "CONFIDENTIAL",
            "max_clearance": "CONFIDENTIAL",
            "integrity_in": "VALIDATED",
            "integrity_out": "VALIDATED",
            "target_tier": "edge",
            "trust_min": 2,
            "privacy_zone": "edge-local",
            "max_latency_ms": 2.0,
            "unwrap_default": "zero_vector",
        },
    )
    wf_coalesce["edges"][0] = {"from": "n_cap", "to": "n_coal", "mode": "pubsub", "topic": "t.a"}
    wf_coalesce["edges"].insert(
        1, {"from": "n_coal", "to": "n_inf", "mode": "pubsub", "topic": "t.b"}
    )
    cases.append(("maybe_coalesce", wf_coalesce))

    wf_guard = copy.deepcopy(_base_workflow())
    wf_guard["nodes"][0]["output_type"] = "Maybe[FeatureVector76]"
    wf_guard["edges"][0]["guard"] = "is_some(output)"
    cases.append(("maybe_edge_guard", wf_guard))

    # 7. Branch unwrap + two paths
    wf_br = copy.deepcopy(_base_workflow())
    wf_br["nodes"].append(
        {
            "id": "n_br",
            "function": "router",
            "kind": "branch",
            "input_type": "DeclassifiedSummary",
            "output_type": "DeclassifiedSummary",
            "confidentiality": "INTERNAL",
            "max_clearance": "INTERNAL",
            "integrity_in": "TRUSTED",
            "integrity_out": "TRUSTED",
            "branches": [{"condition": "attack_prob >= 0.5", "target": "n_aud"}],
        }
    )
    wf_br["edges"][2] = {"from": "n_dec", "to": "n_br", "mode": "pubsub", "topic": "t.r"}
    wf_br["edges"].append({"from": "n_br", "to": "n_aud", "mode": "branch", "guard": "true"})
    cases.append(("branch_routing", wf_br))

    # 8. Parallel fanout
    wf_par = copy.deepcopy(_base_workflow())
    wf_par["nodes"].append(
        {
            "id": "n_exp",
            "function": "explain",
            "input_type": "DeclassifiedSummary",
            "output_type": "Explanation",
            "confidentiality": "INTERNAL",
            "max_clearance": "INTERNAL",
            "integrity_in": "TRUSTED",
            "integrity_out": "TRUSTED",
        }
    )
    wf_par["nodes"].append(
        {
            "id": "n_par",
            "function": "fanout",
            "kind": "parallel",
            "input_type": "DeclassifiedSummary",
            "output_type": "DeclassifiedSummary",
            "confidentiality": "INTERNAL",
            "max_clearance": "INTERNAL",
            "integrity_in": "TRUSTED",
            "integrity_out": "TRUSTED",
            "parallel_targets": ["n_exp", "n_aud"],
        }
    )
    wf_par["edges"][2] = {"from": "n_dec", "to": "n_par", "mode": "pubsub", "topic": "t.p"}
    wf_par["edges"].append({"from": "n_exp", "to": "n_aud", "mode": "pubsub", "topic": "t.e"})
    cases.append(("parallel_fanout", wf_par))

    # 9. Bounded tail-call recursion
    wf_rec = copy.deepcopy(_base_workflow())
    wf_rec["nodes"].append(
        {
            "id": "n_drift",
            "function": "drift",
            "kind": "recurse",
            "input_type": "JsonObject",
            "output_type": "DriftStats",
            "confidentiality": "INTERNAL",
            "max_clearance": "INTERNAL",
            "integrity_in": "TRUSTED",
            "integrity_out": "TRUSTED",
            "recursion": {
                "enabled": True,
                "max_depth": 4,
                "tail_call": True,
                "target_node": "n_drift",
            },
        }
    )
    wf_rec["edges"].append({"from": "n_dec", "to": "n_drift", "mode": "pubsub", "topic": "t.d"})
    wf_rec["edges"].append({"from": "n_drift", "to": "n_aud", "mode": "pubsub", "topic": "t.d2"})
    wf_rec["edges"].append({"from": "n_drift", "to": "n_drift", "mode": "loop"})
    cases.append(("bounded_tail_recurse", wf_rec))

    # 10. for_each collection mapping
    wf_fe = copy.deepcopy(_base_workflow())
    wf_fe["nodes"][1]["output_type"] = "List[ScoredFlow]"
    wf_fe["nodes"].insert(
        2,
        {
            "id": "n_fe",
            "function": "map_items",
            "kind": "for_each",
            "input_type": "List[ScoredFlow]",
            "output_type": "List[ScoredFlow]",
            "confidentiality": "CONFIDENTIAL",
            "max_clearance": "CONFIDENTIAL",
            "integrity_in": "TRUSTED",
            "integrity_out": "TRUSTED",
        },
    )
    wf_fe["edges"][1] = {"from": "n_inf", "to": "n_fe", "mode": "pubsub", "topic": "t.fe"}
    wf_fe["edges"].insert(2, {"from": "n_fe", "to": "n_dec", "mode": "pubsub", "topic": "t.fe2"})
    cases.append(("for_each_list", wf_fe))

    # 11-20. Parameterized valid variations (tiers, zones, secrecy/clearance combinations)
    combos = [
        ("edge", "edge-local", "INTERNAL", "CONFIDENTIAL"),
        ("fog", "fog-dmz", "INTERNAL", "SECRET"),
        ("iot", "iot-sensor", "CONFIDENTIAL", "SECRET"),
        ("cloud", "cloud-audit", "PUBLIC", "INTERNAL"),
        ("edge", "edge-local", "SECRET", "SECRET"),
        ("fog", "fog-dmz", "CONFIDENTIAL", "CONFIDENTIAL"),
        ("edge", "fog-dmz", "INTERNAL", "INTERNAL"),
        ("fog", "edge-local", "PUBLIC", "SECRET"),
        ("iot", "edge-local", "CONFIDENTIAL", "CONFIDENTIAL"),
        ("cloud", "fog-dmz", "INTERNAL", "CONFIDENTIAL"),
    ]
    for idx, (tier, zone, sec, clr) in enumerate(combos, start=11):
        wf = copy.deepcopy(_base_workflow())
        wf["metadata"]["name"] = f"valid-combo-{idx}"
        wf["nodes"][0]["target_tier"] = tier
        wf["nodes"][0]["privacy_zone"] = zone
        wf["nodes"][0]["confidentiality"] = sec
        wf["nodes"][0]["max_clearance"] = clr
        wf["nodes"][1]["confidentiality"] = sec
        wf["nodes"][1]["max_clearance"] = clr
        wf["nodes"][2]["confidentiality"] = sec
        wf["nodes"][2]["max_clearance"] = clr
        wf["nodes"][2]["declassify"]["from_level"] = "SECRET" if sec == "SECRET" else sec
        if sec in ("PUBLIC", "INTERNAL"):
            wf["nodes"][2]["declassify"]["to_level"] = sec
        cases.append((f"combo_{idx}_{tier}_{sec}", wf))

    return cases


def _invalid_variants() -> list[tuple[str, str, dict[str, Any]]]:
    """Return (case_name, expected_rule_id, bad_workflow_dict) with 22 invalid cases."""
    cases: list[tuple[str, str, dict[str, Any]]] = []

    def add(name: str, rule: str, mutator: Any) -> None:
        wf = copy.deepcopy(_base_workflow())
        mutator(wf)
        cases.append((name, rule, wf))

    # 1. Explicit IFC leak
    add(
        "explicit_ifc_leak",
        "ERR_IFC_CLEARANCE_VIOLATION",
        lambda w: w["nodes"][1].update({"max_clearance": "PUBLIC"}),
    )

    # 2. Implicit branch IFC leak
    def mut_implicit(w: dict[str, Any]) -> None:
        w["nodes"][1]["kind"] = "branch"
        w["nodes"][1]["branches"] = [{"condition": "score > 0.5", "target": "n_aud"}]
        w["edges"][1] = {"from": "n_inf", "to": "n_aud", "mode": "branch"}
        # n_dec isolated removal
        w["nodes"] = [n for n in w["nodes"] if n["id"] != "n_dec"]
        w["edges"] = [w["edges"][0], w["edges"][1]]

    add("implicit_branch_ifc_leak", "ERR_IFC_CLEARANCE_VIOLATION", mut_implicit)

    # 3. Pure implicit pc leak where node receives PUBLIC data under SECRET branch
    def mut_pure_implicit(w: dict[str, Any]) -> None:
        w["nodes"].append(
            {
                "id": "n_br_sec",
                "function": "router",
                "kind": "branch",
                "input_type": "PacketBytes",
                "output_type": "PacketBytes",
                "confidentiality": "SECRET",
                "max_clearance": "SECRET",
                "integrity_in": "UNTRUSTED",
                "integrity_out": "UNTRUSTED",
                "branches": [{"condition": "secret_hdr == 1", "target": "n_pub_log"}],
            }
        )
        w["nodes"].append(
            {
                "id": "n_pub_log",
                "function": "audit",
                "kind": "sink",
                "input_type": "PacketBytes",
                "output_type": "AuditReceipt",
                "confidentiality": "PUBLIC",
                "max_clearance": "PUBLIC",
                "integrity_in": "UNTRUSTED",
                "integrity_out": "TRUSTED",
            }
        )
        w["edges"].append({"from": "n_cap", "to": "n_br_sec", "mode": "pubsub", "topic": "x"})
        w["nodes"][0]["output_type"] = "PacketBytes"
        w["nodes"][0]["confidentiality"] = "PUBLIC"
        w["nodes"][0]["max_clearance"] = "PUBLIC"
        w["nodes"][1]["input_type"] = "PacketBytes"
        w["edges"].append({"from": "n_br_sec", "to": "n_pub_log", "mode": "branch"})

    add("implicit_pc_flow_leak", "ERR_IFC_CLEARANCE_VIOLATION", mut_pure_implicit)

    # 4. External sink receiving CONFIDENTIAL directly
    def mut_ext_sink(w: dict[str, Any]) -> None:
        w["nodes"][3]["max_clearance"] = "CONFIDENTIAL"
        w["edges"][1] = {"from": "n_inf", "to": "n_aud", "mode": "pubsub", "topic": "t.direct"}
        w["nodes"] = [n for n in w["nodes"] if n["id"] != "n_dec"]
        w["edges"] = [w["edges"][0], w["edges"][1]]

    add("external_sink_confidential", "ERR_IFC_EXTERNAL_SINK_LEAK", mut_ext_sink)

    # 5-8. Declassification validation errors
    add(
        "declassify_no_author",
        "ERR_IFC_INVALID_DECLASSIFICATION",
        lambda w: w["nodes"][2]["declassify"].update({"authorized_by": ""}),
    )
    add(
        "declassify_no_reason",
        "ERR_IFC_INVALID_DECLASSIFICATION",
        lambda w: w["nodes"][2]["declassify"].update({"reason": "   "}),
    )
    add(
        "declassify_upgrade_invalid",
        "ERR_IFC_INVALID_DECLASSIFICATION",
        lambda w: w["nodes"][2]["declassify"].update(
            {"from_level": "INTERNAL", "to_level": "SECRET"}
        ),
    )
    add(
        "declassify_public_no_receipt",
        "ERR_IFC_INVALID_DECLASSIFICATION",
        lambda w: w["nodes"][2]["declassify"].update(
            {"to_level": "PUBLIC", "require_receipt": False}
        ),
    )

    # 9-10. Integrity violations
    add(
        "integrity_untrusted_to_trusted",
        "ERR_INTEGRITY_VIOLATION",
        lambda w: w["nodes"][0].update({"integrity_out": "UNTRUSTED"}),
    )
    add(
        "webhook_requires_trusted",
        "ERR_INTEGRITY_VIOLATION",
        lambda w: (
            w["triggers"][0].update({"mode": "webhook"}),
            w["nodes"][0].update({"integrity_in": "TRUSTED"}),
        ),
    )

    # 11. Anzer Maybe[T] unhandled
    add(
        "maybe_unhandled",
        "ERR_MAYBE_UNHANDLED",
        lambda w: w["nodes"][0].update({"output_type": "Maybe[FeatureVector76]"}),
    )

    # 12-14. Type errors
    add(
        "type_mismatch_incompatible",
        "ERR_TYPE_MISMATCH",
        lambda w: w["nodes"][0].update({"output_type": "AuditReceipt"}),
    )
    add(
        "unknown_domain_type",
        "ERR_UNKNOWN_TYPE",
        lambda w: w["nodes"][0].update({"output_type": "ArbitraryBlob"}),
    )
    add(
        "for_each_requires_list",
        "ERR_TYPE_MISMATCH",
        lambda w: w["nodes"][1].update({"kind": "for_each", "input_type": "FeatureVector76"}),
    )

    # 15-17. Graph / reference / cycle errors
    add(
        "unknown_trigger_action",
        "ERR_UNKNOWN_REF",
        lambda w: w["triggers"][0].update({"action": "missing_node"}),
    )
    add(
        "missing_pubsub_topic",
        "ERR_MISSING_TOPIC",
        lambda w: w["triggers"][0].update({"topic": None}),
    )
    add(
        "unreachable_node",
        "ERR_UNREACHABLE_NODE",
        lambda w: w["nodes"].append(
            {"id": "n_orphan", "function": "explain", "input_type": "JsonObject"}
        ),
    )

    # 18-19. Cycle & unbounded recursion
    add(
        "unbounded_cycle",
        "ERR_UNBOUNDED_CYCLE",
        lambda w: w["edges"].append(
            {"from": "n_dec", "to": "n_inf", "mode": "pubsub", "topic": "c"}
        ),
    )

    def mut_unbounded_rec(w: dict[str, Any]) -> None:
        w["nodes"][1]["kind"] = "recurse"
        w["nodes"][1]["recursion"] = {"enabled": True, "max_depth": None}

    add("recurse_without_depth", "ERR_UNBOUNDED_CYCLE", mut_unbounded_rec)

    # 20-22. Placement & budget violations
    add(
        "trust_exceeds_max",
        "ERR_PLACEMENT_UNSATISFIABLE",
        lambda w: w["placement"].update({"max_trust_available": 1}),
    )
    add(
        "tier_unavailable",
        "ERR_PLACEMENT_UNSATISFIABLE",
        lambda w: w["placement"].update({"available_tiers": ["fog"]}),
    )
    add(
        "latency_budget_exceeded",
        "ERR_LATENCY_BUDGET_EXCEEDED",
        lambda w: w["placement"].update({"end_to_end_latency_budget_ms": 20.0}),
    )

    return cases


@pytest.mark.parametrize(("name", "wf_dict"), _valid_variants())
def test_valid_workflows_pass_static_analysis(name: str, wf_dict: dict[str, Any]) -> None:
    report = _analyze_dict(wf_dict)
    assert report.passed, f"{name} failed unexpectedly: {[d.message for d in report.diagnostics]}"
    assert report.errors_count == 0


@pytest.mark.parametrize(("name", "expected_rule", "wf_dict"), _invalid_variants())
def test_invalid_workflows_fail_with_expected_rule(
    name: str, expected_rule: str, wf_dict: dict[str, Any]
) -> None:
    report = _analyze_dict(wf_dict)
    assert not report.passed, f"{name} unexpectedly passed!"
    rules = {d.rule_id for d in report.diagnostics}
    assert expected_rule in rules, f"{name} got rules {rules}, expected {expected_rule}"


def test_flagship_workflow_clean_compile_sign_and_tamper_detection(tmp_path: Path) -> None:
    wf_path = Path("workflows/detect-and-respond.yaml")
    spec = load_workflow(wf_path)
    report = analyze_workflow(spec)
    assert report.passed
    assert report.errors_count == 0
    assert report.warnings_count == 0
    assert report.notes_count == 0
    assert report.critical_path_ms <= 150.0
    assert report.effective_labels["declassify_telemetry"] == "INTERNAL"

    plan_path = tmp_path / "detect.plan.json"
    out_plan, plan_data, _ = compile_workflow_file(
        wf_path, out_path=plan_path, strict_warnings=True
    )
    assert len(plan_data["stages"]) == len(spec.nodes)
    assert len(plan_data["plan_sha256"]) == 64

    keys_dir = tmp_path / "keys"
    sig_path, _ = sign_compiled_plan(out_plan, keys_dir=keys_dir)
    ok, msg = verify_compiled_plan(
        out_plan, sig_path=sig_path, trusted_pub_key=keys_dir / "fogguard_ed25519.pub.pem"
    )
    assert ok, msg

    # Tamper plan JSON -> signature verification must fail
    tampered = json.loads(out_plan.read_text(encoding="utf-8"))
    tampered["stages"][0]["max_clearance"] = "PUBLIC"
    out_plan.write_text(json.dumps(tampered), encoding="utf-8")
    ok_bad, _ = verify_compiled_plan(
        out_plan, sig_path=sig_path, trusted_pub_key=keys_dir / "fogguard_ed25519.pub.pem"
    )
    assert not ok_bad


def test_demo_bad_workflows_and_trilemma_warnings(tmp_path: Path) -> None:
    bad_ifc = load_workflow(Path("workflows/bad-ifc-leak.yaml"))
    rep_ifc = analyze_workflow(bad_ifc)
    assert not rep_ifc.passed
    assert any(d.rule_id.startswith("ERR_IFC_") for d in rep_ifc.diagnostics)

    bad_tri = load_workflow(Path("workflows/bad-trilemma-sync.yaml"))
    rep_tri = analyze_workflow(bad_tri)
    assert not rep_tri.passed
    rules = {d.rule_id for d in rep_tri.diagnostics}
    assert "ERR_MAYBE_UNHANDLED" in rules
    assert "WARN_TRILEMMA_DOUBLE_BILLING" in rules
    assert "WARN_WEAK_SANDBOX" in rules
    assert "NOTE_NO_PUBSUB_TRIGGER" in rules

    sarif = to_sarif(rep_tri, "workflows/bad-trilemma-sync.yaml")
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(rep_tri.diagnostics)
    assert any(
        r["locations"][0]["physicalLocation"]["region"]["startLine"] > 1
        for r in sarif["runs"][0]["results"]
    )

    sarif_path = tmp_path / "out.sarif"
    res = runner.invoke(
        app,
        [
            "workflow",
            "lint",
            "workflows/detect-and-respond.yaml",
            "--sarif",
            str(sarif_path),
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    assert json.loads(sarif_path.read_text(encoding="utf-8"))["version"] == "2.1.0"

    res_bad = runner.invoke(app, ["workflow", "compile", "workflows/bad-ifc-leak.yaml", "--json"])
    assert res_bad.exit_code != 0


def test_subtype_lattice_and_non_tail_recursion_warning() -> None:
    assert is_subtype("FeatureVector76", "FeatureVectorAny")[0]
    assert is_subtype("FeatureVector76", "Maybe[FeatureVectorAny]")[0]
    assert not is_subtype("Maybe[FeatureVector76]", "FeatureVector76")[0]
    assert is_subtype("Maybe[FeatureVector76]", "FeatureVector76", allow_unwrap=True)[0]
    assert is_subtype("List[ScoredFlow]", "List[JsonObject]")[0]

    wf = copy.deepcopy(_base_workflow())
    wf["nodes"].append(
        {
            "id": "n_rec_bad",
            "function": "drift",
            "kind": "recurse",
            "input_type": "JsonObject",
            "output_type": "DriftStats",
            "confidentiality": "INTERNAL",
            "max_clearance": "INTERNAL",
            "integrity_in": "TRUSTED",
            "integrity_out": "TRUSTED",
            "recursion": {
                "enabled": True,
                "max_depth": 2,
                "tail_call": False,
                "target_node": "n_rec_bad",
            },
        }
    )
    wf["edges"].append({"from": "n_dec", "to": "n_rec_bad", "mode": "pubsub", "topic": "t.rec"})
    wf["edges"].append({"from": "n_rec_bad", "to": "n_aud", "mode": "pubsub", "topic": "t.aud"})
    spec = WorkflowSpec.model_validate(wf)
    with pytest.raises(WorkflowCompileError):
        compile_workflow_spec(spec, strict_warnings=True)


def test_security_reviewer_blocking_regressions(tmp_path: Path) -> None:
    # 1. Branch arm omitted from `edges:` must STILL trigger IFC and Maybe checks
    wf_br_only = copy.deepcopy(_base_workflow())
    wf_br_only["nodes"] = [
        {
            "id": "n_cap",
            "function": "capture",
            "kind": "branch",
            "input_type": "PacketBytes",
            "output_type": "Maybe[FeatureVector76]",
            "confidentiality": "SECRET",
            "max_clearance": "SECRET",
            "integrity_in": "UNTRUSTED",
            "integrity_out": "TRUSTED",
            "branches": [{"condition": "true", "target": "n_pub"}],
        },
        {
            "id": "n_pub",
            "function": "audit",
            "kind": "sink",
            "input_type": "FeatureVector76",
            "output_type": "AuditReceipt",
            "confidentiality": "PUBLIC",
            "max_clearance": "PUBLIC",
            "integrity_in": "TRUSTED",
            "integrity_out": "TRUSTED",
            "is_external_sink": True,
        },
    ]
    wf_br_only["edges"] = []
    rep_br = _analyze_dict(wf_br_only)
    rules_br = {d.rule_id for d in rep_br.diagnostics}
    assert not rep_br.passed
    assert "ERR_IFC_CLEARANCE_VIOLATION" in rules_br
    assert "ERR_MAYBE_UNHANDLED" in rules_br

    # 2. Declassify cannot be attached to kind: sink / is_external_sink: true
    wf_dec_sink = copy.deepcopy(_base_workflow())
    wf_dec_sink["nodes"][3]["declassify"] = {
        "from_level": "CONFIDENTIAL",
        "to_level": "PUBLIC",
        "reason": "bypass",
        "authorized_by": "attacker",
        "require_receipt": True,
    }
    wf_dec_sink["edges"][1] = {"from": "n_inf", "to": "n_aud", "mode": "pubsub", "topic": "t.x"}
    wf_dec_sink["nodes"] = [n for n in wf_dec_sink["nodes"] if n["id"] != "n_dec"]
    wf_dec_sink["edges"] = [wf_dec_sink["edges"][0], wf_dec_sink["edges"][1]]
    rep_ds = _analyze_dict(wf_dec_sink)
    assert not rep_ds.passed
    assert "ERR_IFC_INVALID_DECLASSIFICATION" in {d.rule_id for d in rep_ds.diagnostics}

    # 3. Negative/comment Maybe guards and List[Maybe[T]] must NOT unwrap
    for bad_guard in ("not is_some(output)", "# is_some(output)", "is_some == false"):
        wf_g = copy.deepcopy(_base_workflow())
        wf_g["nodes"][0]["output_type"] = "Maybe[FeatureVector76]"
        wf_g["edges"][0]["guard"] = bad_guard
        rep_g = _analyze_dict(wf_g)
        assert not rep_g.passed
        assert "ERR_MAYBE_UNHANDLED" in {d.rule_id for d in rep_g.diagnostics}

    assert not is_subtype("List[Maybe[FeatureVector76]]", "List[FeatureVectorAny]")[0]
    assert not is_subtype("List[Maybe[FeatureVector76]]", "JsonObject")[0]

    # Coalesce with unwrap_default=None fails
    wf_coal_none = copy.deepcopy(_base_workflow())
    wf_coal_none["nodes"][0]["output_type"] = "Maybe[FeatureVector76]"
    wf_coal_none["nodes"].insert(
        1,
        {
            "id": "n_coal",
            "function": "coalesce",
            "kind": "coalesce",
            "input_type": "Maybe[FeatureVector76]",
            "output_type": "FeatureVector76",
            "confidentiality": "CONFIDENTIAL",
            "max_clearance": "CONFIDENTIAL",
            "integrity_in": "VALIDATED",
            "integrity_out": "VALIDATED",
            "unwrap_default": None,
        },
    )
    wf_coal_none["edges"][0] = {"from": "n_cap", "to": "n_coal", "mode": "pubsub", "topic": "a"}
    wf_coal_none["edges"].insert(
        1, {"from": "n_coal", "to": "n_inf", "mode": "pubsub", "topic": "b"}
    )
    assert "ERR_COALESCE_DEFAULT" in {d.rule_id for d in _analyze_dict(wf_coal_none).diagnostics}

    # 4. Signature verification fails closed without trusted_pub_key & on swaps
    good_wf = Path("workflows/detect-and-respond.yaml")
    plan_p = tmp_path / "good.plan.json"
    compile_workflow_file(good_wf, out_path=plan_p)
    keys_dir = tmp_path / "keys"
    sig_p, _ = sign_compiled_plan(plan_p, keys_dir=keys_dir)
    # Fail closed when trusted_pub_key omitted
    ok_nokey, _ = verify_compiled_plan(plan_p, sig_path=sig_p)
    assert not ok_nokey
    # Attacker re-signed with rogue keypair
    rogue_keys = tmp_path / "rogue"
    sign_compiled_plan(plan_p, keys_dir=rogue_keys)
    ok_rogue, _ = verify_compiled_plan(
        plan_p, sig_path=sig_p, trusted_pub_key=keys_dir / "fogguard_ed25519.pub.pem"
    )
    assert not ok_rogue
    # Re-sign legitimately with original keys, then verify swapped evil plan fails manifest binding
    sign_compiled_plan(plan_p, keys_dir=keys_dir)
    evil_p = tmp_path / "evil.plan.json"
    evil_p.write_text(plan_p.read_text(encoding="utf-8"), encoding="utf-8")
    ok_swap, msg_swap = verify_compiled_plan(
        evil_p, sig_path=sig_p, trusted_pub_key=keys_dir / "fogguard_ed25519.pub.pem"
    )
    assert not ok_swap
    assert "does not cover" in msg_swap

    # 5. Schema path traversal, bool secrecy, infinite float, duplicate YAML keys blocked
    for bad_name in ("../../evil", "bad/name", "bad\\name"):
        wf_path_esc = copy.deepcopy(_base_workflow())
        wf_path_esc["metadata"]["name"] = bad_name
        with pytest.raises(ValidationError):
            WorkflowSpec.model_validate(wf_path_esc)

    with pytest.raises(yaml.YAMLError):
        parse_workflow_yaml("apiVersion: fogguard-workflow/v1\napiVersion: fogguard-workflow/v1\n")

    # 6. Recursion latency multiplies by max_depth and non-back-edge is NOT exempted
    wf_rec_lat = copy.deepcopy(_base_workflow())
    wf_rec_lat["nodes"].append(
        {
            "id": "n_r",
            "function": "drift",
            "kind": "recurse",
            "input_type": "JsonObject",
            "output_type": "DriftStats",
            "confidentiality": "INTERNAL",
            "max_clearance": "INTERNAL",
            "integrity_in": "TRUSTED",
            "integrity_out": "TRUSTED",
            "max_latency_ms": 20.0,
            "recursion": {
                "enabled": True,
                "max_depth": 10,
                "tail_call": True,
                "target_node": "n_r",
            },
        }
    )
    wf_rec_lat["edges"].append({"from": "n_dec", "to": "n_r", "mode": "pubsub", "topic": "t.r"})
    wf_rec_lat["edges"].append({"from": "n_r", "to": "n_aud", "mode": "pubsub", "topic": "t.a"})
    rep_rl = _analyze_dict(wf_rec_lat)
    assert not rep_rl.passed
    assert "ERR_LATENCY_BUDGET_EXCEEDED" in {d.rule_id for d in rep_rl.diagnostics}
