"""Tests for OSCAL 1.1.2 Component Definition, Assessment Plan, local Control Catalog, and Assessment Results."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from aigrc.evaluator import ALL_RULE_IDS, evaluate_manifest
from aigrc.loader import load_manifest
from aigrc.oscal import (
    ASSESSMENT_PLAN_HREF,
    OSCAL_VERSION,
    default_assessment_plan_path,
    default_component_definition_path,
    generate_assessment_results,
    load_control_catalog,
    validate_assessment_plan,
    validate_assessment_results,
    validate_component_definition,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_control_catalog_covers_all_rules() -> None:
    catalog = load_control_catalog()
    rule_ids = [c["rule_id"] for c in catalog["controls"]]
    assert rule_ids == list(ALL_RULE_IDS)
    for ctrl in catalog["controls"]:
        assert ctrl["nist_ai_rmf"], f"{ctrl['rule_id']} missing NIST AI RMF mapping"


def test_component_definition_is_valid_oscal_1_1_2() -> None:
    path = default_component_definition_path()
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert validate_component_definition(doc) == []
    comp = doc["component-definition"]["components"][0]
    impl_reqs = comp["control-implementations"][0]["implemented-requirements"]
    assert [r["control-id"] for r in impl_reqs] == list(ALL_RULE_IDS)


def test_assessment_results_for_insecure_and_compliant_examples() -> None:
    fixed_time = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)

    insecure_path = REPO_ROOT / "examples" / "insecure-agent.yaml"
    insecure_eval = evaluate_manifest(load_manifest(insecure_path), manifest_path=insecure_path)
    insecure_doc = generate_assessment_results(insecure_eval, assessed_at=fixed_time)
    assert validate_assessment_results(insecure_doc) == []
    ar = insecure_doc["assessment-results"]
    assert ar["metadata"]["oscal-version"] == OSCAL_VERSION
    findings = ar["results"][0]["findings"]
    assert len(findings) == 10
    assert all(f["target"]["status"]["state"] == "not-satisfied" for f in findings)

    compliant_path = REPO_ROOT / "examples" / "compliant-agent.yaml"
    compliant_eval = evaluate_manifest(load_manifest(compliant_path), manifest_path=compliant_path)
    compliant_doc = generate_assessment_results(compliant_eval, assessed_at=fixed_time)
    assert validate_assessment_results(compliant_doc) == []
    c_findings = compliant_doc["assessment-results"]["results"][0]["findings"]
    assert len(c_findings) == 10
    assert all(f["target"]["status"]["state"] == "satisfied" for f in c_findings)


def test_oscal_validator_catches_malformed_document() -> None:
    errors = validate_assessment_results({"wrong-root": {}})
    assert errors == ["Missing top-level 'assessment-results' object."]


def test_assessment_plan_is_valid_oscal_1_1_2() -> None:
    path = default_assessment_plan_path()
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert validate_assessment_plan(doc) == []
    plan = doc["assessment-plan"]
    selected = [
        c["control-id"]
        for sel in plan["reviewed-controls"]["control-selections"]
        for c in sel.get("include-controls", [])
    ]
    assert selected == list(ALL_RULE_IDS)
    ssp_target = (REPO_ROOT / plan["import-ssp"]["href"]).resolve()
    assert ssp_target == default_component_definition_path().resolve()
    assert ssp_target.exists()


def test_assessment_results_import_ap_points_to_assessment_plan() -> None:
    fixed_time = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
    for name in ("insecure-agent.yaml", "compliant-agent.yaml", "partial-agent.yaml"):
        path = REPO_ROOT / "examples" / name
        evaluation = evaluate_manifest(load_manifest(path), manifest_path=path)
        doc = generate_assessment_results(evaluation, assessed_at=fixed_time)
        href = doc["assessment-results"]["import-ap"]["href"]
        assert href == ASSESSMENT_PLAN_HREF == "oscal/assessment-plan.json"
        assert (REPO_ROOT / href).exists()


def test_control_catalog_is_documented_as_custom_local_catalog() -> None:
    catalog = load_control_catalog()
    assert "custom local starter catalog" in catalog["remarks"].lower()
    cd = json.loads(default_component_definition_path().read_text(encoding="utf-8"))
    remarks = cd["component-definition"]["metadata"]["remarks"]
    assert "custom local JSON catalog" in remarks
    assert "not an OSCAL 1.1.2 Catalog" in remarks


def test_nist_ai_rmf_mappings_after_fact_check() -> None:
    expected = {
        "AIGRC-004": ["GOVERN 2.1", "GOVERN 1.4"],
        "AIGRC-005": ["MEASURE 2.7"],
        "AIGRC-007": ["MEASURE 2.7"],
        "AIGRC-008": ["MEASURE 2.6", "MEASURE 2.7"],
        "AIGRC-010": ["MAP 4.1", "GOVERN 6.1", "GOVERN 1.5"],
    }
    catalog = {c["rule_id"]: c["nist_ai_rmf"] for c in load_control_catalog()["controls"]}
    cd = json.loads(default_component_definition_path().read_text(encoding="utf-8"))
    impl = cd["component-definition"]["components"][0]["control-implementations"][0]
    component = {
        r["control-id"]: [p["value"] for p in r["props"] if p["name"] == "nist-ai-rmf"]
        for r in impl["implemented-requirements"]
    }
    for rule_id, mapping in expected.items():
        assert catalog[rule_id] == mapping, rule_id
        assert component[rule_id] == mapping, rule_id
    for mappings in (catalog, component):
        for rule_id, refs in mappings.items():
            assert "MANAGE 2.2" not in refs, rule_id
            assert "MAP 1.5" not in refs, rule_id


def test_assessment_plan_validator_catches_malformed_document() -> None:
    assert validate_assessment_plan({"wrong-root": {}}) == ["Missing top-level 'assessment-plan' object."]
    errors = validate_assessment_plan({"assessment-plan": {"uuid": "x"}})
    assert "Missing required field 'assessment-plan.import-ssp'." in errors
