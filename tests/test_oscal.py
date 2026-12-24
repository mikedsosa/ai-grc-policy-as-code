"""Tests for OSCAL 1.1.2 Component Definition, Control Catalog, and Assessment Results."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from aigrc.evaluator import ALL_RULE_IDS, evaluate_manifest
from aigrc.loader import load_manifest
from aigrc.oscal import (
    OSCAL_VERSION,
    default_component_definition_path,
    generate_assessment_results,
    load_control_catalog,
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
