"""Verification tests for bundled example agent manifests."""

from __future__ import annotations

from pathlib import Path

from aigrc.evaluator import ALL_RULE_IDS, evaluate_manifest
from aigrc.loader import load_manifest

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_compliant_example_has_zero_findings() -> None:
    path = REPO_ROOT / "examples" / "compliant-agent.yaml"
    result = evaluate_manifest(load_manifest(path), manifest_path=path)
    assert result.compliant is True
    assert len(result.findings) == 0
    assert result.passed_rules == list(ALL_RULE_IDS)


def test_insecure_example_triggers_all_ten_rules() -> None:
    path = REPO_ROOT / "examples" / "insecure-agent.yaml"
    result = evaluate_manifest(load_manifest(path), manifest_path=path)
    assert result.compliant is False
    assert result.failed_rules == list(ALL_RULE_IDS)
    assert result.passed_rules == []
    assert len(result.findings) == 12


def test_partial_example_triggers_expected_subset() -> None:
    path = REPO_ROOT / "examples" / "partial-agent.yaml"
    result = evaluate_manifest(load_manifest(path), manifest_path=path)
    assert result.compliant is False
    assert result.failed_rules == ["AIGRC-004", "AIGRC-006"]
    assert len(result.passed_rules) == 8
