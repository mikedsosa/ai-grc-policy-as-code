"""Static parity checks between policies/rego/ and src/aigrc/evaluator.py."""

from __future__ import annotations

from pathlib import Path

from aigrc.evaluator import ALL_RULE_IDS

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_rego_policy_uses_rego_v1_and_contains_all_rule_ids() -> None:
    policy_path = REPO_ROOT / "policies" / "rego" / "ai_agent_governance.rego"
    text = policy_path.read_text(encoding="utf-8")
    assert "package aigrc.agent" in text
    assert "import rego.v1" in text
    for rule_id in ALL_RULE_IDS:
        assert f'"{rule_id}"' in text, f"Missing {rule_id} in Rego policy"


def test_rego_tests_cover_all_rule_ids() -> None:
    test_path = REPO_ROOT / "policies" / "rego" / "ai_agent_governance_test.rego"
    text = test_path.read_text(encoding="utf-8")
    assert "package aigrc.agent_test" in text
    assert "import rego.v1" in text
    for rule_id in ALL_RULE_IDS:
        assert f'"{rule_id}"' in text, f"Missing unit test for {rule_id} in Rego tests"
