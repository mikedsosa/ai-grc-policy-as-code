"""Unit tests for all 10 AIGRC policy rules (positive and negative cases)."""

from __future__ import annotations

import copy

import pytest

from aigrc.evaluator import ALL_RULE_IDS, evaluate_manifest


def _base_manifest() -> dict:
    return {
        "metadata": {
            "name": "test-agent",
            "owner": {"name": "Alex Rivera", "contact": "secops@example.com"},
        },
        "model": {
            "provider": "example-llm-provider",
            "version": "model-2026-06-01",
        },
        "governance": {
            "kill_switch": {
                "enabled": True,
                "mechanism": "feature-flag-revocation",
                "runbook_ref": "docs/runbooks/kill-switch.md",
            },
            "review_cadence_days": 30,
        },
        "tools": {
            "allowed": [
                {
                    "name": "siem.query_alerts",
                    "risk_level": "low",
                    "capabilities": ["read"],
                    "requires_human_approval": False,
                },
                {
                    "name": "ticketing.create_incident",
                    "risk_level": "high",
                    "capabilities": ["write"],
                    "requires_human_approval": True,
                },
            ]
        },
        "credentials": [
            {"name": "siem_read", "source": "workload_identity"},
            {"name": "ticket_api", "source": "secret_manager"},
        ],
        "environment": {
            "LOG_LEVEL": "INFO",
            "SIEM_API_TOKEN": "${secret:siem/token}",
        },
        "logging": {
            "audit_enabled": True,
            "log_tool_calls": True,
            "redact_pii": True,
            "retention_days": 90,
        },
        "network": {
            "egress_policy": "allowlist",
            "allowed_domains": ["siem.internal.example"],
        },
        "guardrails": {
            "input_validation": True,
            "output_filtering": True,
            "prompt_injection_defense": True,
        },
        "data": {
            "max_classification": "confidential",
            "allow_training_on_inputs": False,
        },
    }


def test_compliant_baseline_passes_all_rules() -> None:
    result = evaluate_manifest(_base_manifest())
    assert result.compliant is True
    assert result.total_rules == len(ALL_RULE_IDS) == 10
    assert result.passed_rules == list(ALL_RULE_IDS)
    assert result.failed_rules == []
    assert result.findings == []


@pytest.mark.parametrize(
    "owner_patch",
    [
        {"name": "", "contact": "secops@example.com"},
        {"name": "TBD", "contact": "secops@example.com"},
        {"name": "unassigned", "contact": "secops@example.com"},
        {"name": "Alex Rivera", "contact": ""},
    ],
)
def test_aigrc_001_owner_required(owner_patch: dict) -> None:
    m = _base_manifest()
    m["metadata"]["owner"] = owner_patch
    result = evaluate_manifest(m)
    assert "AIGRC-001" in result.failed_rules


@pytest.mark.parametrize(
    "ks_patch",
    [
        {"enabled": False, "mechanism": "flag", "runbook_ref": "docs/rb.md"},
        {"enabled": True, "mechanism": "", "runbook_ref": "docs/rb.md"},
        {"enabled": True, "mechanism": "flag", "runbook_ref": ""},
    ],
)
def test_aigrc_002_kill_switch_required(ks_patch: dict) -> None:
    m = _base_manifest()
    m["governance"]["kill_switch"] = ks_patch
    result = evaluate_manifest(m)
    assert "AIGRC-002" in result.failed_rules


@pytest.mark.parametrize("tool_name", ["*", ".*", "cloud:*", "fs/*"])
def test_aigrc_003_rejects_wildcard_tools(tool_name: str) -> None:
    m = _base_manifest()
    m["tools"]["allowed"] = [
        {
            "name": tool_name,
            "risk_level": "low",
            "capabilities": ["read"],
            "requires_human_approval": False,
        }
    ]
    result = evaluate_manifest(m)
    assert "AIGRC-003" in result.failed_rules


def test_aigrc_003_rejects_empty_tool_list() -> None:
    m = _base_manifest()
    m["tools"]["allowed"] = []
    result = evaluate_manifest(m)
    assert "AIGRC-003" in result.failed_rules


@pytest.mark.parametrize(
    "risk,caps",
    [
        ("high", ["read"]),
        ("critical", ["read"]),
        ("low", ["write"]),
        ("low", ["delete"]),
        ("low", ["external_send"]),
        ("low", ["execute"]),
    ],
)
def test_aigrc_004_requires_hitl_for_high_impact_tools(
    risk: str, caps: list[str]
) -> None:
    m = _base_manifest()
    m["tools"]["allowed"] = [
        {
            "name": "ops.action",
            "risk_level": risk,
            "capabilities": caps,
            "requires_human_approval": False,
        }
    ]
    result = evaluate_manifest(m)
    assert "AIGRC-004" in result.failed_rules


def test_aigrc_005_rejects_inline_model_api_key() -> None:
    m = _base_manifest()
    m["model"]["api_key"] = "example-inline-placeholder-value"
    result = evaluate_manifest(m)
    assert "AIGRC-005" in result.failed_rules


def test_aigrc_005_rejects_unapproved_credential_source() -> None:
    m = _base_manifest()
    m["credentials"] = [{"name": "db", "source": "inline"}]
    result = evaluate_manifest(m)
    assert "AIGRC-005" in result.failed_rules


def test_aigrc_005_rejects_inline_sensitive_env_var() -> None:
    m = _base_manifest()
    m["environment"]["SERVICE_SECRET"] = "example-inline-placeholder"
    result = evaluate_manifest(m)
    assert "AIGRC-005" in result.failed_rules


def test_aigrc_005_allows_secret_reference_in_env() -> None:
    m = _base_manifest()
    m["environment"]["SERVICE_SECRET"] = "${secret:service/api-secret}"
    result = evaluate_manifest(m)
    assert "AIGRC-005" not in result.failed_rules


@pytest.mark.parametrize(
    "log_patch",
    [
        {"audit_enabled": False},
        {"log_tool_calls": False},
        {"redact_pii": False},
        {"retention_days": 89},
        {"retention_days": True},
    ],
)
def test_aigrc_006_audit_logging_and_retention(log_patch: dict) -> None:
    m = _base_manifest()
    m["logging"].update(log_patch)
    result = evaluate_manifest(m)
    assert "AIGRC-006" in result.failed_rules


@pytest.mark.parametrize(
    "net_patch",
    [
        {"egress_policy": "allow_all", "allowed_domains": ["api.example.com"]},
        {"egress_policy": "allowlist", "allowed_domains": []},
        {"egress_policy": "allowlist", "allowed_domains": ["*"]},
        {"egress_policy": "allowlist", "allowed_domains": ["*.example.com"]},
        {"egress_policy": "allowlist", "allowed_domains": ["0.0.0.0/0"]},
    ],
)
def test_aigrc_007_egress_allowlist(net_patch: dict) -> None:
    m = _base_manifest()
    m["network"] = net_patch
    result = evaluate_manifest(m)
    assert "AIGRC-007" in result.failed_rules


@pytest.mark.parametrize(
    "field",
    ["input_validation", "output_filtering", "prompt_injection_defense"],
)
def test_aigrc_008_guardrails_required(field: str) -> None:
    m = _base_manifest()
    m["guardrails"][field] = False
    result = evaluate_manifest(m)
    assert "AIGRC-008" in result.failed_rules


def test_aigrc_009_rejects_invalid_classification() -> None:
    m = _base_manifest()
    m["data"]["max_classification"] = "secret-ish"
    result = evaluate_manifest(m)
    assert "AIGRC-009" in result.failed_rules


@pytest.mark.parametrize("classification", ["confidential", "restricted"])
def test_aigrc_009_blocks_training_on_sensitive_data(classification: str) -> None:
    m = _base_manifest()
    m["data"] = {
        "max_classification": classification,
        "allow_training_on_inputs": True,
    }
    result = evaluate_manifest(m)
    assert "AIGRC-009" in result.failed_rules


def test_aigrc_009_allows_public_classification() -> None:
    m = _base_manifest()
    m["data"] = {
        "max_classification": "public",
        "allow_training_on_inputs": True,
    }
    result = evaluate_manifest(m)
    assert "AIGRC-009" not in result.failed_rules


@pytest.mark.parametrize(
    "model_patch,cadence",
    [
        ({"provider": "", "version": "model-2026-06-01"}, 30),
        ({"provider": "example-llm-provider", "version": "latest"}, 30),
        ({"provider": "example-llm-provider", "version": ""}, 30),
        ({"provider": "example-llm-provider", "version": "model-2026-06-01"}, 0),
        ({"provider": "example-llm-provider", "version": "model-2026-06-01"}, 91),
        ({"provider": "example-llm-provider", "version": "model-2026-06-01"}, True),
    ],
)
def test_aigrc_010_model_provenance_and_review_cadence(
    model_patch: dict, cadence: object
) -> None:
    m = copy.deepcopy(_base_manifest())
    m["model"] = model_patch
    m["governance"]["review_cadence_days"] = cadence
    result = evaluate_manifest(m)
    assert "AIGRC-010" in result.failed_rules
