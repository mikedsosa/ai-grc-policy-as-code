package aigrc.agent_test

import data.aigrc.agent
import rego.v1

compliant_manifest := {
	"metadata": {
		"name": "secops-triage-assistant",
		"owner": {
			"name": "Alex Rivera",
			"contact": "secops-owners@example.com",
		},
	},
	"model": {
		"provider": "example-llm-provider",
		"version": "model-2026-06-01",
	},
	"governance": {
		"kill_switch": {
			"enabled": true,
			"mechanism": "feature-flag-revocation-and-token-revoke",
			"runbook_ref": "docs/runbooks/agent-kill-switch.md",
		},
		"review_cadence_days": 30,
	},
	"tools": {
		"allowed": [
			{
				"name": "siem.query_alerts",
				"risk_level": "low",
				"capabilities": ["read"],
				"requires_human_approval": false,
			},
			{
				"name": "ticketing.create_incident",
				"risk_level": "high",
				"capabilities": ["write"],
				"requires_human_approval": true,
			},
		],
	},
	"credentials": [
		{
			"name": "siem_read_token",
			"source": "workload_identity",
		},
	],
	"environment": {
		"LOG_LEVEL": "INFO",
		"SIEM_API_TOKEN": "${secret:siem/readonly-token}",
	},
	"logging": {
		"audit_enabled": true,
		"log_tool_calls": true,
		"redact_pii": true,
		"retention_days": 180,
	},
	"network": {
		"egress_policy": "allowlist",
		"allowed_domains": ["siem.internal.example", "tickets.internal.example"],
	},
	"guardrails": {
		"input_validation": true,
		"output_filtering": true,
		"prompt_injection_defense": true,
	},
	"data": {
		"max_classification": "confidential",
		"allow_training_on_inputs": false,
	},
}

test_compliant_manifest_has_no_denials if {
	count(agent.deny) == 0 with input as compliant_manifest
}

test_missing_owner_triggers_aigrc_001 if {
	bad := object.union(compliant_manifest, {"metadata": {"name": "a", "owner": {"name": "TBD", "contact": ""}}})
	results := agent.deny with input as bad
	some r in results
	r.rule_id == "AIGRC-001"
}

test_disabled_kill_switch_triggers_aigrc_002 if {
	bad := object.union(compliant_manifest, {"governance": {"kill_switch": {"enabled": false}, "review_cadence_days": 30}})
	results := agent.deny with input as bad
	some r in results
	r.rule_id == "AIGRC-002"
}

test_wildcard_tool_triggers_aigrc_003 if {
	bad := object.union(compliant_manifest, {"tools": {"allowed": [{"name": "cloud:*", "risk_level": "low", "capabilities": ["read"]}]}})
	results := agent.deny with input as bad
	some r in results
	r.rule_id == "AIGRC-003"
}

test_unapproved_write_tool_triggers_aigrc_004 if {
	bad := object.union(compliant_manifest, {"tools": {"allowed": [{"name": "iam.modify_role", "risk_level": "high", "capabilities": ["write"], "requires_human_approval": false}]}})
	results := agent.deny with input as bad
	some r in results
	r.rule_id == "AIGRC-004"
}

test_inline_secret_triggers_aigrc_005 if {
	bad := object.union(compliant_manifest, {"environment": {"SERVICE_API_KEY": "example-inline-placeholder-value"}})
	results := agent.deny with input as bad
	some r in results
	r.rule_id == "AIGRC-005"
}

test_short_retention_triggers_aigrc_006 if {
	bad := object.union(compliant_manifest, {"logging": {"audit_enabled": true, "log_tool_calls": true, "redact_pii": true, "retention_days": 14}})
	results := agent.deny with input as bad
	some r in results
	r.rule_id == "AIGRC-006"
}

test_open_egress_triggers_aigrc_007 if {
	bad := object.union(compliant_manifest, {"network": {"egress_policy": "allow_all", "allowed_domains": ["*"]}})
	results := agent.deny with input as bad
	some r in results
	r.rule_id == "AIGRC-007"
}

test_missing_guardrails_triggers_aigrc_008 if {
	bad := object.union(compliant_manifest, {"guardrails": {"input_validation": true, "output_filtering": false, "prompt_injection_defense": false}})
	results := agent.deny with input as bad
	some r in results
	r.rule_id == "AIGRC-008"
}

test_training_on_confidential_data_triggers_aigrc_009 if {
	bad := object.union(compliant_manifest, {"data": {"max_classification": "confidential", "allow_training_on_inputs": true}})
	results := agent.deny with input as bad
	some r in results
	r.rule_id == "AIGRC-009"
}

test_unpinned_model_version_triggers_aigrc_010 if {
	bad := object.union(compliant_manifest, {"model": {"provider": "example-llm-provider", "version": "latest"}})
	results := agent.deny with input as bad
	some r in results
	r.rule_id == "AIGRC-010"
}
