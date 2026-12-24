package aigrc.agent

import rego.v1

# AI Agent Governance Policy Pack (Rego v1)
# Rule IDs AIGRC-001 through AIGRC-010 mirror src/aigrc/evaluator.py 1:1.

placeholder_owners := {"", "unassigned", "tbd", "none", "unknown", "n/a"}

high_impact_capabilities := {"write", "delete", "external_send", "execute"}

high_impact_risks := {"high", "critical"}

valid_classifications := {"public", "internal", "confidential", "restricted"}

restricted_classifications := {"confidential", "restricted"}

approved_secret_sources := {"secret_manager", "workload_identity"}

sensitive_env_markers := ["KEY", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL"]

# AIGRC-001: Named Human Owner Required
deny contains result if {
	owner := object.get(object.get(input, "metadata", {}), "owner", {})
	name := lower(trim_space(object.get(owner, "name", "")))
	contact := trim_space(object.get(owner, "contact", ""))
	owner_invalid(name, contact)
	result := {
		"rule_id": "AIGRC-001",
		"severity": "high",
		"title": "Named human owner required",
		"message": "Agent manifest must declare a named human owner (metadata.owner.name) and contact (metadata.owner.contact).",
	}
}

owner_invalid(name, _) if {
	name in placeholder_owners
}

owner_invalid(_, contact) if {
	contact == ""
}

# AIGRC-002: Kill-Switch and Operational Runbook Defined
deny contains result if {
	gov := object.get(input, "governance", {})
	ks := object.get(gov, "kill_switch", {})
	kill_switch_invalid(ks)
	result := {
		"rule_id": "AIGRC-002",
		"severity": "high",
		"title": "Kill-switch and runbook required",
		"message": "Agent must enable governance.kill_switch.enabled and specify both mechanism and runbook_ref.",
	}
}

kill_switch_invalid(ks) if {
	object.get(ks, "enabled", false) != true
}

kill_switch_invalid(ks) if {
	trim_space(object.get(ks, "mechanism", "")) == ""
}

kill_switch_invalid(ks) if {
	trim_space(object.get(ks, "runbook_ref", "")) == ""
}

# AIGRC-003: No Wildcard Tool Grants (Least Privilege)
deny contains result if {
	tools_cfg := object.get(input, "tools", {})
	allowed := object.get(tools_cfg, "allowed", [])
	count(allowed) == 0
	result := {
		"rule_id": "AIGRC-003",
		"severity": "critical",
		"title": "Explicit least-privilege tool allowlist required",
		"message": "tools.allowed must be a non-empty explicit allowlist without wildcard grants.",
	}
}

deny contains result if {
	some tool in object.get(object.get(input, "tools", {}), "allowed", [])
	name := trim_space(object.get(tool, "name", ""))
	is_wildcard_tool(name)
	result := {
		"rule_id": "AIGRC-003",
		"severity": "critical",
		"title": "No wildcard tool grants",
		"message": sprintf("Tool grant '%s' uses a wildcard pattern; enumerate explicit tool names instead.", [name]),
	}
}

is_wildcard_tool(name) if {
	name in {"*", ".*"}
}

is_wildcard_tool(name) if {
	endswith(name, ":*")
}

is_wildcard_tool(name) if {
	endswith(name, "/*")
}

# AIGRC-004: Human-in-the-Loop Approval for High-Impact Actions
deny contains result if {
	some tool in object.get(object.get(input, "tools", {}), "allowed", [])
	tool_requires_hitl(tool)
	object.get(tool, "requires_human_approval", false) != true
	result := {
		"rule_id": "AIGRC-004",
		"severity": "critical",
		"title": "Human approval gate required for high-impact tool",
		"message": sprintf("Tool '%s' has high-impact risk or capabilities and must set requires_human_approval: true.", [object.get(tool, "name", "unknown")]),
	}
}

tool_requires_hitl(tool) if {
	lower(object.get(tool, "risk_level", "")) in high_impact_risks
}

tool_requires_hitl(tool) if {
	some cap in object.get(tool, "capabilities", [])
	lower(cap) in high_impact_capabilities
}

# AIGRC-005: No Plaintext Secrets or Credentials in Agent Config
deny contains result if {
	model := object.get(input, "model", {})
	trim_space(object.get(model, "api_key", "")) != ""
	result := {
		"rule_id": "AIGRC-005",
		"severity": "critical",
		"title": "No inline model API key in manifest",
		"message": "model.api_key must not be embedded in the agent manifest; bind credentials via secret_manager or workload_identity.",
	}
}

deny contains result if {
	some cred in object.get(input, "credentials", [])
	src := lower(trim_space(object.get(cred, "source", "")))
	not src in approved_secret_sources
	result := {
		"rule_id": "AIGRC-005",
		"severity": "critical",
		"title": "Unapproved credential source",
		"message": sprintf("Credential '%s' uses source '%s'; only secret_manager or workload_identity is permitted.", [object.get(cred, "name", "unknown"), src]),
	}
}

deny contains result if {
	some k, v in object.get(input, "environment", {})
	is_sensitive_env_key(k)
	is_string(v)
	trimmed := trim_space(v)
	trimmed != ""
	not startswith(trimmed, "${secret:")
	result := {
		"rule_id": "AIGRC-005",
		"severity": "critical",
		"title": "Inline secret in environment variable",
		"message": sprintf("Environment variable '%s' appears to hold an inline secret value; use a ${secret:...} reference instead.", [k]),
	}
}

is_sensitive_env_key(k) if {
	upper_k := upper(k)
	some marker in sensitive_env_markers
	contains(upper_k, marker)
}

# AIGRC-006: Structured Audit Logging Enabled with Retention
deny contains result if {
	log_cfg := object.get(input, "logging", {})
	logging_invalid(log_cfg)
	result := {
		"rule_id": "AIGRC-006",
		"severity": "high",
		"title": "Audit logging and retention requirements not met",
		"message": "logging must enable audit_enabled, log_tool_calls, redact_pii, and set retention_days >= 90.",
	}
}

logging_invalid(log_cfg) if {
	object.get(log_cfg, "audit_enabled", false) != true
}

logging_invalid(log_cfg) if {
	object.get(log_cfg, "log_tool_calls", false) != true
}

logging_invalid(log_cfg) if {
	object.get(log_cfg, "redact_pii", false) != true
}

logging_invalid(log_cfg) if {
	object.get(log_cfg, "retention_days", 0) < 90
}

# AIGRC-007: Explicit Network Egress Allowlist (Default Deny)
deny contains result if {
	net := object.get(input, "network", {})
	egress_invalid(net)
	result := {
		"rule_id": "AIGRC-007",
		"severity": "high",
		"title": "Explicit network egress allowlist required",
		"message": "network.egress_policy must be 'allowlist' with explicit non-wildcard allowed_domains.",
	}
}

egress_invalid(net) if {
	lower(object.get(net, "egress_policy", "")) != "allowlist"
}

egress_invalid(net) if {
	count(object.get(net, "allowed_domains", [])) == 0
}

egress_invalid(net) if {
	some domain in object.get(net, "allowed_domains", [])
	is_wildcard_domain(trim_space(domain))
}

is_wildcard_domain(d) if {
	d in {"*", "0.0.0.0/0", "::/0"}
}

is_wildcard_domain(d) if {
	startswith(d, "*.")
}

# AIGRC-008: Prompt Injection and Input/Output Guardrails Configured
deny contains result if {
	gr := object.get(input, "guardrails", {})
	guardrails_invalid(gr)
	result := {
		"rule_id": "AIGRC-008",
		"severity": "medium",
		"title": "Input/output and prompt-injection guardrails required",
		"message": "guardrails must enable input_validation, output_filtering, and prompt_injection_defense.",
	}
}

guardrails_invalid(gr) if {
	object.get(gr, "input_validation", false) != true
}

guardrails_invalid(gr) if {
	object.get(gr, "output_filtering", false) != true
}

guardrails_invalid(gr) if {
	object.get(gr, "prompt_injection_defense", false) != true
}

# AIGRC-009: Data Classification and Training Restrictions Declared
deny contains result if {
	data_cfg := object.get(input, "data", {})
	data_policy_invalid(data_cfg)
	result := {
		"rule_id": "AIGRC-009",
		"severity": "medium",
		"title": "Data classification and training restrictions required",
		"message": "data.max_classification must be valid and allow_training_on_inputs must be false for confidential or restricted data.",
	}
}

data_policy_invalid(data_cfg) if {
	cls := lower(trim_space(object.get(data_cfg, "max_classification", "")))
	not cls in valid_classifications
}

data_policy_invalid(data_cfg) if {
	cls := lower(trim_space(object.get(data_cfg, "max_classification", "")))
	cls in restricted_classifications
	object.get(data_cfg, "allow_training_on_inputs", true) != false
}

# AIGRC-010: Model Provenance and Governance Review Cadence Recorded
deny contains result if {
	model := object.get(input, "model", {})
	gov := object.get(input, "governance", {})
	provenance_invalid(model, gov)
	result := {
		"rule_id": "AIGRC-010",
		"severity": "medium",
		"title": "Pinned model version and review cadence required",
		"message": "model.provider and a pinned model.version (not 'latest') must be set, with governance.review_cadence_days between 1 and 90.",
	}
}

provenance_invalid(model, _) if {
	trim_space(object.get(model, "provider", "")) == ""
}

provenance_invalid(model, _) if {
	ver := lower(trim_space(object.get(model, "version", "")))
	ver in {"", "latest"}
}

provenance_invalid(_, gov) if {
	cadence := object.get(gov, "review_cadence_days", 0)
	cadence < 1
}

provenance_invalid(_, gov) if {
	cadence := object.get(gov, "review_cadence_days", 999)
	cadence > 90
}
