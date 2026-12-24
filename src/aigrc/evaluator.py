"""Python policy evaluator mirroring policies/rego/ai_agent_governance.rego 1:1."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from aigrc.oscal import default_catalog_path, load_control_catalog

PLACEHOLDER_OWNERS = {"", "unassigned", "tbd", "none", "unknown", "n/a"}
HIGH_IMPACT_CAPABILITIES = {"write", "delete", "external_send", "execute"}
HIGH_IMPACT_RISKS = {"high", "critical"}
VALID_CLASSIFICATIONS = {"public", "internal", "confidential", "restricted"}
RESTRICTED_CLASSIFICATIONS = {"confidential", "restricted"}
APPROVED_SECRET_SOURCES = {"secret_manager", "workload_identity"}
SENSITIVE_ENV_MARKERS = ("KEY", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL")

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

ALL_RULE_IDS = (
    "AIGRC-001",
    "AIGRC-002",
    "AIGRC-003",
    "AIGRC-004",
    "AIGRC-005",
    "AIGRC-006",
    "AIGRC-007",
    "AIGRC-008",
    "AIGRC-009",
    "AIGRC-010",
)


@dataclass(frozen=True)
class Finding:
    """Single policy violation emitted by a governance rule."""

    rule_id: str
    severity: str
    title: str
    message: str
    nist_ai_rmf: list[str] = field(default_factory=list)
    owasp_llm: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class EvaluationResult:
    """Aggregated policy evaluation result for an AI agent manifest."""

    agent_name: str
    manifest_path: str | None
    total_rules: int
    passed_rules: list[str]
    failed_rules: list[str]
    findings: list[Finding]

    @property
    def compliant(self) -> bool:
        return len(self.findings) == 0

    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            sev = finding.severity.lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_name": self.agent_name,
            "manifest_path": self.manifest_path,
            "compliant": self.compliant,
            "total_rules": self.total_rules,
            "passed_count": len(self.passed_rules),
            "failed_count": len(self.failed_rules),
            "finding_count": len(self.findings),
            "severity_counts": self.severity_counts(),
            "passed_rules": list(self.passed_rules),
            "failed_rules": list(self.failed_rules),
            "findings": [f.to_dict() for f in self.findings],
        }


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _as_str(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _is_wildcard_tool(name: str) -> bool:
    return name in {"*", ".*"} or name.endswith(":*") or name.endswith("/*")


def _is_wildcard_domain(domain: str) -> bool:
    return domain in {"*", "0.0.0.0/0", "::/0"} or domain.startswith("*.")


def _is_sensitive_env_key(key: str) -> bool:
    upper_key = key.upper()
    return any(marker in upper_key for marker in SENSITIVE_ENV_MARKERS)


def evaluate_manifest(
    manifest: dict[str, Any],
    *,
    manifest_path: str | Path | None = None,
    catalog_path: str | Path | None = None,
) -> EvaluationResult:
    """Evaluate an AI agent manifest against all 10 AIGRC governance rules."""
    catalog = load_control_catalog(catalog_path or default_catalog_path())
    controls_by_id = {c["rule_id"]: c for c in catalog.get("controls", [])}

    findings: list[Finding] = []

    def add_finding(rule_id: str, severity: str, title: str, message: str) -> None:
        meta = controls_by_id.get(rule_id, {})
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                title=title,
                message=message,
                nist_ai_rmf=list(meta.get("nist_ai_rmf", [])),
                owasp_llm=list(meta.get("owasp_llm", [])),
            )
        )

    metadata = _as_dict(manifest.get("metadata"))
    agent_name = _as_str(metadata.get("name")) or "unnamed-agent"

    # AIGRC-001: Named Human Owner Required
    owner = _as_dict(metadata.get("owner"))
    owner_name = _as_str(owner.get("name")).lower()
    owner_contact = _as_str(owner.get("contact"))
    if owner_name in PLACEHOLDER_OWNERS or owner_contact == "":
        add_finding(
            "AIGRC-001",
            "high",
            "Named human owner required",
            "Agent manifest must declare a named human owner (metadata.owner.name) and contact (metadata.owner.contact).",
        )

    # AIGRC-002: Kill-Switch and Operational Runbook Defined
    governance = _as_dict(manifest.get("governance"))
    kill_switch = _as_dict(governance.get("kill_switch"))
    if (
        kill_switch.get("enabled") is not True
        or _as_str(kill_switch.get("mechanism")) == ""
        or _as_str(kill_switch.get("runbook_ref")) == ""
    ):
        add_finding(
            "AIGRC-002",
            "high",
            "Kill-switch and runbook required",
            "Agent must enable governance.kill_switch.enabled and specify both mechanism and runbook_ref.",
        )

    # AIGRC-003: No Wildcard Tool Grants (Least Privilege)
    tools_cfg = _as_dict(manifest.get("tools"))
    allowed_tools = _as_list(tools_cfg.get("allowed"))
    if len(allowed_tools) == 0:
        add_finding(
            "AIGRC-003",
            "critical",
            "Explicit least-privilege tool allowlist required",
            "tools.allowed must be a non-empty explicit allowlist without wildcard grants.",
        )
    else:
        for tool in allowed_tools:
            tool_dict = _as_dict(tool)
            tool_name = _as_str(tool_dict.get("name"))
            if _is_wildcard_tool(tool_name):
                add_finding(
                    "AIGRC-003",
                    "critical",
                    "No wildcard tool grants",
                    f"Tool grant '{tool_name}' uses a wildcard pattern; enumerate explicit tool names instead.",
                )

    # AIGRC-004: Human-in-the-Loop Approval for High-Impact Actions
    for tool in allowed_tools:
        tool_dict = _as_dict(tool)
        tool_name = _as_str(tool_dict.get("name")) or "unknown"
        risk_level = _as_str(tool_dict.get("risk_level")).lower()
        capabilities = {
            _as_str(c).lower() for c in _as_list(tool_dict.get("capabilities"))
        }
        requires_hitl = (
            risk_level in HIGH_IMPACT_RISKS
            or len(capabilities & HIGH_IMPACT_CAPABILITIES) > 0
        )
        if requires_hitl and tool_dict.get("requires_human_approval") is not True:
            add_finding(
                "AIGRC-004",
                "critical",
                "Human approval gate required for high-impact tool",
                f"Tool '{tool_name}' has high-impact risk or capabilities and must set requires_human_approval: true.",
            )

    # AIGRC-005: No Plaintext Secrets or Credentials in Agent Config
    model = _as_dict(manifest.get("model"))
    if _as_str(model.get("api_key")) != "":
        add_finding(
            "AIGRC-005",
            "critical",
            "No inline model API key in manifest",
            "model.api_key must not be embedded in the agent manifest; bind credentials via secret_manager or workload_identity.",
        )

    for cred in _as_list(manifest.get("credentials")):
        cred_dict = _as_dict(cred)
        cred_name = _as_str(cred_dict.get("name")) or "unknown"
        source = _as_str(cred_dict.get("source")).lower()
        if source not in APPROVED_SECRET_SOURCES:
            add_finding(
                "AIGRC-005",
                "critical",
                "Unapproved credential source",
                f"Credential '{cred_name}' uses source '{source}'; only secret_manager or workload_identity is permitted.",
            )

    for env_key, env_val in _as_dict(manifest.get("environment")).items():
        if not isinstance(env_key, str) or not _is_sensitive_env_key(env_key):
            continue
        if isinstance(env_val, str):
            trimmed = env_val.strip()
            if trimmed != "" and not trimmed.startswith("${secret:"):
                add_finding(
                    "AIGRC-005",
                    "critical",
                    "Inline secret in environment variable",
                    f"Environment variable '{env_key}' appears to hold an inline secret value; use a ${{secret:...}} reference instead.",
                )

    # AIGRC-006: Structured Audit Logging Enabled with Retention
    log_cfg = _as_dict(manifest.get("logging"))
    retention_days = log_cfg.get("retention_days", 0)
    retention_ok = (
        isinstance(retention_days, int)
        and not isinstance(retention_days, bool)
        and retention_days >= 90
    )
    if (
        log_cfg.get("audit_enabled") is not True
        or log_cfg.get("log_tool_calls") is not True
        or log_cfg.get("redact_pii") is not True
        or not retention_ok
    ):
        add_finding(
            "AIGRC-006",
            "high",
            "Audit logging and retention requirements not met",
            "logging must enable audit_enabled, log_tool_calls, redact_pii, and set retention_days >= 90.",
        )

    # AIGRC-007: Explicit Network Egress Allowlist (Default Deny)
    net_cfg = _as_dict(manifest.get("network"))
    egress_policy = _as_str(net_cfg.get("egress_policy")).lower()
    allowed_domains = _as_list(net_cfg.get("allowed_domains"))
    has_wildcard_domain = any(
        _is_wildcard_domain(_as_str(d)) for d in allowed_domains
    )
    if (
        egress_policy != "allowlist"
        or len(allowed_domains) == 0
        or has_wildcard_domain
    ):
        add_finding(
            "AIGRC-007",
            "high",
            "Explicit network egress allowlist required",
            "network.egress_policy must be 'allowlist' with explicit non-wildcard allowed_domains.",
        )

    # AIGRC-008: Prompt Injection and Input/Output Guardrails Configured
    guardrails = _as_dict(manifest.get("guardrails"))
    if (
        guardrails.get("input_validation") is not True
        or guardrails.get("output_filtering") is not True
        or guardrails.get("prompt_injection_defense") is not True
    ):
        add_finding(
            "AIGRC-008",
            "medium",
            "Input/output and prompt-injection guardrails required",
            "guardrails must enable input_validation, output_filtering, and prompt_injection_defense.",
        )

    # AIGRC-009: Data Classification and Training Restrictions Declared
    data_cfg = _as_dict(manifest.get("data"))
    max_cls = _as_str(data_cfg.get("max_classification")).lower()
    allow_training = data_cfg.get("allow_training_on_inputs", True)
    if max_cls not in VALID_CLASSIFICATIONS or (
        max_cls in RESTRICTED_CLASSIFICATIONS and allow_training is not False
    ):
        add_finding(
            "AIGRC-009",
            "medium",
            "Data classification and training restrictions required",
            "data.max_classification must be valid and allow_training_on_inputs must be false for confidential or restricted data.",
        )

    # AIGRC-010: Model Provenance and Governance Review Cadence Recorded
    provider = _as_str(model.get("provider"))
    version = _as_str(model.get("version")).lower()
    cadence = governance.get("review_cadence_days", 0)
    cadence_ok = (
        isinstance(cadence, int)
        and not isinstance(cadence, bool)
        and 1 <= cadence <= 90
    )
    if provider == "" or version in {"", "latest"} or not cadence_ok:
        add_finding(
            "AIGRC-010",
            "medium",
            "Pinned model version and review cadence required",
            "model.provider and a pinned model.version (not 'latest') must be set, with governance.review_cadence_days between 1 and 90.",
        )

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity.lower(), 99),
            f.rule_id,
            f.message,
        )
    )

    failed_set = {f.rule_id for f in findings}
    failed_rules = [r for r in ALL_RULE_IDS if r in failed_set]
    passed_rules = [r for r in ALL_RULE_IDS if r not in failed_set]

    return EvaluationResult(
        agent_name=agent_name,
        manifest_path=str(manifest_path) if manifest_path is not None else None,
        total_rules=len(ALL_RULE_IDS),
        passed_rules=passed_rules,
        failed_rules=failed_rules,
        findings=findings,
    )
