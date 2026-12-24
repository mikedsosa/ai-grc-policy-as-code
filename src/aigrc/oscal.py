"""Local control catalog loader, OSCAL 1.1.2 Assessment Results generator, and validator."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from aigrc.evaluator import EvaluationResult

OSCAL_VERSION = "1.1.2"


def default_catalog_path() -> Path:
    """Resolve the repository's default oscal/control-catalog.json path."""
    repo_root = Path(__file__).resolve().parents[2]
    return repo_root / "oscal" / "control-catalog.json"


def default_component_definition_path() -> Path:
    """Resolve the repository's default oscal/component-definition.json path."""
    repo_root = Path(__file__).resolve().parents[2]
    return repo_root / "oscal" / "component-definition.json"


def default_assessment_plan_path() -> Path:
    """Resolve the repository's default oscal/assessment-plan.json path."""
    repo_root = Path(__file__).resolve().parents[2]
    return repo_root / "oscal" / "assessment-plan.json"


ASSESSMENT_PLAN_HREF = "oscal/assessment-plan.json"


def load_control_catalog(path: str | Path | None = None) -> dict[str, Any]:
    """Load the custom local JSON control catalog mapping AIGRC rules to NIST AI RMF and OWASP LLM."""
    catalog_path = Path(path) if path is not None else default_catalog_path()
    return json.loads(catalog_path.read_text(encoding="utf-8"))


def generate_assessment_results(
    evaluation: EvaluationResult,
    *,
    catalog_path: str | Path | None = None,
    assessed_at: datetime | None = None,
) -> dict[str, Any]:
    """Build an OSCAL 1.1.2 Assessment Results document from an EvaluationResult."""
    catalog = load_control_catalog(catalog_path or default_catalog_path())
    controls_by_id = {c["rule_id"]: c for c in catalog.get("controls", [])}

    timestamp = (assessed_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    iso_now = timestamp.strftime("%Y-%m-%dT%H:%M:%SZ")

    findings_by_rule: dict[str, list[Any]] = {}
    for finding in evaluation.findings:
        findings_by_rule.setdefault(finding.rule_id, []).append(finding)

    observations: list[dict[str, Any]] = []
    oscal_findings: list[dict[str, Any]] = []
    reviewed_controls: list[dict[str, str]] = []

    for rule_id in sorted(controls_by_id.keys()):
        ctrl = controls_by_id[rule_id]
        reviewed_controls.append({"control-id": rule_id})
        rule_findings = findings_by_rule.get(rule_id, [])
        obs_uuid = str(uuid.uuid4())
        finding_uuid = str(uuid.uuid4())

        if rule_findings:
            state = "not-satisfied"
            evidence_desc = "; ".join(f.message for f in rule_findings)
        else:
            state = "satisfied"
            evidence_desc = f"Automated policy check {rule_id} passed for agent '{evaluation.agent_name}'."

        props = [
            {"name": "rule-id", "value": rule_id},
            {"name": "severity", "value": ctrl["severity"]},
            {"name": "category", "value": ctrl["category"]},
        ]
        for ref in ctrl.get("nist_ai_rmf", []):
            props.append({"name": "nist-ai-rmf", "value": ref})
        for ref in ctrl.get("owasp-llm", ctrl.get("owasp_llm", [])):
            props.append({"name": "owasp-llm", "value": ref})

        observations.append(
            {
                "uuid": obs_uuid,
                "title": f"Automated check: {rule_id} ({ctrl['title']})",
                "description": evidence_desc,
                "methods": ["TEST"],
                "types": ["finding"],
                "collected": iso_now,
                "props": props,
            }
        )

        oscal_findings.append(
            {
                "uuid": finding_uuid,
                "title": f"{rule_id}: {ctrl['title']}",
                "description": evidence_desc,
                "target": {
                    "type": "objective-id",
                    "target-id": f"{rule_id}_obj",
                    "status": {"state": state},
                },
                "related-observations": [{"observation-uuid": obs_uuid}],
            }
        )

    doc: dict[str, Any] = {
        "assessment-results": {
            "uuid": str(uuid.uuid4()),
            "metadata": {
                "title": f"AI Agent Governance Assessment Results: {evaluation.agent_name}",
                "last-modified": iso_now,
                "version": "0.1.0",
                "oscal-version": OSCAL_VERSION,
                "remarks": (
                    f"Generated offline by aigrc for manifest "
                    f"{evaluation.manifest_path or 'in-memory'}. "
                    "import-ap points to the starter Assessment Plan in oscal/assessment-plan.json."
                ),
            },
            "import-ap": {
                "href": ASSESSMENT_PLAN_HREF,
            },
            "results": [
                {
                    "uuid": str(uuid.uuid4()),
                    "title": f"Policy-as-Code Evaluation for {evaluation.agent_name}",
                    "description": (
                        f"Evaluated {evaluation.total_rules} AI agent governance controls: "
                        f"{len(evaluation.passed_rules)} satisfied, "
                        f"{len(evaluation.failed_rules)} not-satisfied."
                    ),
                    "start": iso_now,
                    "end": iso_now,
                    "reviewed-controls": {
                        "control-selections": [
                            {"include-controls": reviewed_controls}
                        ]
                    },
                    "observations": observations,
                    "findings": oscal_findings,
                }
            ],
        }
    }
    return doc


def validate_assessment_results(doc: dict[str, Any]) -> list[str]:
    """Validate core OSCAL 1.1.2 Assessment Results structural requirements."""
    errors: list[str] = []
    root = doc.get("assessment-results")
    if not isinstance(root, dict):
        return ["Missing top-level 'assessment-results' object."]

    for field in ("uuid", "metadata", "import-ap", "results"):
        if field not in root:
            errors.append(f"Missing required field 'assessment-results.{field}'.")

    metadata = root.get("metadata", {})
    if isinstance(metadata, dict):
        for field in ("title", "last-modified", "version", "oscal-version"):
            if not metadata.get(field):
                errors.append(f"Missing required metadata field '{field}'.")
        if metadata.get("oscal-version") != OSCAL_VERSION:
            errors.append(
                f"Expected oscal-version '{OSCAL_VERSION}', got '{metadata.get('oscal-version')}'."
            )

    import_ap = root.get("import-ap")
    if isinstance(import_ap, dict) and not import_ap.get("href"):
        errors.append("Missing required field 'assessment-results.import-ap.href'.")

    results = root.get("results", [])
    if not isinstance(results, list) or len(results) == 0:
        errors.append("'assessment-results.results' must be a non-empty list.")
    else:
        for idx, res in enumerate(results):
            for field in ("uuid", "title", "description", "start", "reviewed-controls", "observations", "findings"):
                if field not in res:
                    errors.append(f"Result[{idx}] missing required field '{field}'.")
            for f_idx, finding in enumerate(res.get("findings", [])):
                state = finding.get("target", {}).get("status", {}).get("state")
                if state not in {"satisfied", "not-satisfied"}:
                    errors.append(
                        f"Result[{idx}].findings[{f_idx}] has invalid state '{state}'."
                    )
    return errors


def validate_component_definition(doc: dict[str, Any]) -> list[str]:
    """Validate core OSCAL 1.1.2 Component Definition structural requirements."""
    errors: list[str] = []
    root = doc.get("component-definition")
    if not isinstance(root, dict):
        return ["Missing top-level 'component-definition' object."]

    metadata = root.get("metadata", {})
    for field in ("title", "last-modified", "version", "oscal-version"):
        if not metadata.get(field):
            errors.append(f"Missing required metadata field '{field}'.")
    if metadata.get("oscal-version") != OSCAL_VERSION:
        errors.append(
            f"Expected oscal-version '{OSCAL_VERSION}', got '{metadata.get('oscal-version')}'."
        )

    components = root.get("components", [])
    if not isinstance(components, list) or len(components) == 0:
        errors.append("'component-definition.components' must be a non-empty list.")
    else:
        for idx, comp in enumerate(components):
            for field in ("uuid", "type", "title", "description", "control-implementations"):
                if field not in comp:
                    errors.append(f"Component[{idx}] missing required field '{field}'.")
    return errors


def validate_assessment_plan(doc: dict[str, Any]) -> list[str]:
    """Validate core OSCAL 1.1.2 Assessment Plan structural requirements."""
    errors: list[str] = []
    root = doc.get("assessment-plan")
    if not isinstance(root, dict):
        return ["Missing top-level 'assessment-plan' object."]

    for field in ("uuid", "metadata", "import-ssp", "reviewed-controls"):
        if field not in root:
            errors.append(f"Missing required field 'assessment-plan.{field}'.")

    metadata = root.get("metadata", {})
    if isinstance(metadata, dict):
        for field in ("title", "last-modified", "version", "oscal-version"):
            if not metadata.get(field):
                errors.append(f"Missing required metadata field '{field}'.")
        if metadata.get("oscal-version") != OSCAL_VERSION:
            errors.append(
                f"Expected oscal-version '{OSCAL_VERSION}', got '{metadata.get('oscal-version')}'."
            )

    import_ssp = root.get("import-ssp", {})
    if isinstance(import_ssp, dict) and not import_ssp.get("href"):
        errors.append("Missing required field 'assessment-plan.import-ssp.href'.")

    reviewed = root.get("reviewed-controls", {})
    selections = reviewed.get("control-selections") if isinstance(reviewed, dict) else None
    if not isinstance(selections, list) or not selections:
        errors.append("'assessment-plan.reviewed-controls.control-selections' must be a non-empty list.")
    return errors
