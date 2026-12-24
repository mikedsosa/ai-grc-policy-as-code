"""Command-line interface for aigrc."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from aigrc.evaluator import EvaluationResult, evaluate_manifest
from aigrc.loader import ManifestLoadError, load_manifest
from aigrc.oscal import generate_assessment_results, validate_assessment_results


def _format_text(result: EvaluationResult) -> str:
    status = "COMPLIANT" if result.compliant else "NON-COMPLIANT"
    counts = result.severity_counts()
    lines = [
        f"Agent:   {result.agent_name}",
        f"Source:  {result.manifest_path or 'in-memory'}",
        f"Status:  {status}",
        f"Rules:   {len(result.passed_rules)}/{result.total_rules} passed, {len(result.failed_rules)} failed",
        (
            "Counts:  "
            f"critical={counts['critical']} high={counts['high']} "
            f"medium={counts['medium']} low={counts['low']}"
        ),
    ]
    if result.findings:
        lines.append("")
        lines.append("Findings:")
        for f in result.findings:
            frameworks = []
            if f.nist_ai_rmf:
                frameworks.append("NIST AI RMF: " + ", ".join(f.nist_ai_rmf))
            if f.owasp_llm:
                frameworks.append("OWASP LLM: " + ", ".join(f.owasp_llm))
            fw_str = f" [{' | '.join(frameworks)}]" if frameworks else ""
            lines.append(f"  - [{f.severity.upper()}] {f.rule_id} ({f.title}): {f.message}{fw_str}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aigrc",
        description="Evaluate AI agent manifests against GRC-as-Code policies and emit OSCAL Assessment Results.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    eval_cmd = sub.add_parser(
        "evaluate",
        help="Evaluate an AI agent manifest and print text or JSON findings.",
    )
    eval_cmd.add_argument("manifest", help="Path to an AI agent YAML or JSON manifest.")
    eval_cmd.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    eval_cmd.add_argument(
        "--catalog",
        default=None,
        help="Optional path to a custom control-catalog.json file.",
    )

    oscal_cmd = sub.add_parser(
        "oscal-report",
        help="Evaluate an AI agent manifest and generate an OSCAL 1.1.2 Assessment Results JSON report.",
    )
    oscal_cmd.add_argument("manifest", help="Path to an AI agent YAML or JSON manifest.")
    oscal_cmd.add_argument(
        "--output",
        default="results/assessment-results.json",
        help="Output path for the OSCAL Assessment Results JSON file (default: results/assessment-results.json).",
    )
    oscal_cmd.add_argument(
        "--catalog",
        default=None,
        help="Optional path to a custom control-catalog.json file.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        manifest = load_manifest(args.manifest)
    except ManifestLoadError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    result = evaluate_manifest(
        manifest,
        manifest_path=args.manifest,
        catalog_path=args.catalog,
    )

    if args.command == "evaluate":
        if args.format == "json":
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print(_format_text(result))
        return 0 if result.compliant else 1

    if args.command == "oscal-report":
        report = generate_assessment_results(result, catalog_path=args.catalog)
        errors = validate_assessment_results(report)
        if errors:
            print(f"OSCAL validation failed: {errors}", file=sys.stderr)
            return 2
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(
            f"Wrote OSCAL 1.1.2 Assessment Results to {out_path} "
            f"({len(result.passed_rules)} satisfied, {len(result.failed_rules)} not-satisfied)."
        )
        return 0

    return 2
