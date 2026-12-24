"""End-to-end CLI tests for evaluate and oscal-report subcommands."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from aigrc.cli import main
from aigrc.oscal import validate_assessment_results

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_cli_evaluate_compliant_returns_zero(capsys) -> None:
    rc = main(["evaluate", str(REPO_ROOT / "examples" / "compliant-agent.yaml")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Status:  COMPLIANT" in out
    assert "10/10 passed" in out


def test_cli_evaluate_insecure_json_returns_one(capsys) -> None:
    rc = main(
        [
            "evaluate",
            str(REPO_ROOT / "examples" / "insecure-agent.yaml"),
            "--format",
            "json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 1
    payload = json.loads(out)
    assert payload["compliant"] is False
    assert payload["failed_count"] == 10
    assert payload["finding_count"] == 12


def test_cli_evaluate_missing_file_returns_two(capsys) -> None:
    rc = main(["evaluate", str(REPO_ROOT / "examples" / "does-not-exist.yaml")])
    err = capsys.readouterr().err
    assert rc == 2
    assert "Manifest file not found" in err


def test_cli_oscal_report_writes_valid_json(tmp_path: Path, capsys) -> None:
    out_file = tmp_path / "assessment-results.json"
    rc = main(
        [
            "oscal-report",
            str(REPO_ROOT / "examples" / "insecure-agent.yaml"),
            "--output",
            str(out_file),
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert out_file.is_file()
    assert "0 satisfied, 10 not-satisfied" in out
    doc = json.loads(out_file.read_text(encoding="utf-8"))
    assert validate_assessment_results(doc) == []


def test_python_module_entrypoint_runs() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "aigrc",
            "evaluate",
            str(REPO_ROOT / "examples" / "compliant-agent.yaml"),
        ],
        cwd=str(REPO_ROOT),
        env={"PYTHONPATH": str(REPO_ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "COMPLIANT" in proc.stdout
