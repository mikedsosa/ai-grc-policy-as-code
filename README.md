# AI GRC Policy-as-Code Starter

An offline GRC-as-Code starter repository for evaluating AI agent manifests against machine-enforceable governance controls using OPA/Rego v1 policies, a 1:1 Python policy evaluator, and OSCAL 1.1.2 control mappings and Assessment Results generation.

## Problem

Teams deploying tool-using AI agents often track governance controls in spreadsheets or ad-hoc review docs. Those static artifacts drift quickly when an agent adds a new tool, loosens network egress, embeds a credential, or drops human approval gates. Security, GRC, and TPM teams need controls that run automatically in CI before deployment and emit structured compliance evidence.

## Approach

This repository pairs two complementary policy-as-code layers with structured OSCAL artifacts:

1. **OPA/Rego v1 Policy Pack (`policies/rego/`)**: Ten declarative rules (`AIGRC-001` through `AIGRC-010`) with matching Rego unit tests for `opa test` and CI enforcement.
2. **Offline Python Evaluator & CLI (`src/aigrc/`)**: Mirrors all 10 Rego rules 1:1 with zero external network calls, enabling immediate local verification on environments where the `opa` binary is not installed.
3. **OSCAL 1.1.2 Artifacts (`oscal/`)**: Maps each policy rule to NIST AI RMF 1.0 subcategories and OWASP Top 10 for LLM Applications (2025) in a Component Definition (`oscal/component-definition.json`) and generates OSCAL Assessment Results JSON (`results/assessment-results.json`) directly from evaluation runs. A minimal starter Assessment Plan (`oscal/assessment-plan.json`) is the document that the generated Assessment Results reference.

```mermaid
flowchart LR
    A[AI Agent Manifest YAML/JSON] --> B[aigrc Python Evaluator]
    A --> C[OPA / Rego v1 Policy Pack]
    D[oscal/control-catalog.json] --> B
    D --> E[oscal/component-definition.json]
    B --> F[CLI Text / JSON Findings]
    B --> G[OSCAL 1.1.2 Assessment Results JSON]
    G -. import-ap .-> P[oscal/assessment-plan.json]
    C --> H[CI Gate / opa test]
```

## Controls Covered

| Rule ID | Severity | Control | NIST AI RMF 1.0 | OWASP LLM Top 10 (2025) |
| :--- | :--- | :--- | :--- | :--- |
| `AIGRC-001` | High | Named human owner and contact required | GOVERN 1.3, GOVERN 2.1 | - |
| `AIGRC-002` | High | Kill-switch enabled with mechanism and runbook | GOVERN 1.4, MANAGE 2.4 | - |
| `AIGRC-003` | Critical | Explicit tool allowlist, no wildcard grants | GOVERN 1.2 | LLM06:2025 Excessive Agency |
| `AIGRC-004` | Critical | Human-in-the-loop approval for high-impact tools | GOVERN 2.1, GOVERN 1.4 | LLM06:2025 Excessive Agency |
| `AIGRC-005` | Critical | No plaintext secrets or inline credentials | MEASURE 2.7 | LLM02:2025 Sensitive Information Disclosure |
| `AIGRC-006` | High | Structured audit logging, PII redaction, >=90d retention | MEASURE 2.8, MANAGE 4.1 | - |
| `AIGRC-007` | High | Default-deny network egress with domain allowlist | MEASURE 2.7 | LLM06:2025 Excessive Agency |
| `AIGRC-008` | Medium | Input validation, output filtering, prompt-injection defense | MEASURE 2.6, MEASURE 2.7 | LLM01:2025 Prompt Injection, LLM05:2025 Improper Output Handling |
| `AIGRC-009` | Medium | Data classification and training restrictions declared | MAP 2.3, GOVERN 1.2 | LLM02:2025 Sensitive Information Disclosure |
| `AIGRC-010` | Medium | Pinned model version and <=90d review cadence | MAP 4.1, GOVERN 6.1, GOVERN 1.5 | LLM03:2025 Supply Chain |

NIST AI RMF 1.0 mappings were revised after a fact-check against NIST AI 100-1: `MANAGE 2.2` (sustaining the value of deployed AI systems) was replaced with `GOVERN 1.4` for human approval (`AIGRC-004`) and `MEASURE 2.7` for security controls (`AIGRC-005`, `AIGRC-007`, `AIGRC-008`), and `MAP 1.5` (organizational risk tolerances) was replaced with `MAP 4.1` and `GOVERN 6.1` for model provenance (`AIGRC-010`).

## Repository Layout

- `policies/rego/`: Rego v1 policy pack (`ai_agent_governance.rego`) and unit tests (`ai_agent_governance_test.rego`).
- `oscal/`: Custom local starter control catalog (`control-catalog.json`), OSCAL 1.1.2 Component Definition (`component-definition.json`), and starter OSCAL 1.1.2 Assessment Plan (`assessment-plan.json`).
- `src/aigrc/`: Python package (`loader.py`, `evaluator.py`, `oscal.py`, `cli.py`).
- `examples/`: Sample manifests (`compliant-agent.yaml`, `insecure-agent.yaml`, `partial-agent.yaml`).
- `tests/`: Automated `pytest` suite (65 tests covering every rule, examples, OSCAL structure, Rego parity, and CLI exit codes).
- `.github/workflows/ci.yml`: CI workflow running `pytest`, CLI verification, and `opa test`.

## Offline Setup & Usage

Requires Python 3.10+ and `PyYAML` (plus `pytest` for running the test suite). No cloud accounts, API keys, or network access are required.

```bash
# Run the full automated test suite
PYTHONPATH=src python3 -m pytest -v

# Evaluate a compliant manifest (exit code 0)
PYTHONPATH=src python3 -m aigrc evaluate examples/compliant-agent.yaml

# Evaluate an insecure manifest (exit code 1)
PYTHONPATH=src python3 -m aigrc evaluate examples/insecure-agent.yaml

# Output structured JSON findings
PYTHONPATH=src python3 -m aigrc evaluate examples/partial-agent.yaml --format json

# Generate an OSCAL 1.1.2 Assessment Results JSON report
PYTHONPATH=src python3 -m aigrc oscal-report examples/insecure-agent.yaml --output results/assessment-results.json
```

### Optional Local OPA Execution

If you have the [Open Policy Agent](https://www.openpolicyagent.org/) CLI (`opa`) installed locally, you can run the Rego unit tests and evaluate manifests directly (this also runs automatically in `.github/workflows/ci.yml`):

```bash
opa test -v policies/rego/
```

## OSCAL Artifact Notes

- **`oscal/control-catalog.json` is a custom local starter catalog.** It uses a project-specific JSON format (`catalog_id`, `controls[].rule_id`) and is not an OSCAL 1.1.2 Catalog document (which requires a `catalog` root with `uuid` and `metadata`). The Component Definition's `control-implementations[0].source` points to it only as a local starter pointer, and the Component Definition `metadata.remarks` says so.
- **`oscal/assessment-plan.json` is a minimal starter OSCAL 1.1.2 Assessment Plan.** Generated Assessment Results set `import-ap.href` to `oscal/assessment-plan.json`, because OSCAL 1.1.2 defines `import-ap` as a reference to the Assessment Plan that governs the assessment.
- **The starter Assessment Plan has no System Security Plan.** OSCAL 1.1.2 requires `import-ssp` on an Assessment Plan, so the starter points `import-ssp.href` at `oscal/component-definition.json` as a local starter pointer, noted in the plan's `remarks`.

## Observed Verification Results

Verified locally on Python 3.13.5 and pytest 9.2.0:

- **Test suite (`PYTHONPATH=src python3 -m pytest -q`):** `65 passed in 0.18s`
- **Compliant manifest (`examples/compliant-agent.yaml`):**
  ```text
  Agent:   secops-triage-assistant
  Source:  examples/compliant-agent.yaml
  Status:  COMPLIANT
  Rules:   10/10 passed, 0 failed
  Counts:  critical=0 high=0 medium=0 low=0
  ```
- **Insecure manifest (`examples/insecure-agent.yaml`):**
  ```text
  Agent:   unreviewed-ops-bot
  Source:  examples/insecure-agent.yaml
  Status:  NON-COMPLIANT
  Rules:   0/10 passed, 10 failed
  Counts:  critical=5 high=4 medium=3 low=0
  ```
  (12 total findings across all 10 rules; exit code `1`.)
- **Partial manifest (`examples/partial-agent.yaml`):**
  ```text
  Agent:   doc-summary-helper
  Source:  examples/partial-agent.yaml
  Status:  NON-COMPLIANT
  Rules:   8/10 passed, 2 failed
  Counts:  critical=1 high=1 medium=0 low=0
  ```
  (Triggered `AIGRC-004` and `AIGRC-006`; exit code `1`.)
- **OSCAL report (`python3 -m aigrc oscal-report examples/insecure-agent.yaml --output results/assessment-results.json`):**
  ```text
  Wrote OSCAL 1.1.2 Assessment Results to results/assessment-results.json (0 satisfied, 10 not-satisfied).
  ```

## Limitations

- **Local OPA binary not installed on the build host:** The Rego v1 policy and unit test files are statically verified for rule-ID parity in `tests/test_rego_parity.py` and wired into `.github/workflows/ci.yml`, while runtime policy verification on this host is executed via the 1:1 Python evaluator.
- **Static manifest scope:** Checks evaluate declarative agent configuration manifests offline; they do not inspect live model endpoints, runtime network traffic, or IAM state.
- **Starter framework mappings:** NIST AI RMF 1.0, OWASP Top 10 for LLM Applications (2025), and OSCAL 1.1.2 schema mappings are starter control mappings and have not yet undergone formal third-party audit.
- **OSCAL starter scope:** `oscal/control-catalog.json` is a custom local catalog, not an OSCAL 1.1.2 Catalog, and the starter Assessment Plan references the Component Definition in place of a System Security Plan. The bundled OSCAL files pass a JSON Schema check against the published OSCAL 1.1.2 schemas with the `ajv` validator, but they have not been validated with NIST `oscal-cli`, and the relative `href` values are resolved from the repository root.

## License

- Code (`src/`, `tests/`, `policies/`, `oscal/`, `examples/`, `.github/`): [MIT License](LICENSE).
- Documentation prose and checklists (`README.md`): [CC BY 4.0](LICENSE-docs.md).
