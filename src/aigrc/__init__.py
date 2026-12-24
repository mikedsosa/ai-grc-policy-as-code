"""AI Agent GRC Policy-as-Code evaluator and OSCAL assessment engine."""

from aigrc.evaluator import EvaluationResult, Finding, evaluate_manifest
from aigrc.loader import load_manifest
from aigrc.oscal import (
    generate_assessment_results,
    load_control_catalog,
    validate_assessment_results,
    validate_component_definition,
)

__all__ = [
    "EvaluationResult",
    "Finding",
    "evaluate_manifest",
    "generate_assessment_results",
    "load_control_catalog",
    "load_manifest",
    "validate_assessment_results",
    "validate_component_definition",
]
__version__ = "0.1.0"
