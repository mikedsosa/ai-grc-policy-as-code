"""Safe YAML and JSON loader for AI agent governance manifests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml


class ManifestLoadError(ValueError):
    """Raised when an agent manifest cannot be loaded or is malformed."""


def load_manifest(path: str | Path) -> dict[str, Any]:
    """Load an agent manifest from a YAML or JSON file."""
    manifest_path = Path(path)
    if not manifest_path.is_file():
        raise ManifestLoadError(f"Manifest file not found: {manifest_path}")

    raw_text = manifest_path.read_text(encoding="utf-8")
    try:
        if manifest_path.suffix.lower() == ".json":
            data = json.loads(raw_text)
        else:
            data = yaml.safe_load(raw_text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ManifestLoadError(f"Failed to parse {manifest_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ManifestLoadError(
            f"Manifest root must be a YAML/JSON object, got {type(data).__name__}."
        )
    return data
