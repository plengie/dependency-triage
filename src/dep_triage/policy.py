"""Policy loading and JSON Schema validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY_PATH = REPO_ROOT / "defaults" / "policy.yaml"
SCHEMA_PATH = REPO_ROOT / "schemas" / "policy.v1.json"


class PolicyError(ValueError):
    """Raised when a policy file cannot be read or fails schema validation."""


def _load_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def load_policy(policy_path: Path | None, *, fallback_to_default: bool = True) -> tuple[dict[str, Any], str]:
    """Load and validate a policy YAML file.

    If `policy_path` is None or does not exist and `fallback_to_default` is True,
    loads the built-in default policy. If a caller *provided* a file that exists
    but is invalid, raises `PolicyError` so the CLI fails safe to `risk:high`.
    """
    if policy_path is None or not policy_path.is_file():
        if not fallback_to_default:
            raise PolicyError(f"Policy file not found: {policy_path}")
        target = DEFAULT_POLICY_PATH
        source = "defaults/policy.yaml"
    else:
        target = policy_path
        source = str(policy_path)

    try:
        raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    except Exception as exc:
        raise PolicyError(f"Failed to parse policy YAML ({source}): {exc}") from exc

    if not isinstance(raw, dict):
        raise PolicyError(f"Policy must be a YAML mapping ({source}).")

    schema = _load_schema()
    try:
        jsonschema.validate(instance=raw, schema=schema)
    except jsonschema.ValidationError as exc:
        raise PolicyError(f"Policy schema validation failed ({source}): {exc.message}") from exc

    return raw, source
