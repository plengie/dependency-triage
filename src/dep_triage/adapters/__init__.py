"""Bot adapters that normalize Renovate and Dependabot PRs."""

from __future__ import annotations

import re
from typing import Any

from dep_triage.models import DependencyUpdate

from .dependabot import parse_dependabot_pr
from .renovate import parse_renovate_pr

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def detect_bot(pr: dict[str, Any]) -> str:
    """Return 'renovate', 'dependabot', or 'unknown' based on PR author login."""
    login = ((pr.get("user") or {}).get("login") or "").lower()
    if "renovate" in login:
        return "renovate"
    if "dependabot" in login:
        return "dependabot"
    return "unknown"


def extract_updates(
    pr: dict[str, Any],
    commits: list[dict[str, Any]],
) -> tuple[str, list[DependencyUpdate]]:
    """Detect bot and return (bot_name, normalized updates)."""
    bot = detect_bot(pr)
    if bot == "renovate":
        return bot, parse_renovate_pr(pr)
    if bot == "dependabot":
        return bot, parse_dependabot_pr(pr, commits)
    return bot, []


def extract_cves(pr: dict[str, Any], commits: list[dict[str, Any]]) -> set[str]:
    """Collect unique CVE identifiers mentioned in PR title/body or commit messages."""
    chunks = [pr.get("title") or "", pr.get("body") or ""]
    for c in commits:
        msg = (c.get("commit") or {}).get("message") or ""
        chunks.append(msg)
    return {m.upper() for m in CVE_RE.findall("\n".join(chunks))}
