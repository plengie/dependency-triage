"""Dependabot PR parser (YAML commit trailer + PR title/body fallback)."""

from __future__ import annotations

import re
from typing import Any

import yaml

from dep_triage.models import DependencyUpdate

from .renovate import infer_semver_type

YAML_BLOCK_RE = re.compile(r"---\s*\n(updated-dependencies:\s*\n.*?)(?:\n\.\.\.|\Z)", re.DOTALL)
BUMP_RE = re.compile(
    r"\bBumps\s+(?:\[([^\]]+)\]\([^)]+\)|(\S+))\s+from\s+`?([^\s`]+)`?\s+to\s+`?([^\s`]+)`?",
    re.IGNORECASE,
)


def _is_security_pr(pr: dict[str, Any]) -> bool:
    labels = {(lbl.get("name") or "").lower() for lbl in (pr.get("labels") or [])}
    if any("security" in lbl for lbl in labels):
        return True
    text = f"{pr.get('title') or ''}\n{pr.get('body') or ''}".lower()
    return "ghsa-" in text or "cve-" in text or "security" in labels


def _parse_commit_trailers(commits: list[dict[str, Any]], is_security: bool) -> list[DependencyUpdate]:
    updates: list[DependencyUpdate] = []
    seen: set[tuple[str, str, str]] = set()
    for commit in commits:
        msg = (commit.get("commit") or {}).get("message") or ""
        m = YAML_BLOCK_RE.search(msg)
        if not m:
            continue
        try:
            data = yaml.safe_load(m.group(1))
        except yaml.YAMLError:
            continue
        if not isinstance(data, dict):
            continue
        for item in data.get("updated-dependencies") or []:
            if not isinstance(item, dict):
                continue
            name = str(item.get("dependency-name") or "").strip()
            if not name:
                continue
            dep_type = str(item.get("dependency-type") or "").lower()
            is_dev = "development" in dep_type
            raw_update = str(item.get("update-type") or "").lower()
            update_type = "unknown"
            for kind in ("major", "minor", "patch", "digest"):
                if kind in raw_update:
                    update_type = kind
                    break
            key = (name, "", update_type)
            if key in seen:
                continue
            seen.add(key)
            updates.append(
                DependencyUpdate(
                    name=name,
                    update_type=update_type,
                    is_dev=is_dev,
                    is_security=is_security,
                    source_bot="dependabot",
                )
            )
    return updates


def _enrich_versions_from_body(text: str, updates: list[DependencyUpdate], is_security: bool) -> list[DependencyUpdate]:
    version_map: dict[str, tuple[str, str]] = {}
    parsed_fallback: list[DependencyUpdate] = []
    for m in BUMP_RE.finditer(text):
        name = (m.group(1) or m.group(2) or "").strip()
        old_v, new_v = m.group(3).strip().rstrip(".,;"), m.group(4).strip().rstrip(".,;")
        if not name:
            continue
        version_map[name.lower()] = (old_v, new_v)
        parsed_fallback.append(
            DependencyUpdate(
                name=name,
                from_version=old_v,
                to_version=new_v,
                update_type=infer_semver_type(old_v, new_v),
                is_security=is_security,
                source_bot="dependabot",
            )
        )

    if not updates:
        return parsed_fallback

    enriched: list[DependencyUpdate] = []
    for u in updates:
        if u.name.lower() in version_map:
            old_v, new_v = version_map[u.name.lower()]
            utype = u.update_type if u.update_type != "unknown" else infer_semver_type(old_v, new_v)
            enriched.append(
                DependencyUpdate(
                    name=u.name,
                    from_version=old_v,
                    to_version=new_v,
                    update_type=utype,
                    ecosystem=u.ecosystem,
                    is_dev=u.is_dev,
                    is_security=u.is_security,
                    source_bot=u.source_bot,
                )
            )
        else:
            enriched.append(u)
    return enriched


def parse_dependabot_pr(pr: dict[str, Any], commits: list[dict[str, Any]]) -> list[DependencyUpdate]:
    """Extract DependencyUpdate entries from Dependabot commits and PR text."""
    is_security = _is_security_pr(pr)
    from_commits = _parse_commit_trailers(commits, is_security)
    text = f"{pr.get('title') or ''}\n{pr.get('body') or ''}"
    return _enrich_versions_from_body(text, from_commits, is_security)
