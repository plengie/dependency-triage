"""Renovate PR parser."""

from __future__ import annotations

import re
from typing import Any

from dep_triage.models import DependencyUpdate

LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
CHANGE_RE = re.compile(r"`?([^`\s]+)`?\s*(?:->|→)\s*`?([^`\s]+)`?")
SEMVER_RE = re.compile(r"^[v^~=<>\s]*(\d+)(?:\.(\d+))?(?:\.(\d+))?")
UPDATE_WORDS = {"patch", "minor", "major", "digest", "pin", "pinDigest", "lockFileMaintenance"}


def _clean_cell(cell: str) -> str:
    text = cell.strip()
    m = LINK_RE.search(text)
    if m:
        text = m.group(1).strip()
    return text.strip("`").strip()


def _normalize_update_type(raw: str, old_v: str, new_v: str) -> str:
    low = raw.lower()
    for kind in ("major", "minor", "patch", "digest"):
        if kind in low:
            return kind
    return infer_semver_type(old_v, new_v)


def infer_semver_type(old_v: str, new_v: str) -> str:
    if old_v.startswith("sha256:") or new_v.startswith("sha256:"):
        return "digest"
    m_old = SEMVER_RE.match(old_v)
    m_new = SEMVER_RE.match(new_v)
    if not m_old or not m_new:
        return "unknown"
    a = tuple(int(x or 0) for x in m_old.groups())
    b = tuple(int(x or 0) for x in m_new.groups())
    if a[0] != b[0]:
        return "major"
    if a[1] != b[1]:
        return "minor"
    if a[2] != b[2]:
        return "patch"
    return "unknown"


def _is_security_pr(pr: dict[str, Any]) -> bool:
    labels = {(lbl.get("name") or "").lower() for lbl in (pr.get("labels") or [])}
    if any("security" in lbl or "cve" in lbl or "vuln" in lbl for lbl in labels):
        return True
    body = (pr.get("body") or "").lower()
    return "security" in (pr.get("title") or "").lower() or "osv" in body or "cve-" in body


def parse_renovate_pr(pr: dict[str, Any]) -> list[DependencyUpdate]:
    """Extract DependencyUpdate entries from Renovate's markdown PR table."""
    body = pr.get("body") or ""
    is_security = _is_security_pr(pr)
    updates: list[DependencyUpdate] = []

    headers: list[str] | None = None
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not (line.startswith("|") and line.endswith("|")):
            headers = None
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if all(set(c) <= {"-", ":", " "} and c for c in cells):
            continue
        if headers is None:
            lowered = [c.lower() for c in cells]
            if any("package" in c for c in lowered) and any("change" in c for c in lowered):
                headers = lowered
            continue

        row = {headers[i]: cells[i] for i in range(min(len(headers), len(cells)))}
        pkg = _clean_cell(row.get("package", ""))
        if not pkg:
            continue

        change_raw = _clean_cell(row.get("change", ""))
        old_v, new_v = "", ""
        cm = CHANGE_RE.search(change_raw)
        if cm:
            old_v, new_v = cm.group(1), cm.group(2)

        type_raw = _clean_cell(row.get("type", "")).lower()
        is_dev = "dev" in type_raw
        update_raw = _clean_cell(row.get("update", ""))
        update_type = _normalize_update_type(update_raw, old_v, new_v)

        updates.append(
            DependencyUpdate(
                name=pkg,
                from_version=old_v,
                to_version=new_v,
                update_type=update_type,
                is_dev=is_dev,
                is_security=is_security,
                source_bot="renovate",
            )
        )

    return updates
