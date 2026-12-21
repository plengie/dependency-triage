"""Deterministic, bot-agnostic risk scorer and PR comment renderer."""

from __future__ import annotations

import re
from typing import Any

from dep_triage.models import DependencyUpdate, Reason, RiskLevel, TriageResult, VulnSignal

COMMENT_MARKER = "<!-- dependency-triage -->"
FAILING_CONCLUSIONS = {"failure", "timed_out", "startup_failure", "action_required"}


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def _matches_any(path: str, patterns: list[str]) -> bool:
    return any(_glob_to_regex(p).match(path) for p in patterns)


def _is_pre_1_0_minor(u: DependencyUpdate) -> bool:
    if u.update_type != "minor":
        return False
    return u.from_version.lstrip("v^~").startswith("0.") or u.to_version.lstrip("v^~").startswith("0.")


def _level(value: str | None, fallback: RiskLevel) -> RiskLevel:
    if not value:
        return fallback
    return RiskLevel(value)


def score_pr(
    *,
    bot: str,
    policy: dict[str, Any],
    policy_source: str,
    updates: list[DependencyUpdate],
    files: list[dict[str, Any]],
    commits: list[dict[str, Any]],
    checks: list[dict[str, Any]],
    bot_logins: set[str],
    vuln_signals: list[VulnSignal] | None = None,
) -> TriageResult:
    """Evaluate all policy rules and produce a TriageResult."""
    vuln_signals = vuln_signals or []
    reasons: list[Reason] = []
    update_levels = policy.get("update_levels") or {}
    critical = {p.lower() for p in (policy.get("critical_packages") or [])}
    dev_discount = int(policy.get("dev_discount", 1))
    ci_cfg = policy.get("ci") or {}
    guards = policy.get("guards") or {}
    sec_cfg = policy.get("security") or {}

    overall = RiskLevel.LOW

    # 1. Dependency update levels
    if not updates:
        lvl = _level(update_levels.get("unknown"), RiskLevel.MEDIUM)
        overall = overall.max_with(lvl)
        reasons.append(Reason("updates", lvl, "Could not parse any dependency updates from PR."))
    else:
        for u in updates:
            if u.name.lower() in critical:
                overall = RiskLevel.HIGH
                reasons.append(Reason("critical_package", RiskLevel.HIGH, f"`{u.name}` is listed as a critical package."))
                continue
            if _is_pre_1_0_minor(u):
                lvl = _level(update_levels.get("pre_1_0_minor"), RiskLevel.HIGH)
                desc = f"`{u.name}` pre-1.0 minor bump ({u.from_version} → {u.to_version})"
            else:
                lvl = _level(update_levels.get(u.update_type), _level(update_levels.get("unknown"), RiskLevel.MEDIUM))
                change = f" ({u.from_version} → {u.to_version})" if (u.from_version and u.to_version) else ""
                desc = f"`{u.name}` {u.update_type} update{change}"
            if u.is_dev and dev_discount > 0:
                lvl = lvl.lower_by(dev_discount)
                desc += " [dev-only discount]"
            overall = overall.max_with(lvl)
            reasons.append(Reason("update_type", lvl, desc))

    # 2. Non-bot commits check
    non_bot_authors = sorted(
        {
            ((c.get("author") or {}).get("login") or "unknown")
            for c in commits
            if ((c.get("author") or {}).get("login") or "").lower() not in bot_logins
        }
    )
    if non_bot_authors:
        lvl = _level(ci_cfg.get("non_bot_commit_level"), RiskLevel.HIGH)
        overall = overall.max_with(lvl)
        reasons.append(
            Reason("non_bot_commits", lvl, f"Contains commits from non-bot author(s): {', '.join(non_bot_authors)}.")
        )

    # 3. CI check status
    completed = [c for c in checks if c.get("status") == "completed"]
    failing = [
        c.get("name", "check")
        for c in completed
        if (c.get("conclusion") or "").lower() in FAILING_CONCLUSIONS
    ]
    if failing:
        min_lvl = _level(ci_cfg.get("failing_min_level"), RiskLevel.MEDIUM)
        raised = overall.raise_by(int(ci_cfg.get("failing_raise_by", 1))).max_with(min_lvl)
        overall = overall.max_with(raised)
        reasons.append(Reason("ci_failing", raised, f"Failing check(s): {', '.join(sorted(set(failing)))}."))
    elif not completed:
        raise_by = int(ci_cfg.get("no_checks_raise_by", 1))
        if raise_by > 0:
            raised = overall.raise_by(raise_by)
            overall = overall.max_with(raised)
            reasons.append(Reason("no_checks", raised, "No completed CI checks yet."))

    # 4. Sensitive paths & diff size guards
    sensitive_patterns = guards.get("sensitive_paths") or []
    ignore_patterns = guards.get("ignore_diff_paths") or []
    sensitive_hits = [
        f["filename"]
        for f in files
        if f.get("filename") and _matches_any(f["filename"], sensitive_patterns)
    ]
    if sensitive_hits:
        lvl = _level(guards.get("sensitive_path_level"), RiskLevel.MEDIUM)
        overall = overall.max_with(lvl)
        sample = ", ".join(f"`{p}`" for p in sorted(sensitive_hits)[:5])
        reasons.append(Reason("sensitive_path", lvl, f"Touches sensitive path(s): {sample}."))

    counted_lines = sum(
        int(f.get("changes", 0))
        for f in files
        if not (f.get("filename") and _matches_any(f["filename"], ignore_patterns))
    )
    high_lines = guards.get("high_diff_lines")
    med_lines = guards.get("medium_diff_lines")
    if high_lines and counted_lines > int(high_lines):
        overall = RiskLevel.HIGH
        reasons.append(Reason("diff_size", RiskLevel.HIGH, f"Non-lockfile diff is {counted_lines} lines (>{high_lines})."))
    elif med_lines and counted_lines > int(med_lines):
        overall = overall.max_with(RiskLevel.MEDIUM)
        reasons.append(Reason("diff_size", RiskLevel.MEDIUM, f"Non-lockfile diff is {counted_lines} lines (>{med_lines})."))

    # 5. Optional KEV / EPSS enrichment signals
    epss_threshold = float(sec_cfg.get("epss_high_threshold", 0.1))
    kev_lvl = _level(sec_cfg.get("kev_level"), RiskLevel.MEDIUM)
    epss_lvl = _level(sec_cfg.get("high_epss_level"), RiskLevel.MEDIUM)
    for sig in vuln_signals:
        if sig.in_kev:
            rw = " (ransomware)" if sig.kev_ransomware else ""
            overall = overall.max_with(kev_lvl)
            reasons.append(Reason("cisa_kev", kev_lvl, f"**{sig.cve_id}** is in CISA KEV{rw} — prioritize review."))
        elif sig.epss is not None and sig.epss >= epss_threshold:
            overall = overall.max_with(epss_lvl)
            reasons.append(
                Reason("high_epss", epss_lvl, f"**{sig.cve_id}** has EPSS {sig.epss * 100:.1f}% (≥{epss_threshold * 100:.0f}%).")
            )

    result = TriageResult(
        level=overall,
        bot=bot,
        policy_source=policy_source,
        updates=updates,
        reasons=reasons,
        vuln_signals=vuln_signals,
    )
    result.comment = render_comment(result)
    return result


def build_failsafe(reason: str, policy_source: str, bot: str = "unknown") -> TriageResult:
    result = TriageResult(
        level=RiskLevel.HIGH,
        bot=bot,
        policy_source=policy_source,
        failsafe_reason=reason,
        reasons=[Reason("failsafe", RiskLevel.HIGH, reason)],
    )
    result.comment = render_comment(result)
    return result


def render_comment(result: TriageResult) -> str:
    lines = [
        COMMENT_MARKER,
        f"### Dependency triage: `risk:{result.level.value}`",
        "",
    ]
    if result.failsafe_reason:
        lines.append(f"**Fail-safe:** rated `risk:high` because {result.failsafe_reason}.")
        lines.append("")

    if result.reasons:
        lines.append("| Rule | Level | Detail |")
        lines.append("| --- | --- | --- |")
        for r in result.reasons:
            lines.append(f"| `{r.rule}` | `{r.level.value}` | {r.detail} |")
        lines.append("")

    if result.vuln_signals:
        lines.append("#### Security intel (CISA KEV / EPSS)")
        lines.append("")
        lines.append("| CVE | CISA KEV | EPSS |")
        lines.append("| --- | --- | --- |")
        for s in result.vuln_signals:
            kev = "YES (ransomware)" if s.kev_ransomware else ("YES" if s.in_kev else "no")
            epss = f"{s.epss * 100:.1f}%" if s.epss is not None else "—"
            lines.append(f"| {s.cve_id} | {kev} | {epss} |")
        lines.append("")

    lines.append(f"_Source: `{result.bot}` · Policy: `{result.policy_source}` · Shadow mode (advisory only — does not approve or merge)._")
    return "\n".join(lines)
