"""CLI entry point for dependency-triage. Always emits valid JSON and fails safe to risk:high."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dep_triage.adapters import extract_cves, extract_updates
from dep_triage.intel import fetch_vuln_signals
from dep_triage.policy import PolicyError, load_policy
from dep_triage.scorer import build_failsafe, score_pr


def _read_json(path: Path, default):
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=None, help="Path to caller policy YAML (optional).")
    parser.add_argument("--policy-display", default="defaults/policy.yaml", help="Policy path shown in PR comment.")
    parser.add_argument("--pr", type=Path, required=True, help="PR JSON file.")
    parser.add_argument("--files", type=Path, required=True, help="Changed files JSON array.")
    parser.add_argument("--commits", type=Path, required=True, help="Commits JSON array.")
    parser.add_argument("--checks", type=Path, required=True, help="Check runs JSON array.")
    parser.add_argument(
        "--bot-logins",
        default="renovate[bot],dependabot[bot]",
        help="Comma-separated allowed bot author logins.",
    )
    parser.add_argument(
        "--enable-kev-epss",
        action="store_true",
        help="Enrich referenced CVEs with CISA KEV and FIRST.org EPSS scores.",
    )
    parser.add_argument("--out", type=Path, required=True, help="Output JSON path.")
    args = parser.parse_args(argv)

    bot_logins = {s.strip().lower() for s in args.bot_logins.split(",") if s.strip()}

    try:
        pr = _read_json(args.pr, {})
        files = _read_json(args.files, [])
        commits = _read_json(args.commits, [])
        checks = _read_json(args.checks, [])

        policy, source = load_policy(args.policy, fallback_to_default=True)
        display_source = args.policy_display if source != "defaults/policy.yaml" else "defaults/policy.yaml"

        bot, updates = extract_updates(pr, commits)
        signals = []
        if args.enable_kev_epss:
            cves = extract_cves(pr, commits)
            if cves:
                signals = fetch_vuln_signals(cves)

        result = score_pr(
            bot=bot,
            policy=policy,
            policy_source=display_source,
            updates=updates,
            files=files,
            commits=commits,
            checks=checks,
            bot_logins=bot_logins,
            vuln_signals=signals,
        )
    except PolicyError as exc:
        result = build_failsafe(f"invalid policy ({exc})", args.policy_display)
    except Exception as exc:
        print(f"ERROR: scorer failed: {exc}", file=sys.stderr)
        result = build_failsafe(f"scorer error ({exc})", args.policy_display)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result.to_dict(), indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
