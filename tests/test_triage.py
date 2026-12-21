"""Unit tests for dependency-triage."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dep_triage.adapters import extract_cves, extract_updates
from dep_triage.cli import main as cli_main
from dep_triage.models import DependencyUpdate, RiskLevel, VulnSignal
from dep_triage.policy import PolicyError, load_policy
from dep_triage.scorer import COMMENT_MARKER, score_pr


def _default_policy():
    policy, source = load_policy(None)
    assert source == "defaults/policy.yaml"
    return policy


def test_default_policy_valid():
    policy = _default_policy()
    assert policy["version"] == 1
    assert policy["update_levels"]["patch"] == "low"


def test_invalid_policy_fails_validation(tmp_path: Path):
    bad = tmp_path / "policy.yaml"
    bad.write_text("version: 99\nupdate_levels: {}\n", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_renovate_adapter_parses_table():
    pr = {
        "user": {"login": "renovate[bot]"},
        "title": "Update dependency lodash to v4.17.21",
        "body": (
            "| Package | Type | Update | Change |\n"
            "| --- | --- | --- | --- |\n"
            "| [lodash](https://example.com) | dependencies | patch | `4.17.20` -> `4.17.21` |\n"
            "| eslint | devDependencies | major | `8.57.0` -> `9.0.0` |\n"
        ),
        "labels": [],
    }
    bot, updates = extract_updates(pr, [])
    assert bot == "renovate"
    assert len(updates) == 2
    assert updates[0] == DependencyUpdate(
        name="lodash",
        from_version="4.17.20",
        to_version="4.17.21",
        update_type="patch",
        is_dev=False,
        is_security=False,
        source_bot="renovate",
    )
    assert updates[1].is_dev is True
    assert updates[1].update_type == "major"


def test_dependabot_adapter_parses_commit_trailer_and_body():
    pr = {
        "user": {"login": "dependabot[bot]"},
        "title": "Bump requests from 2.31.0 to 2.32.2",
        "body": "Bumps [requests](https://github.com/psf/requests) from 2.31.0 to 2.32.2. Fixes CVE-2024-35195.",
        "labels": [{"name": "security"}],
    }
    commits = [
        {
            "author": {"login": "dependabot[bot]"},
            "commit": {
                "message": (
                    "Bump requests from 2.31.0 to 2.32.2\n\n"
                    "---\n"
                    "updated-dependencies:\n"
                    "- dependency-name: requests\n"
                    "  dependency-type: direct:production\n"
                    "  update-type: version-update:semver-minor\n"
                    "...\n"
                )
            },
        }
    ]
    bot, updates = extract_updates(pr, commits)
    assert bot == "dependabot"
    assert len(updates) == 1
    assert updates[0].name == "requests"
    assert updates[0].from_version == "2.31.0"
    assert updates[0].to_version == "2.32.2"
    assert updates[0].update_type == "minor"
    assert updates[0].is_dev is False
    assert updates[0].is_security is True
    assert extract_cves(pr, commits) == {"CVE-2024-35195"}


def test_scorer_low_risk_patch_with_passing_ci():
    policy = _default_policy()
    result = score_pr(
        bot="renovate",
        policy=policy,
        policy_source="defaults/policy.yaml",
        updates=[DependencyUpdate("curlimages/curl", "8.11.1", "8.11.2", "patch", source_bot="renovate")],
        files=[{"filename": "apps/ollama/model-sync.yaml", "changes": 2}],
        commits=[{"author": {"login": "renovate[bot]"}}],
        checks=[{"name": "ci", "status": "completed", "conclusion": "success"}],
        bot_logins={"renovate[bot]"},
    )
    assert result.level == RiskLevel.LOW
    assert result.comment.startswith(COMMENT_MARKER)


def test_scorer_raises_for_kev_and_non_bot_commit():
    policy = _default_policy()
    result = score_pr(
        bot="dependabot",
        policy=policy,
        policy_source="defaults/policy.yaml",
        updates=[DependencyUpdate("foo", "1.0.0", "1.0.1", "patch", is_security=True, source_bot="dependabot")],
        files=[{"filename": "requirements.txt", "changes": 2}],
        commits=[{"author": {"login": "dependabot[bot]"}}],
        checks=[{"name": "test", "status": "completed", "conclusion": "success"}],
        bot_logins={"dependabot[bot]"},
        vuln_signals=[VulnSignal("CVE-2026-111497", in_kev=True, kev_ransomware=True, epss=0.99)],
    )
    assert result.level == RiskLevel.MEDIUM
    assert "CISA KEV" in result.comment

    non_bot = score_pr(
        bot="dependabot",
        policy=policy,
        policy_source="defaults/policy.yaml",
        updates=[DependencyUpdate("foo", "1.0.0", "1.0.1", "patch", source_bot="dependabot")],
        files=[],
        commits=[{"author": {"login": "human"}}],
        checks=[{"name": "test", "status": "completed", "conclusion": "success"}],
        bot_logins={"dependabot[bot]"},
    )
    assert non_bot.level == RiskLevel.HIGH


def test_cli_failsafe_on_invalid_policy(tmp_path: Path):
    pr = tmp_path / "pr.json"
    files = tmp_path / "files.json"
    commits = tmp_path / "commits.json"
    checks = tmp_path / "checks.json"
    policy = tmp_path / "bad.yaml"
    out = tmp_path / "out.json"

    pr.write_text(json.dumps({"user": {"login": "renovate[bot]"}, "body": ""}))
    files.write_text("[]")
    commits.write_text("[]")
    checks.write_text("[]")
    policy.write_text("not: [valid: yaml")

    rc = cli_main(
        [
            "--policy", str(policy),
            "--policy-display", ".github/dependency-triage.yaml",
            "--pr", str(pr),
            "--files", str(files),
            "--commits", str(commits),
            "--checks", str(checks),
            "--out", str(out),
        ]
    )
    assert rc == 0
    data = json.loads(out.read_text())
    assert data["level"] == "high"
    assert data["failsafe_reason"] is not None
