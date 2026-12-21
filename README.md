# dependency-triage

Reusable, fail-safe GitHub Actions workflow to triage **Renovate** and **Dependabot** pull requests across any org.

- **Shadow mode by default:** posts one idempotent PR comment and sets one `risk:low` / `risk:medium` / `risk:high` label. Never approves or merges.
- **Bot-agnostic core:** adapters normalize Renovate tables and Dependabot commit trailers / PR text into a single `DependencyUpdate` model.
- **Tamper-resistant & fail-safe:** caller policies are always read from the repository's **default branch**; missing policy falls back to `defaults/policy.yaml`, while invalid policies or scorer crashes evaluate to `risk:high`.
- **Optional security intel:** enriches CVE-linked PRs with **CISA KEV** and **FIRST.org EPSS** scores (public, no-auth, soft-fail).

## Caller usage

```yaml
name: Dependency Triage

on:
  pull_request:
    types: [opened, synchronize, reopened, labeled]

jobs:
  triage:
    uses: plengie/dependency-triage/.github/workflows/reusable-triage.yml@v1
    with:
      enable-kev-epss: true
    secrets:
      discord-webhook: ${{ secrets.DISCORD_SECURITY_ALERTS_WEBHOOK }} # optional
```

To customize rules, add `.github/dependency-triage.yaml` on your repo's default branch conforming to [`schemas/policy.v1.json`](schemas/policy.v1.json) (see [`defaults/policy.yaml`](defaults/policy.yaml)).

## Development

```bash
python3 -m pip install -e ".[dev]"
pytest -v
```

> Note: currently private while iterating; flip to public and tag `v1` before calling from external orgs without tokens.
