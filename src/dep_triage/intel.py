"""Optional CISA KEV and FIRST.org EPSS enrichment (public, no-auth, soft-fail)."""

from __future__ import annotations

import json
import sys
import urllib.request
from typing import Any

from dep_triage.models import VulnSignal

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
USER_AGENT = "plengie-dependency-triage/0.1"


def _fetch_json(url: str, timeout: int = 20) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_vuln_signals(cve_ids: set[str]) -> list[VulnSignal]:
    """Look up CISA KEV membership and EPSS scores for the given CVE IDs.

    Never raises: if either external feed is unavailable, logs a warning and
    returns whatever partial data was collected.
    """
    sorted_ids = sorted(cid.upper() for cid in cve_ids if cid.upper().startswith("CVE-"))
    if not sorted_ids:
        return []

    kev_map: dict[str, bool] = {}
    try:
        kev_data = _fetch_json(CISA_KEV_URL)
        for item in kev_data.get("vulnerabilities") or []:
            cid = (item.get("cveID") or "").strip().upper()
            if cid:
                kev_map[cid] = (item.get("knownRansomwareCampaignUse") or "").lower() == "known"
    except Exception as exc:
        print(f"WARNING: CISA KEV lookup failed: {exc}", file=sys.stderr)

    epss_map: dict[str, tuple[float, float]] = {}
    for i in range(0, len(sorted_ids), 100):
        batch = sorted_ids[i : i + 100]
        try:
            data = _fetch_json(f"{EPSS_API_URL}?cve={','.join(batch)}")
            for item in data.get("data") or []:
                cid = (item.get("cve") or "").strip().upper()
                if cid:
                    epss_map[cid] = (
                        float(item.get("epss", 0.0)),
                        float(item.get("percentile", 0.0)),
                    )
        except Exception as exc:
            print(f"WARNING: EPSS lookup failed for batch {i // 100 + 1}: {exc}", file=sys.stderr)

    signals: list[VulnSignal] = []
    for cid in sorted_ids:
        in_kev = cid in kev_map
        epss_pair = epss_map.get(cid)
        signals.append(
            VulnSignal(
                cve_id=cid,
                in_kev=in_kev,
                kev_ransomware=kev_map.get(cid, False),
                epss=epss_pair[0] if epss_pair else None,
                epss_percentile=epss_pair[1] if epss_pair else None,
            )
        )
    return signals
