from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx

from mdcsec.dataset.nvd import NvdClient, parse_cve_item
from mdcsec.dataset.seed import load_ranges, refresh_seed, seed_labels, seed_records
from mdcsec.dataset.tagger import IMPACTS, Tagger
from mdcsec.scanner import VulnDB

NVD_ITEM = {
    "id": "CVE-2024-21626",
    "published": "2024-01-31T22:15:53.780",
    "lastModified": "2024-02-09T20:15:08.000",
    "descriptions": [{"lang": "es", "value": "runc ..."},
                     {"lang": "en", "value": "runc is a CLI tool for spawning and running containers. An internal "
                                             "file descriptor leak allows a container process to access the host "
                                             "filesystem and escape the container."}],
    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 8.6, "baseSeverity": "HIGH"}}]},
    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-403"}, {"lang": "en", "value": "CWE-668"}]}],
    "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:linuxfoundation:runc:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "1.0.0", "versionEndExcluding": "1.1.12"},
        {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
    ]}]}],
}


def test_tagger_cwe_first_then_keywords():
    t = Tagger()
    r = t.tag("whatever", cwes=["CWE-400"])
    assert (r.attack_type, r.impact) == ("denial_of_service", "resource_exhaustion")
    r = t.tag("A crafted image allows an attacker to execute arbitrary code in dockerd")
    assert r.impact == "code_execution" and r.attack_type == "privilege_escalation" and "docker" in r.components
    r = t.tag("Symlink race in runc lets a container overwrite the host runc binary")
    assert r.container_escape and r.impact == "file_system_tampering" and r.components == ["runc"]
    assert t.tag("Typo in documentation").attack_type is None


def test_parse_nvd_item():
    rec = parse_cve_item(NVD_ITEM)
    assert rec.id == "CVE-2024-21626" and rec.cvss == 8.6 and rec.severity == "HIGH"
    assert rec.description.startswith("runc is a CLI tool")
    assert rec.cwes == ["CWE-403", "CWE-668"]
    assert rec.container_escape and "runc" in rec.components
    assert len(rec.affected) == 1
    rng = rec.affected[0]
    assert (rng.package, rng.start_incl, rng.end_excl, rng.fixed) == ("runc", "1.0.0", "1.1.12", "1.1.12")
    assert rec.impact in IMPACTS


def _mock_nvd(pages: dict[str, dict]) -> tuple[NvdClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if len(seen) == 1 and "429" in pages:
            return httpx.Response(429)
        cve_id = request.url.params.get("cveId")
        if cve_id:
            body = pages.get(cve_id, {"totalResults": 0, "vulnerabilities": []})
            return httpx.Response(200, json=body)
        start = int(request.url.params.get("startIndex", 0))
        return httpx.Response(200, json=pages[f"page{start}"])

    client = NvdClient(api_key="k", client=httpx.Client(transport=httpx.MockTransport(handler)),
                       base_url="https://nvd.test/rest", sleep=lambda s: None)
    return client, seen


def test_nvd_client_paging_windows_and_backoff():
    item2 = json.loads(json.dumps(NVD_ITEM))
    item2["id"] = "CVE-2024-0002"
    pages = {
        "429": {},
        "page0": {"totalResults": 2, "resultsPerPage": 1, "vulnerabilities": [{"cve": NVD_ITEM}]},
        "page1": {"totalResults": 2, "resultsPerPage": 1, "vulnerabilities": [{"cve": item2}]},
    }
    client, seen = _mock_nvd(pages)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    recs = list(client.fetch_window(now - timedelta(days=1), now))
    assert [r.id for r in recs] == ["CVE-2024-21626", "CVE-2024-0002"]
    assert seen[0].headers.get("apiKey") == "k"
    assert len(seen) == 3  # one 429 retry + two pages
    assert seen[-1].url.params["lastModStartDate"].startswith("2025-12-31")


def test_seed_labels_and_offline_ranges(tmp_path):
    labels = seed_labels()
    assert labels["CVE-2019-5736"] == ("privilege_escalation", "code_execution")
    assert len(labels) == 23
    assert {"CVE-2024-21626", "CVE-2021-30465"} <= set(load_ranges())
    db = VulnDB(tmp_path / "v.db")
    assert db.upsert(seed_records()) == 24  # 23 paper CVEs + 1 curated runtime CVE
    assert db.get("CVE-2021-30465").container_escape
    assert db.stats()["container_escape"] >= 4


def test_refresh_seed_keeps_paper_labels(tmp_path):
    item = json.loads(json.dumps(NVD_ITEM))
    item["id"] = "CVE-2019-5736"
    client, _ = _mock_nvd({"CVE-2019-5736": {"totalResults": 1, "vulnerabilities": [{"cve": item}]}})
    db = VulnDB(tmp_path / "v.db")
    out = refresh_seed(db, client)
    assert out["refreshed"] == 1 and "CVE-2021-19921" in out["not_in_nvd"]
    rec = db.get("CVE-2019-5736")
    assert (rec.attack_type, rec.impact) == ("privilege_escalation", "code_execution")
    assert rec.cvss == 8.6
