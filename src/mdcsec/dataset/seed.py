"""Seed dataset: Docker CVEs classified in Zeng et al. (2023).

The paper's labels are authoritative for these CVEs, so they override the
automatic tagger when the records are refreshed from NVD.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from importlib import resources
from typing import Any

from ..scanner.vulndb import AffectedRange, CveRecord, VulnDB
from .nvd import NvdClient

SEED_FILE = "zeng2023_docker_cves.json"
RANGES_FILE = "runtime_ranges.json"


def load_seed() -> dict[str, Any]:
    with resources.files("mdcsec.dataset.data").joinpath(SEED_FILE).open("r", encoding="utf-8") as fh:
        return json.load(fh)


def seed_labels() -> dict[str, tuple[str, str]]:
    labels: dict[str, tuple[str, str]] = {}
    for entry in load_seed()["entries"]:
        for cve in entry["cves"]:
            labels[cve] = (entry["attack_type"], entry["impact"])
    return labels


def load_ranges() -> dict[str, dict[str, Any]]:
    with resources.files("mdcsec.dataset.data").joinpath(RANGES_FILE).open("r", encoding="utf-8") as fh:
        return {r["id"]: r for r in json.load(fh)["records"]}


def seed_records() -> Iterator[CveRecord]:
    """Offline seed: the paper's labels, plus baseline version ranges for container-runtime CVEs."""
    ranges = load_ranges()
    labels = seed_labels()
    for cve in sorted(set(labels) | set(ranges)):
        attack, impact = labels.get(cve, (None, None))
        extra = ranges.get(cve)
        rec = CveRecord(id=cve, attack_type=attack, impact=impact, source="seed:zeng2023",
                        components=["docker"], severity="UNKNOWN")
        if extra:
            rec.description = extra["description"]
            rec.cvss = extra["cvss"]
            rec.severity = extra["severity"]
            rec.container_escape = bool(extra["container_escape"])
            rec.attack_type = rec.attack_type or extra.get("attack_type")
            rec.impact = rec.impact or extra.get("impact")
            rec.components = sorted({r["package"] for r in extra["ranges"]})
            rec.source = "seed:curated" if extra.get("curated") else "seed:zeng2023+ranges"
            rec.affected = [AffectedRange(ecosystem="*", package=r["package"], start_incl=r.get("start_incl"),
                                          end_incl=r.get("end_incl"), end_excl=r.get("end_excl"),
                                          fixed=r.get("fixed")) for r in extra["ranges"]]
        yield rec


def refresh_seed(db: VulnDB, client: NvdClient) -> dict[str, Any]:
    """Fetch every seed CVE from NVD, keep the paper's labels, store, and report unknown ids."""
    labels = seed_labels()
    found: list[str] = []
    records = []
    for rec in client.fetch_ids(labels):
        rec.attack_type, rec.impact = labels[rec.id]
        rec.source = "nvd+seed:zeng2023"
        records.append(rec)
        found.append(rec.id)
    db.upsert(records)
    missing = sorted(set(labels) - set(found))
    db.upsert(r for r in seed_records() if r.id in missing)
    return {"refreshed": len(found), "not_in_nvd": missing}
