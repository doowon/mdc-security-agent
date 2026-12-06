"""Periodic re-scan of images stored in the MDC registry (report Table 3, 'Periodic check').

Images that passed the pre-check can become vulnerable later, when new CVEs
are published.  The periodic scanner re-evaluates every stored image whenever
the local dataset version changes (or at a fixed interval), reports *newly*
affected images, and triggers the update/patch workflow.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..common.events import Category, ResourceRef, SecurityEvent, Severity, Source
from ..common.log import get_logger
from ..scanner.report import ALLOW, BLOCK, ImageScanner
from .buffer import EventEmitter
from .registry import RegistryClient, RegistryError

log = get_logger("controller.periodic")

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    repo TEXT, tag TEXT, digest TEXT, dataset_version TEXT, decision TEXT, cves TEXT, secrets INTEGER,
    scanned_at REAL, PRIMARY KEY (digest, dataset_version)
);
"""


@dataclass
class PeriodicResult:
    scanned: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    flagged: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class PeriodicScanner:
    def __init__(self, registry: RegistryClient, scanner: ImageScanner, emitter: EventEmitter,
                 resource: ResourceRef, repositories: list[str], state_path: str | Path = ":memory:",
                 max_tags_per_repo: int = 20) -> None:
        self.registry = registry
        self.scanner = scanner
        self.emitter = emitter
        self.resource = resource
        self.repositories = repositories
        self.max_tags = max_tags_per_repo
        self._db = sqlite3.connect(str(state_path), check_same_thread=False)
        self._db.executescript(SCHEMA)
        self.last_run: float | None = None

    def _previous(self, digest: str) -> tuple[str, set[str]] | None:
        row = self._db.execute("SELECT decision, cves FROM scans WHERE digest = ? ORDER BY scanned_at DESC LIMIT 1",
                               (digest,)).fetchone()
        return (row[0], set(json.loads(row[1]))) if row else None

    def scan_once(self) -> PeriodicResult:
        res = PeriodicResult()
        dataset_version = self.scanner.vulndb.version if self.scanner.vulndb else "0"
        for repo in self.repositories:
            try:
                tags = self.registry.list_tags(repo)[-self.max_tags:]
            except (RegistryError, Exception) as exc:  # registry outages must not stop other repos
                res.errors.append(f"{repo}: {exc}")
                continue
            for tag in tags:
                ref = f"{repo}:{tag}"
                try:
                    _m, digest, _raw = self.registry.resolve(repo, tag)
                except (RegistryError, Exception) as exc:
                    res.errors.append(f"{ref}: {exc}")
                    continue
                if self._db.execute("SELECT 1 FROM scans WHERE digest = ? AND dataset_version = ?",
                                    (digest, dataset_version)).fetchone():
                    res.skipped.append(ref)
                    continue
                try:
                    self._scan(repo, tag, digest, dataset_version, res)
                except Exception as exc:
                    res.errors.append(f"{ref}: {exc}")
        self.last_run = time.time()
        return res

    def _scan(self, repo: str, tag: str, digest: str, dataset_version: str, res: PeriodicResult) -> None:
        ref = f"{repo}:{tag}"
        with tempfile.TemporaryDirectory(prefix="mdcsec-periodic-") as tmp:
            layout, _ = self.registry.pull_to_layout(repo, tag, Path(tmp) / "layout")
            report = self.scanner.scan(layout)
        cves = sorted({v.cve_id for v in report.vulnerabilities})
        prev = self._previous(digest)
        new_cves = sorted(set(cves) - (prev[1] if prev else set()))
        decision = report.decision.action if report.decision else ALLOW
        self._db.execute("INSERT OR REPLACE INTO scans VALUES(?,?,?,?,?,?,?,?)",
                         (repo, tag, digest, dataset_version, decision, json.dumps(cves),
                          report.summary()["secrets"], time.time()))
        self._db.commit()
        res.scanned.append(ref)
        if decision != ALLOW or new_cves:
            res.flagged.append(ref)
            self.emitter.emit(SecurityEvent(
                resource=self.resource, agent_id=self.emitter.agent_id, source=Source.PERIODIC_SCAN,
                category=Category.MALICIOUS if decision == BLOCK and report.summary()["secrets"] else
                (Category.SUSPICIOUS if decision != ALLOW else Category.NORMAL),
                severity=Severity.HIGH if decision != ALLOW else Severity.MEDIUM,
                kind=f"periodic.scan.{decision}",
                subject={"image": ref, "image_digest": digest},
                detail={"new_cves": new_cves, "summary": report.summary(),
                        "reasons": report.decision.reasons if report.decision else [],
                        "action": "update-or-patch" if decision != ALLOW else "review",
                        "dataset_version": dataset_version},
            ))

    def run(self, stop: threading.Event, interval_s: float) -> None:
        while not stop.is_set():
            try:
                res = self.scan_once()
                log.info("periodic scan: %d scanned, %d skipped, %d flagged, %d errors",
                         len(res.scanned), len(res.skipped), len(res.flagged), len(res.errors))
            except Exception as exc:
                log.exception("periodic scan failed: %s", exc)
            stop.wait(interval_s)
