"""Local vulnerability dataset (SQLite).

The dataset complements public scanner databases ("blind-spot cover"):
every CVE row carries container-specific tags produced by
:mod:`mdcsec.dataset.tagger` -- attack type, impact, affected container
component and a ``container_escape`` flag -- so that findings can be
prioritised by their impact inside an MDC (e.g. host escape) rather than by
CVSS score alone.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .sbom import Component
from .versions import in_range

SCHEMA = """
CREATE TABLE IF NOT EXISTS cve (
    id TEXT PRIMARY KEY,
    published TEXT,
    modified TEXT,
    description TEXT,
    cvss REAL,
    severity TEXT,
    cwes TEXT DEFAULT '[]',
    attack_type TEXT,
    impact TEXT,
    components TEXT DEFAULT '[]',
    container_escape INTEGER DEFAULT 0,
    source TEXT DEFAULT 'nvd',
    updated_at REAL
);
CREATE TABLE IF NOT EXISTS affected (
    cve_id TEXT NOT NULL REFERENCES cve(id) ON DELETE CASCADE,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version_exact TEXT,
    start_incl TEXT, start_excl TEXT, end_incl TEXT, end_excl TEXT,
    fixed TEXT
);
CREATE INDEX IF NOT EXISTS affected_pkg ON affected(package);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""

SEVERITY_ORDER = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class AffectedRange:
    ecosystem: str
    package: str
    version_exact: str | None = None
    start_incl: str | None = None
    start_excl: str | None = None
    end_incl: str | None = None
    end_excl: str | None = None
    fixed: str | None = None

    def matches(self, component: Component) -> bool:
        if component.name.lower() != self.package.lower():
            return False
        if self.ecosystem not in ("*", component.ecosystem):
            return False
        eco = "deb" if component.ecosystem == "deb" else "generic"
        if self.version_exact:
            return in_range(component.version, eco, exact=self.version_exact)
        return in_range(component.version, eco, start_incl=self.start_incl, start_excl=self.start_excl,
                        end_incl=self.end_incl, end_excl=self.end_excl)


@dataclass
class CveRecord:
    id: str
    description: str = ""
    published: str | None = None
    modified: str | None = None
    cvss: float | None = None
    severity: str = "UNKNOWN"
    cwes: list[str] = field(default_factory=list)
    attack_type: str | None = None
    impact: str | None = None
    components: list[str] = field(default_factory=list)
    container_escape: bool = False
    source: str = "nvd"
    affected: list[AffectedRange] = field(default_factory=list)


@dataclass
class VulnMatch:
    cve_id: str
    package: str
    installed: str
    ecosystem: str
    severity: str
    cvss: float | None
    attack_type: str | None
    impact: str | None
    container_escape: bool
    fixed: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class VulnDB:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(SCHEMA)
        self._lock = threading.Lock()

    def close(self) -> None:
        self._conn.close()

    # -- writes -----------------------------------------------------------
    def upsert(self, records: Iterable[CveRecord]) -> int:
        n = 0
        with self._lock, self._conn:
            for r in records:
                self._conn.execute(
                    """INSERT INTO cve(id, published, modified, description, cvss, severity, cwes, attack_type,
                                       impact, components, container_escape, source, updated_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(id) DO UPDATE SET published=excluded.published, modified=excluded.modified,
                         description=excluded.description, cvss=excluded.cvss, severity=excluded.severity,
                         cwes=excluded.cwes, attack_type=COALESCE(excluded.attack_type, cve.attack_type),
                         impact=COALESCE(excluded.impact, cve.impact), components=excluded.components,
                         container_escape=MAX(excluded.container_escape, cve.container_escape),
                         source=excluded.source, updated_at=excluded.updated_at""",
                    (r.id, r.published, r.modified, r.description, r.cvss, r.severity.upper(),
                     json.dumps(r.cwes), r.attack_type, r.impact, json.dumps(r.components),
                     int(r.container_escape), r.source, time.time()),
                )
                if r.affected:
                    self._conn.execute("DELETE FROM affected WHERE cve_id = ?", (r.id,))
                    self._conn.executemany(
                        """INSERT INTO affected(cve_id, ecosystem, package, version_exact, start_incl, start_excl,
                                                end_incl, end_excl, fixed) VALUES(?,?,?,?,?,?,?,?,?)""",
                        [(r.id, a.ecosystem, a.package.lower(), a.version_exact, a.start_incl, a.start_excl,
                          a.end_incl, a.end_excl, a.fixed) for a in r.affected],
                    )
                n += 1
            self._set_meta("dataset_version", str(int(time.time())))
        return n

    def _set_meta(self, key: str, value: str) -> None:
        self._conn.execute("INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                           (key, value))

    def set_meta(self, key: str, value: str) -> None:
        with self._lock, self._conn:
            self._set_meta(key, value)

    # -- reads --------------------------------------------------------------
    def get_meta(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    @property
    def version(self) -> str:
        return self.get_meta("dataset_version") or "0"

    def get(self, cve_id: str) -> CveRecord | None:
        row = self._conn.execute(
            "SELECT id, description, published, modified, cvss, severity, cwes, attack_type, impact, components,"
            " container_escape, source FROM cve WHERE id = ?", (cve_id,)).fetchone()
        if not row:
            return None
        rec = CveRecord(id=row[0], description=row[1] or "", published=row[2], modified=row[3], cvss=row[4],
                        severity=row[5] or "UNKNOWN", cwes=json.loads(row[6] or "[]"), attack_type=row[7],
                        impact=row[8], components=json.loads(row[9] or "[]"), container_escape=bool(row[10]),
                        source=row[11])
        rec.affected = [AffectedRange(*a) for a in self._conn.execute(
            "SELECT ecosystem, package, version_exact, start_incl, start_excl, end_incl, end_excl, fixed"
            " FROM affected WHERE cve_id = ?", (cve_id,))]
        return rec

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0]

    def stats(self) -> dict[str, Any]:
        by_attack = dict(self._conn.execute(
            "SELECT COALESCE(attack_type, 'unclassified'), COUNT(*) FROM cve GROUP BY 1").fetchall())
        by_sev = dict(self._conn.execute("SELECT severity, COUNT(*) FROM cve GROUP BY 1").fetchall())
        escapes = self._conn.execute("SELECT COUNT(*) FROM cve WHERE container_escape = 1").fetchone()[0]
        return {"cves": self.count(), "by_attack_type": by_attack, "by_severity": by_sev,
                "container_escape": escapes, "dataset_version": self.version}

    def match(self, components: Sequence[Component]) -> list[VulnMatch]:
        by_name: dict[str, list[Component]] = {}
        for c in components:
            by_name.setdefault(c.name.lower(), []).append(c)
        if not by_name:
            return []
        matches: list[VulnMatch] = []
        names = list(by_name)
        for i in range(0, len(names), 500):
            chunk = names[i:i + 500]
            q = ("SELECT a.ecosystem, a.package, a.version_exact, a.start_incl, a.start_excl, a.end_incl,"
                 " a.end_excl, a.fixed, c.id, c.severity, c.cvss, c.attack_type, c.impact, c.container_escape"
                 f" FROM affected a JOIN cve c ON c.id = a.cve_id WHERE a.package IN ({','.join('?' * len(chunk))})")
            for row in self._conn.execute(q, chunk):
                rng = AffectedRange(*row[:8])
                for comp in by_name.get(rng.package, []):
                    if rng.matches(comp):
                        matches.append(VulnMatch(
                            cve_id=row[8], package=comp.name, installed=comp.version, ecosystem=comp.ecosystem,
                            severity=row[9] or "UNKNOWN", cvss=row[10], attack_type=row[11], impact=row[12],
                            container_escape=bool(row[13]), fixed=rng.fixed))
        uniq = {(m.cve_id, m.package, m.installed): m for m in matches}
        return sorted(uniq.values(), key=lambda m: (-SEVERITY_ORDER.get(m.severity, 0), -(m.cvss or 0), m.cve_id))
