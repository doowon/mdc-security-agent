"""SQLite persistence for the central Security Manager.

Ingest enforces the per-agent hash chain:

* ``seq <= last_seq`` with the same ``event_id`` -> duplicate (idempotent retry);
* ``seq <= last_seq`` with a different event     -> rejected (replay/conflict);
* hash does not match the record                 -> rejected (modified in transit/buffer);
* ``seq == last_seq + 1`` but ``prev_hash`` wrong -> accepted, agent flagged *chain broken*;
* ``seq > last_seq + 1``                          -> accepted, gap recorded (lost records).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..common.events import GENESIS_HASH, SecurityEvent
from .models import BatchResult, EventModel, Heartbeat

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    resource TEXT,
    role TEXT DEFAULT 'node-agent',
    agent_version TEXT,
    policy_hash TEXT DEFAULT '',
    last_heartbeat REAL,
    last_seq INTEGER DEFAULT 0,
    last_hash TEXT DEFAULT '0000000000000000000000000000000000000000000000000000000000000000',
    chain_broken INTEGER DEFAULT 0,
    gap_count INTEGER DEFAULT 0,
    info TEXT DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS events (
    agent_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    ts REAL NOT NULL,
    mdc_id TEXT, cluster_id TEXT, node_id TEXT,
    source TEXT, category TEXT, severity TEXT, kind TEXT,
    body TEXT NOT NULL,
    received_at REAL NOT NULL,
    PRIMARY KEY (agent_id, seq)
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_cat ON events(category, severity);
CREATE TABLE IF NOT EXISTS chain_incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT, seq INTEGER, kind TEXT, detail TEXT, at REAL
);
CREATE TABLE IF NOT EXISTS verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    service TEXT, source_mdc TEXT, target_mdc TEXT, reporter_mdc TEXT,
    signer TEXT, signature_ok INTEGER, admitted INTEGER, problems TEXT,
    envelope TEXT, received_at REAL
);
CREATE TABLE IF NOT EXISTS policies (
    version TEXT PRIMARY KEY,
    hash TEXT NOT NULL,
    bundle BLOB NOT NULL,
    manifest TEXT NOT NULL,
    signature TEXT NOT NULL,
    created_at REAL NOT NULL,
    current INTEGER DEFAULT 0
);
"""


class ManagerStore:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._lock = threading.RLock()

    # -- agents -----------------------------------------------------------
    def _ensure_agent(self, agent_id: str) -> sqlite3.Row:
        row = self._conn.execute("SELECT * FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
        if row is None:
            self._conn.execute("INSERT INTO agents(agent_id, last_hash) VALUES(?, ?)", (agent_id, GENESIS_HASH))
            row = self._conn.execute("SELECT * FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
        return row

    def record_heartbeat(self, hb: Heartbeat) -> None:
        resource = "/".join(p for p in (hb.resource.mdc_id, hb.resource.cluster_id, hb.resource.node_id) if p)
        info = {"collectors": hb.collectors, "tunnels": [t.model_dump() for t in hb.tunnels],
                "buffer_depth": hb.buffer_depth, "last_scan_at": hb.last_scan_at}
        with self._lock, self._conn:
            self._ensure_agent(hb.agent_id)
            self._conn.execute(
                "UPDATE agents SET resource=?, role=?, agent_version=?, policy_hash=?, last_heartbeat=?, info=?"
                " WHERE agent_id=?",
                (resource, hb.role, hb.agent_version, hb.policy_hash, time.time(), json.dumps(info), hb.agent_id),
            )

    def agent(self, agent_id: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
        return _agent_dict(row) if row else None

    def agents(self) -> list[dict[str, Any]]:
        return [_agent_dict(r) for r in self._conn.execute("SELECT * FROM agents ORDER BY agent_id")]

    # -- events -------------------------------------------------------------
    def ingest(self, agent_id: str, events: Iterable[EventModel]) -> BatchResult:
        accepted = duplicates = rejected = 0
        accepted_seqs: list[int] = []
        gaps: list[tuple[int, int]] = []
        problems: list[str] = []
        now = time.time()
        with self._lock, self._conn:
            row = self._ensure_agent(agent_id)
            last_seq, last_hash = int(row["last_seq"]), row["last_hash"]
            chain_broken = bool(row["chain_broken"])
            for ev in sorted(events, key=lambda e: e.seq):
                data = ev.model_dump(mode="json")
                sev = SecurityEvent.from_dict(data)
                if ev.seq <= last_seq:
                    existing = self._conn.execute(
                        "SELECT event_id FROM events WHERE agent_id=? AND seq=?", (agent_id, ev.seq)).fetchone()
                    if existing and existing["event_id"] == ev.event_id:
                        duplicates += 1
                    else:
                        rejected += 1
                        problems.append(f"seq {ev.seq}: conflicts with an already accepted record")
                        self._incident(agent_id, ev.seq, "conflict", "different event for an accepted seq", now)
                    continue
                if not sev.verify_hash():
                    rejected += 1
                    problems.append(f"seq {ev.seq}: record hash mismatch")
                    self._incident(agent_id, ev.seq, "hash-mismatch", "record content altered", now)
                    continue
                if ev.seq > last_seq + 1:
                    gaps.append((last_seq + 1, ev.seq - 1))
                    self._incident(agent_id, ev.seq, "gap", f"missing {last_seq + 1}..{ev.seq - 1}", now)
                elif ev.prev_hash != last_hash:
                    chain_broken = True
                    problems.append(f"seq {ev.seq}: prev_hash does not link to seq {last_seq}")
                    self._incident(agent_id, ev.seq, "chain-break", "prev_hash mismatch", now)
                try:
                    self._conn.execute(
                        "INSERT INTO events(agent_id, seq, event_id, ts, mdc_id, cluster_id, node_id, source,"
                        " category, severity, kind, body, received_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (agent_id, ev.seq, ev.event_id, ev.timestamp, ev.resource.mdc_id, ev.resource.cluster_id,
                         ev.resource.node_id, ev.source.value, ev.category.value, ev.severity.value, ev.kind,
                         json.dumps(data), now),
                    )
                except sqlite3.IntegrityError:
                    rejected += 1
                    problems.append(f"seq {ev.seq}: duplicate event_id from another sequence position")
                    continue
                accepted += 1
                accepted_seqs.append(ev.seq)
                last_seq, last_hash = ev.seq, ev.hash
            self._conn.execute(
                "UPDATE agents SET last_seq=?, last_hash=?, chain_broken=?, gap_count=gap_count+? WHERE agent_id=?",
                (last_seq, last_hash, int(chain_broken), len(gaps), agent_id),
            )
        return BatchResult(accepted=accepted, duplicates=duplicates, rejected=rejected, ack_seq=last_seq,
                           gaps=gaps, accepted_seqs=accepted_seqs, chain_ok=not chain_broken,
                           problems=problems)

    def _incident(self, agent_id: str, seq: int, kind: str, detail: str, at: float) -> None:
        self._conn.execute("INSERT INTO chain_incidents(agent_id, seq, kind, detail, at) VALUES(?,?,?,?,?)",
                           (agent_id, seq, kind, detail, at))

    def incidents(self, agent_id: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT agent_id, seq, kind, detail, at FROM chain_incidents"
        args: tuple[Any, ...] = ()
        if agent_id:
            q += " WHERE agent_id = ?"
            args = (agent_id,)
        return [dict(r) for r in self._conn.execute(q + " ORDER BY id", args)]

    def query_events(self, *, agent_id: str | None = None, category: str | None = None,
                     min_severity: str | None = None, since: float | None = None, mdc_id: str | None = None,
                     limit: int = 500) -> list[dict[str, Any]]:
        clauses, args = [], []
        if agent_id:
            clauses.append("agent_id = ?")
            args.append(agent_id)
        if category:
            clauses.append("category = ?")
            args.append(category)
        if mdc_id:
            clauses.append("mdc_id = ?")
            args.append(mdc_id)
        if since is not None:
            clauses.append("ts >= ?")
            args.append(since)
        if min_severity:
            order = ["info", "low", "medium", "high", "critical"]
            allowed = order[order.index(min_severity):]
            clauses.append(f"severity IN ({','.join('?' * len(allowed))})")
            args.extend(allowed)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._conn.execute(f"SELECT body FROM events{where} ORDER BY ts DESC LIMIT ?", (*args, limit))
        return [json.loads(r["body"]) for r in rows]

    def event_counts(self, since: float | None = None) -> dict[str, int]:
        q = "SELECT category, COUNT(*) AS n FROM events"
        args: tuple[Any, ...] = ()
        if since is not None:
            q += " WHERE ts >= ?"
            args = (since,)
        return {r["category"]: r["n"] for r in self._conn.execute(q + " GROUP BY category", args)}

    # -- verifications -----------------------------------------------------
    def add_verification(self, *, service: str | None, source: str | None, target: str | None, reporter: str,
                         signer: str | None, signature_ok: bool, admitted: bool | None, problems: list[str],
                         envelope: dict[str, Any]) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO verifications(service, source_mdc, target_mdc, reporter_mdc, signer, signature_ok,"
                " admitted, problems, envelope, received_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (service, source, target, reporter, signer, int(signature_ok),
                 None if admitted is None else int(admitted), json.dumps(problems), json.dumps(envelope),
                 time.time()),
            )
            return int(cur.lastrowid)

    def verifications(self, service: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT id, service, source_mdc, target_mdc, reporter_mdc, signer, signature_ok, admitted, problems," \
            " received_at FROM verifications"
        args: tuple[Any, ...] = ()
        if service:
            q += " WHERE service = ?"
            args = (service,)
        out = []
        for r in self._conn.execute(q + " ORDER BY id DESC", args):
            d = dict(r)
            d["problems"] = json.loads(d["problems"] or "[]")
            out.append(d)
        return out

    # -- policies --------------------------------------------------------------
    def put_policy(self, version: str, bundle: bytes, manifest: dict[str, Any], signature: dict[str, Any],
                   policy_hash: str, make_current: bool = True) -> None:
        with self._lock, self._conn:
            if make_current:
                self._conn.execute("UPDATE policies SET current = 0")
            self._conn.execute(
                "INSERT INTO policies(version, hash, bundle, manifest, signature, created_at, current)"
                " VALUES(?,?,?,?,?,?,?) ON CONFLICT(version) DO UPDATE SET hash=excluded.hash,"
                " bundle=excluded.bundle, manifest=excluded.manifest, signature=excluded.signature,"
                " current=excluded.current",
                (version, policy_hash, bundle, json.dumps(manifest), json.dumps(signature), time.time(),
                 int(make_current)),
            )

    def policy(self, version: str) -> dict[str, Any] | None:
        if version == "latest":
            row = self._conn.execute("SELECT * FROM policies WHERE current = 1").fetchone()
        else:
            row = self._conn.execute("SELECT * FROM policies WHERE version = ?", (version,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["manifest"] = json.loads(d["manifest"])
        d["signature"] = json.loads(d["signature"])
        return d

    def current_policy_hash(self) -> str | None:
        row = self._conn.execute("SELECT hash FROM policies WHERE current = 1").fetchone()
        return row["hash"] if row else None


def _agent_dict(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["info"] = json.loads(d.get("info") or "{}")
    d["chain_broken"] = bool(d["chain_broken"])
    return d
