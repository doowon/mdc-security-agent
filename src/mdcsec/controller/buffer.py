"""Durable store-and-forward outbox and hash-chained event emitter.

The WAN link between an MDC and the central control plane can drop.  Events
are therefore written to a local SQLite outbox first and deleted only after
the upstream acknowledges them (``ack_seq``).  If the outbox exceeds its
capacity, the oldest *low-value* events are pruned first; the resulting
sequence gap is visible to the manager, so loss is never silent.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..common.events import GENESIS_HASH, HashChain, SecurityEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
    agent_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    severity TEXT,
    body TEXT NOT NULL,
    created_at REAL NOT NULL,
    attempts INTEGER DEFAULT 0,
    PRIMARY KEY (agent_id, seq)
);
CREATE TABLE IF NOT EXISTS chain_state (
    agent_id TEXT PRIMARY KEY,
    last_seq INTEGER NOT NULL,
    last_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
"""

PRUNE_ORDER = ("info", "low", "medium", "high", "critical")


class Outbox:
    def __init__(self, path: str | Path = ":memory:", max_rows: int = 200_000) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        if self.path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        self._lock = threading.RLock()
        self.max_rows = max_rows

    # -- writes ----------------------------------------------------------
    def put_many(self, events: Iterable[dict[str, Any]]) -> int:
        n = 0
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                for e in events:
                    cur = self._conn.execute(
                        "INSERT OR IGNORE INTO outbox(agent_id, seq, severity, body, created_at) VALUES(?,?,?,?,?)",
                        (e["agent_id"], int(e["seq"]), e.get("severity"), json.dumps(e), time.time()),
                    )
                    n += cur.rowcount
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            self._prune_locked()
        return n

    def put(self, event: dict[str, Any]) -> None:
        self.put_many([event])

    def ack(self, agent_id: str, upto_seq: int) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM outbox WHERE agent_id = ? AND seq <= ?", (agent_id, upto_seq))
            return cur.rowcount

    def mark_attempt(self, agent_id: str, seqs: Iterable[int]) -> None:
        with self._lock:
            self._conn.executemany("UPDATE outbox SET attempts = attempts + 1 WHERE agent_id = ? AND seq = ?",
                                   [(agent_id, s) for s in seqs])

    def _prune_locked(self) -> None:
        depth = self.depth()
        if depth <= self.max_rows:
            return
        excess = depth - self.max_rows
        for sev in PRUNE_ORDER:
            if excess <= 0:
                break
            cur = self._conn.execute(
                "DELETE FROM outbox WHERE rowid IN (SELECT rowid FROM outbox WHERE severity = ?"
                " ORDER BY created_at LIMIT ?)", (sev, excess))
            excess -= cur.rowcount
            self._bump("pruned", cur.rowcount)

    def _bump(self, name: str, by: int) -> None:
        if by:
            self._conn.execute("INSERT INTO counters(name, value) VALUES(?, ?) "
                               "ON CONFLICT(name) DO UPDATE SET value = value + excluded.value", (name, by))

    # -- reads --------------------------------------------------------------
    def agents(self) -> list[str]:
        return [r[0] for r in self._conn.execute("SELECT DISTINCT agent_id FROM outbox ORDER BY agent_id")]

    def batch(self, agent_id: str, limit: int = 200) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT body FROM outbox WHERE agent_id = ? ORDER BY seq LIMIT ?",
                                  (agent_id, limit))
        return [json.loads(r[0]) for r in rows]

    def depth(self, agent_id: str | None = None) -> int:
        if agent_id:
            return self._conn.execute("SELECT COUNT(*) FROM outbox WHERE agent_id = ?", (agent_id,)).fetchone()[0]
        return self._conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]

    def max_seq(self, agent_id: str) -> int:
        row = self._conn.execute("SELECT MAX(seq) FROM outbox WHERE agent_id = ?", (agent_id,)).fetchone()
        return int(row[0] or 0)

    def counter(self, name: str) -> int:
        row = self._conn.execute("SELECT value FROM counters WHERE name = ?", (name,)).fetchone()
        return int(row[0]) if row else 0

    # -- chain state ----------------------------------------------------------
    def load_chain(self, agent_id: str) -> HashChain:
        row = self._conn.execute("SELECT last_seq, last_hash FROM chain_state WHERE agent_id = ?",
                                 (agent_id,)).fetchone()
        return HashChain(int(row[0]), row[1]) if row else HashChain(0, GENESIS_HASH)

    def save_chain(self, agent_id: str, chain: HashChain) -> None:
        self._conn.execute("INSERT INTO chain_state(agent_id, last_seq, last_hash) VALUES(?,?,?) "
                           "ON CONFLICT(agent_id) DO UPDATE SET last_seq=excluded.last_seq, last_hash=excluded.last_hash",
                           (agent_id, chain.last_seq, chain.last_hash))

    def close(self) -> None:
        self._conn.close()


class EventEmitter:
    """Assigns the agent's hash chain to each event and writes it to the outbox atomically."""

    def __init__(self, agent_id: str, outbox: Outbox, agent_version: str = "0.0.0",
                 policy_version: str = "") -> None:
        self.agent_id = agent_id
        self.outbox = outbox
        self.agent_version = agent_version
        self.policy_version = policy_version
        self._lock = threading.Lock()
        self._chain = outbox.load_chain(agent_id)

    def emit(self, event: SecurityEvent) -> SecurityEvent:
        with self._lock:
            event.agent_id = self.agent_id
            event.agent_version = self.agent_version
            event.policy_version = event.policy_version or self.policy_version
            self._chain.append(event)
            self.outbox.put(event.to_dict())
            self.outbox.save_chain(self.agent_id, self._chain)
        return event

    @property
    def last_seq(self) -> int:
        return self._chain.last_seq
