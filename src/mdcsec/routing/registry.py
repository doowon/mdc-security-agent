"""Service route registry with signed, replay-protected route updates.

A route update is a JSON payload signed (ECDSA P-256/SHA-256) with the
service's own certificate key.  The registry accepts it only if

* the certificate chains to the project CA, is valid and not revoked,
* the certificate's SPIFFE identity equals the service in the payload,
* the version is strictly greater than the stored one (replay protection),
* the endpoint is reachable only through an allowed inter-MDC path
  (the endpoint's MDC has an IPSec gateway in the topology).
"""

from __future__ import annotations

import base64
import json
import sqlite3
import threading
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ..common.events import canonical_json
from .ca import ProjectCA, service_identity, spiffe_id

SCHEMA = """
CREATE TABLE IF NOT EXISTS routes (
    service TEXT PRIMARY KEY,
    mdc TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    cert_serial TEXT NOT NULL,
    identity TEXT NOT NULL,
    version INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'active',
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS route_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, service TEXT, version INTEGER, accepted INTEGER, problems TEXT, at REAL
);
"""


@dataclass
class RouteUpdate:
    service: str
    mdc: str
    endpoint: str  # host:port reachable through the MDC gateway
    version: int
    issued_at: float

    def payload(self) -> dict[str, Any]:
        return asdict(self)


def sign_route_update(update: RouteUpdate, cert: x509.Certificate, key: ec.EllipticCurvePrivateKey) -> dict[str, Any]:
    sig = key.sign(canonical_json(update.payload()), ec.ECDSA(hashes.SHA256()))
    return {"payload": update.payload(), "cert": cert.public_bytes(serialization.Encoding.PEM).decode(),
            "signature": base64.b64encode(sig).decode()}


@dataclass
class Route:
    service: str
    mdc: str
    endpoint: str
    cert_serial: int
    identity: str
    version: int
    state: str
    updated_at: float


class RouteRegistry:
    def __init__(self, ca: ProjectCA, allowed_mdcs: Iterable[str], path: str | Path = ":memory:",
                 max_clock_skew_s: float = 300.0) -> None:
        self.ca = ca
        self.allowed_mdcs = set(allowed_mdcs)
        self.max_skew = max_clock_skew_s
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.executescript(SCHEMA)
        self._lock = threading.Lock()

    def get(self, service: str) -> Route | None:
        row = self._db.execute("SELECT service, mdc, endpoint, cert_serial, identity, version, state, updated_at"
                               " FROM routes WHERE service = ?", (service,)).fetchone()
        if not row:
            return None
        return Route(row[0], row[1], row[2], int(row[3]), row[4], row[5], row[6], row[7])

    def routes(self) -> list[Route]:
        return [r for r in (self.get(s) for (s,) in self._db.execute("SELECT service FROM routes")) if r]

    def verify(self, signed: dict[str, Any], now: float | None = None) -> tuple[RouteUpdate | None, x509.Certificate | None, list[str]]:
        problems: list[str] = []
        try:
            update = RouteUpdate(**signed["payload"])
            cert = x509.load_pem_x509_certificate(signed["cert"].encode())
            sig = base64.b64decode(signed["signature"])
        except (KeyError, TypeError, ValueError) as exc:
            return None, None, [f"malformed route update: {exc}"]
        problems += self.ca.verify(cert)
        identity = service_identity(cert)
        if identity != spiffe_id(self.ca.trust_domain, update.mdc, update.service):
            problems.append(f"certificate identity {identity} does not match {update.service}@{update.mdc}")
        pub = cert.public_key()
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            problems.append("service key must be ECDSA")
        else:
            try:
                pub.verify(sig, canonical_json(update.payload()), ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                problems.append("route update signature invalid")
        now = time.time() if now is None else now
        if abs(now - update.issued_at) > self.max_skew:
            problems.append("route update timestamp outside allowed clock skew")
        if update.mdc not in self.allowed_mdcs:
            problems.append(f"{update.mdc} is not an MDC with an IPSec gateway in the topology")
        current = self.get(update.service)
        if current and update.version <= current.version:
            problems.append(f"stale or replayed version {update.version} (current {current.version})")
        return update, cert, problems

    def apply(self, signed: dict[str, Any], now: float | None = None) -> tuple[bool, list[str]]:
        with self._lock:
            update, cert, problems = self.verify(signed, now)
            if update is not None:
                self._db.execute("INSERT INTO route_log(service, version, accepted, problems, at) VALUES(?,?,?,?,?)",
                                 (update.service, update.version, int(not problems), json.dumps(problems), time.time()))
            if problems or update is None or cert is None:
                self._db.commit()
                return False, problems
            self._db.execute(
                "INSERT INTO routes(service, mdc, endpoint, cert_serial, identity, version, state, updated_at)"
                " VALUES(?,?,?,?,?,?,'active',?) ON CONFLICT(service) DO UPDATE SET mdc=excluded.mdc,"
                " endpoint=excluded.endpoint, cert_serial=excluded.cert_serial, identity=excluded.identity,"
                " version=excluded.version, state='active', updated_at=excluded.updated_at",
                (update.service, update.mdc, update.endpoint, str(cert.serial_number), service_identity(cert),
                 update.version, time.time()))
            self._db.commit()
            return True, []

    def mark(self, service: str, state: str) -> None:
        with self._lock:
            self._db.execute("UPDATE routes SET state = ?, updated_at = ? WHERE service = ?", (state, time.time(), service))
            self._db.commit()

    def history(self, service: str) -> list[dict[str, Any]]:
        rows = self._db.execute("SELECT version, accepted, problems, at FROM route_log WHERE service = ? ORDER BY id",
                                (service,))
        return [{"version": v, "accepted": bool(a), "problems": json.loads(p), "at": t} for v, a, p, t in rows]
