"""Four-step secure service migration between MDCs (report 'routing security').

    PLANNED
      -> (1) GATE_VERIFIED + ENDPOINT_REGISTERED   destination passed the migration gate,
                                                   new endpoint registered (not yet routed)
      -> (2) ROUTE_UPDATED                         signed route update accepted by the registry
      -> (3) TRAFFIC_SWITCHED                      health check of the new endpoint passed
      -> (4) OLD_REVOKED -> COMPLETED              old endpoint retired, its certificate revoked

Any failure moves the migration to ROLLED_BACK.  If the route had already
been updated, the registry entry is marked ``rollback`` (so it is not served),
the new endpoint's certificate is revoked, and the previous route is kept in
``Migration.old_route`` for the operator to re-issue.  Every transition is
emitted as a security event.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from ..common.events import Category, ResourceRef, SecurityEvent, Severity, Source
from .ca import ProjectCA
from .registry import RouteRegistry, RouteUpdate, sign_route_update


class State(str, Enum):
    PLANNED = "planned"
    GATE_VERIFIED = "gate_verified"
    ENDPOINT_REGISTERED = "endpoint_registered"
    ROUTE_UPDATED = "route_updated"
    TRAFFIC_SWITCHED = "traffic_switched"
    OLD_REVOKED = "old_revoked"
    COMPLETED = "completed"
    ROLLED_BACK = "rolled_back"


@dataclass
class Migration:
    service: str
    source_mdc: str
    target_mdc: str
    new_endpoint: str
    state: State = State.PLANNED
    history: list[tuple[str, float, str]] = field(default_factory=list)
    old_route: dict[str, Any] | None = None
    new_cert_serial: int | None = None


HealthCheck = Callable[[str], bool]
EventSink = Callable[[SecurityEvent], Any]


class MigrationOrchestrator:
    def __init__(self, registry: RouteRegistry, ca: ProjectCA, resource: ResourceRef,
                 health_check: HealthCheck, emit: EventSink | None = None) -> None:
        self.registry = registry
        self.ca = ca
        self.resource = resource
        self.health_check = health_check
        self.emit = emit or (lambda ev: None)

    def _move(self, m: Migration, state: State, note: str = "", ok: bool = True) -> None:
        m.state = state
        m.history.append((state.value, time.time(), note))
        self.emit(SecurityEvent(
            resource=self.resource, agent_id="", source=Source.ROUTING,
            category=Category.NORMAL if ok else Category.SUSPICIOUS,
            severity=Severity.INFO if ok else Severity.HIGH,
            kind=f"routing.migration.{state.value}",
            subject={"service": m.service},
            detail={"source_mdc": m.source_mdc, "target_mdc": m.target_mdc, "endpoint": m.new_endpoint, "note": note},
        ))

    def run(self, m: Migration, gate_admitted: bool, cert: x509.Certificate,
            key: ec.EllipticCurvePrivateKey) -> Migration:
        # (1) gate result + endpoint registration
        if not gate_admitted:
            self._move(m, State.ROLLED_BACK, "destination migration gate rejected the service", ok=False)
            return m
        self._move(m, State.GATE_VERIFIED)
        old = self.registry.get(m.service)
        m.old_route = old.__dict__.copy() if old else None
        m.new_cert_serial = cert.serial_number
        self._move(m, State.ENDPOINT_REGISTERED, m.new_endpoint)
        # (2) signed route update
        version = (old.version if old else 0) + 1
        update = RouteUpdate(m.service, m.target_mdc, m.new_endpoint, version, time.time())
        ok, problems = self.registry.apply(sign_route_update(update, cert, key))
        if not ok:
            self._move(m, State.ROLLED_BACK, "; ".join(problems), ok=False)
            return m
        self._move(m, State.ROUTE_UPDATED, f"version {version}")
        # (3) switch traffic, verify health
        if not self.health_check(m.new_endpoint):
            self._rollback(m, version)
            return m
        self._move(m, State.TRAFFIC_SWITCHED)
        # (4) retire old endpoint: revoke its certificate so it cannot be reused (dangling endpoint)
        if old is not None and old.cert_serial != cert.serial_number:
            self.ca.revoke(old.cert_serial)
        self._move(m, State.OLD_REVOKED, f"revoked serial {old.cert_serial}" if old else "no previous endpoint")
        self._move(m, State.COMPLETED)
        return m

    def _rollback(self, m: Migration, failed_version: int) -> None:
        self.registry.mark(m.service, "rollback")
        if m.new_cert_serial is not None:
            self.ca.revoke(m.new_cert_serial)  # the half-migrated endpoint must not keep a valid identity
        self._move(m, State.ROLLED_BACK, f"new endpoint failed health check (route v{failed_version} withdrawn)",
                   ok=False)
