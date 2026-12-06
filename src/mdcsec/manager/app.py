"""Central Security Manager HTTP API (report Table 6).

=================================  ======  ==========================================
Endpoint                           Method  Purpose
=================================  ======  ==========================================
/v1/agents/{agent_id}/heartbeat    POST    agent/controller status report
/v1/events:batch                   POST    hash-chained event batch (gzip allowed)
/v1/agents/{agent_id}/status       GET     health of one agent
/v1/agents                         GET     health of all agents
/v1/events                         GET     query stored events
/v1/incidents                      GET     hash-chain incidents (gaps, breaks, conflicts)
/v1/verifications                  POST    register a migration attestation check
/v1/verifications                  GET     list attestation checks
/v1/policies                       POST    upload a signed policy bundle (admin)
/v1/policies/{version}             GET     fetch a policy bundle (``latest`` allowed)
/v1/summary                        GET     dashboard summary
/healthz                           GET     liveness
=================================  ======  ==========================================

Transport security is mutual TLS (see ``mdcsec manager serve --tls-*``);
bearer tokens add per-agent authorisation on top.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import time
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from pydantic import ValidationError

from .. import __version__
from ..common.crypto import TrustStore, VerifyKey
from ..gate.attestation import Attestation, AttestationError
from ..policy.bundle import verify_bundle
from .health import HealthPolicy, classify
from .models import (
    AgentStatus,
    BatchResult,
    EventBatch,
    Heartbeat,
    PolicyOut,
    PolicyUpload,
    TunnelStatusModel,
    VerificationIn,
    VerificationOut,
)
from .sinks import NullSink, Sink
from .store import ManagerStore

MAX_BODY = 32 * 1024 * 1024


class TokenAuth:
    """Bearer-token authorisation; tokens are stored as SHA-256 hex digests."""

    def __init__(self, agent_tokens: dict[str, str] | None = None, admin_token_sha256: str | None = None) -> None:
        self.agent_tokens = agent_tokens
        self.admin = admin_token_sha256

    @staticmethod
    def _digest(header: str | None) -> str | None:
        if not header or not header.lower().startswith("bearer "):
            return None
        return hashlib.sha256(header[7:].strip().encode()).hexdigest()

    def check_agent(self, agent_id: str, header: str | None) -> None:
        if self.agent_tokens is None:
            return
        expected = self.agent_tokens.get(agent_id)
        got = self._digest(header)
        if not expected or not got or not hmac.compare_digest(expected, got):
            raise HTTPException(401, "invalid agent token")

    def check_admin(self, header: str | None) -> None:
        if self.admin is None:
            return
        got = self._digest(header)
        if not got or not hmac.compare_digest(self.admin, got):
            raise HTTPException(401, "invalid admin token")


def create_app(store: ManagerStore | None = None, *, gate_trust: TrustStore | None = None,
               policy_key: VerifyKey | None = None, sink: Sink | None = None,
               auth: TokenAuth | None = None, health: HealthPolicy | None = None) -> FastAPI:
    store = store or ManagerStore()
    gate_trust = gate_trust or TrustStore()
    sink = sink or NullSink()
    auth = auth or TokenAuth()
    health = health or HealthPolicy()

    app = FastAPI(title="mdcsec Security Manager", version=__version__)
    app.state.store = store
    app.state.sink = sink

    def authorization(authorization: str | None = Header(default=None)) -> str | None:
        return authorization

    def status_of(agent: dict[str, Any]) -> AgentStatus:
        overall, flags = classify(agent, store.current_policy_hash(), health)
        info = agent.get("info") or {}
        return AgentStatus(
            agent_id=agent["agent_id"], resource=agent.get("resource") or "", role=agent.get("role") or "",
            agent_version=agent.get("agent_version") or "", policy_hash=agent.get("policy_hash") or "",
            last_heartbeat=agent.get("last_heartbeat"), last_seq=agent.get("last_seq") or 0,
            health=overall, flags=flags, collectors=info.get("collectors") or {},
            tunnels=[TunnelStatusModel(**t) for t in info.get("tunnels") or []],
        )

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "time": time.time()}

    @app.post("/v1/agents/{agent_id}/heartbeat")
    def heartbeat(agent_id: str, hb: Heartbeat, token: str | None = Depends(authorization)) -> dict[str, Any]:
        auth.check_agent(agent_id, token)
        if hb.agent_id != agent_id:
            raise HTTPException(400, "agent_id in path and body differ")
        store.record_heartbeat(hb)
        return {"ok": True, "expected_policy_hash": store.current_policy_hash()}

    @app.post("/v1/events:batch", response_model=BatchResult)
    async def events_batch(request: Request, token: str | None = Depends(authorization)) -> BatchResult:
        body = await request.body()
        if len(body) > MAX_BODY:
            raise HTTPException(413, "batch too large")
        if request.headers.get("content-encoding", "").lower() == "gzip":
            try:
                body = gzip.decompress(body)
            except OSError as exc:
                raise HTTPException(400, f"bad gzip body: {exc}") from exc
        try:
            batch = EventBatch.model_validate_json(body)
        except ValidationError as exc:
            raise HTTPException(422, exc.errors(include_url=False, include_context=False)) from exc
        auth.check_agent(batch.agent_id, token)
        result = store.ingest(batch.agent_id, batch.events)
        if result.accepted_seqs:
            accepted = set(result.accepted_seqs)
            sink.emit([e.model_dump(mode="json") for e in batch.events if e.seq in accepted])
        return result

    @app.get("/v1/agents/{agent_id}/status", response_model=AgentStatus)
    def agent_status(agent_id: str) -> AgentStatus:
        agent = store.agent(agent_id)
        if agent is None:
            raise HTTPException(404, "unknown agent")
        return status_of(agent)

    @app.get("/v1/agents", response_model=list[AgentStatus])
    def agents() -> list[AgentStatus]:
        return [status_of(a) for a in store.agents()]

    @app.get("/v1/events")
    def events(agent_id: str | None = None, category: str | None = None, min_severity: str | None = None,
               since: float | None = None, mdc_id: str | None = None,
               limit: int = Query(200, ge=1, le=5000)) -> list[dict[str, Any]]:
        return store.query_events(agent_id=agent_id, category=category, min_severity=min_severity,
                                  since=since, mdc_id=mdc_id, limit=limit)

    @app.get("/v1/incidents")
    def incidents(agent_id: str | None = None) -> list[dict[str, Any]]:
        return store.incidents(agent_id)

    @app.post("/v1/verifications", response_model=VerificationOut)
    def verification(v: VerificationIn) -> VerificationOut:
        signer = gate_trust.owner_of(v.envelope)
        att = None
        problems = list(v.problems)
        try:
            att = Attestation.from_payload(v.envelope.get("payload") or {})
        except (AttestationError, TypeError) as exc:
            problems.append(f"malformed attestation: {exc}")
        if signer is None:
            problems.append("signature not trusted")
        vid = store.add_verification(
            service=att.service if att else None, source=att.source_mdc if att else None,
            target=att.target_mdc if att else None, reporter=v.reporter_mdc, signer=signer,
            signature_ok=signer is not None, admitted=v.admitted, problems=problems, envelope=v.envelope)
        return VerificationOut(id=vid, signature_ok=signer is not None, signer=signer,
                               service=att.service if att else None,
                               source_mdc=att.source_mdc if att else None,
                               target_mdc=att.target_mdc if att else None, problems=problems)

    @app.get("/v1/verifications")
    def verifications(service: str | None = None) -> list[dict[str, Any]]:
        return store.verifications(service)

    @app.post("/v1/policies")
    def upload_policy(p: PolicyUpload, token: str | None = Depends(authorization)) -> dict[str, Any]:
        auth.check_admin(token)
        if policy_key is None:
            raise HTTPException(503, "manager has no policy verification key configured")
        bundle = base64.b64decode(p.bundle_b64)
        check = verify_bundle(bundle, p.manifest, p.signature, policy_key)
        if not check.ok:
            raise HTTPException(400, {"problems": check.problems})
        if p.manifest.get("version") != p.version:
            raise HTTPException(400, "version does not match the signed manifest")
        store.put_policy(p.version, bundle, p.manifest, p.signature, check.policy_hash)
        return {"version": p.version, "hash": check.policy_hash}

    @app.get("/v1/policies/{version}", response_model=PolicyOut)
    def get_policy(version: str) -> PolicyOut:
        pol = store.policy(version)
        if pol is None:
            raise HTTPException(404, "no such policy version")
        return PolicyOut(version=pol["version"], hash=pol["hash"],
                         bundle_b64=base64.b64encode(pol["bundle"]).decode(),
                         manifest=pol["manifest"], signature=pol["signature"], created_at=pol["created_at"])

    @app.get("/v1/summary")
    def summary(window_s: float = 86400.0) -> dict[str, Any]:
        statuses = [status_of(a) for a in store.agents()]
        by_health: dict[str, int] = {}
        for s in statuses:
            by_health[s.health] = by_health.get(s.health, 0) + 1
        return {
            "agents": len(statuses),
            "agents_by_health": by_health,
            "events_by_category": store.event_counts(since=time.time() - window_s),
            "policy_hash": store.current_policy_hash(),
            "recent_high": store.query_events(min_severity="high", since=time.time() - window_s, limit=20),
        }

    return app
