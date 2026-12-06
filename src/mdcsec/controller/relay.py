"""Cluster-controller relay API used by node agents inside one MDC.

Node agents post their hash-chained batches here; the controller persists
them to its outbox (preserving each agent's own chain), acknowledges local
durability immediately, and forwards upstream when the WAN link allows.
Heartbeats are forwarded best-effort and cached for the next attempt.
"""

from __future__ import annotations

import gzip
import threading
import time
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from pydantic import ValidationError

from .. import __version__
from ..manager.models import BatchResult, EventBatch, Heartbeat
from .buffer import Outbox
from .client import ManagerClient, UpstreamError


def create_relay_app(outbox: Outbox, upstream: ManagerClient | None = None) -> FastAPI:
    app = FastAPI(title="mdcsec cluster controller relay", version=__version__)
    pending_heartbeats: dict[str, dict[str, Any]] = {}
    lock = threading.Lock()
    app.state.pending_heartbeats = pending_heartbeats

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "buffered": outbox.depth(), "time": time.time()}

    @app.post("/v1/events:batch", response_model=BatchResult)
    async def batch(request: Request) -> BatchResult:
        body = await request.body()
        if request.headers.get("content-encoding", "").lower() == "gzip":
            body = gzip.decompress(body)
        try:
            b = EventBatch.model_validate_json(body)
        except ValidationError as exc:
            raise HTTPException(422, exc.errors(include_url=False, include_context=False)) from exc
        stored = outbox.put_many(e.model_dump(mode="json") for e in b.events)
        return BatchResult(accepted=stored, duplicates=len(b.events) - stored, rejected=0,
                           ack_seq=max([outbox.max_seq(b.agent_id)] + [e.seq for e in b.events]))

    @app.post("/v1/agents/{agent_id}/heartbeat")
    def heartbeat(agent_id: str, hb: Heartbeat) -> dict[str, Any]:
        data = hb.model_dump(mode="json")
        if upstream is not None:
            try:
                return upstream.heartbeat(data)
            except UpstreamError:
                pass
        with lock:
            pending_heartbeats[agent_id] = data
        return {"ok": True, "queued": True}

    return app


def flush_heartbeats(app: FastAPI, upstream: ManagerClient) -> int:
    pending: dict[str, dict[str, Any]] = app.state.pending_heartbeats
    sent = 0
    for agent_id in list(pending):
        try:
            upstream.heartbeat(pending[agent_id])
        except UpstreamError:
            break
        pending.pop(agent_id, None)
        sent += 1
    return sent
