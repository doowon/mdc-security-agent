"""Agent health classification from heartbeats, policy hashes and chain state."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

OK, STALE, DOWN = "ok", "stale", "down"
POLICY_MISMATCH, TAMPER_SUSPECT, COLLECTOR_ERROR, TUNNEL_DOWN = (
    "policy_mismatch", "tamper_suspect", "collector_error", "tunnel_down")
NEVER_SEEN = "never_seen"

_PRIORITY = [DOWN, TAMPER_SUSPECT, POLICY_MISMATCH, TUNNEL_DOWN, COLLECTOR_ERROR, STALE, NEVER_SEEN, OK]


@dataclass(frozen=True)
class HealthPolicy:
    stale_after_s: float = 120.0
    down_after_s: float = 600.0


def classify(agent: dict[str, Any], expected_policy_hash: str | None, policy: HealthPolicy,
             now: float | None = None) -> tuple[str, list[str]]:
    now = time.time() if now is None else now
    flags: list[str] = []
    last = agent.get("last_heartbeat")
    if last is None:
        flags.append(NEVER_SEEN)
    else:
        age = now - float(last)
        if age > policy.down_after_s:
            flags.append(DOWN)
        elif age > policy.stale_after_s:
            flags.append(STALE)
    if agent.get("chain_broken"):
        flags.append(TAMPER_SUSPECT)
    if expected_policy_hash and agent.get("policy_hash") and agent["policy_hash"] != expected_policy_hash:
        flags.append(POLICY_MISMATCH)
    info = agent.get("info") or {}
    if any(str(v).startswith("error") for v in (info.get("collectors") or {}).values()):
        flags.append(COLLECTOR_ERROR)
    if any(t.get("state", "").upper() not in ("ESTABLISHED", "INSTALLED") for t in info.get("tunnels") or []):
        flags.append(TUNNEL_DOWN)
    overall = next((p for p in _PRIORITY if p in flags), OK)
    return overall, flags
