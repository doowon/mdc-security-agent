"""LLM-assisted patch proposals (CodeMender-style, adapted to containers).

The LLM agent only *proposes* a revised Dockerfile.  The proposal is then
validated (lint must not get worse and every critical/high issue must be
gone) and, in the workflow, the rebuilt image must pass the pre-check again.
Nothing is applied without operator review.

The provider talks to any OpenAI-compatible ``/v1/chat/completions``
endpoint (e.g. an on-premises model server inside the MDC).  No provider is
configured by default, so no code or findings leave the cluster unless an
operator opts in.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from .dockerfile import Issue, lint

SYSTEM_PROMPT = (
    "You are a container security engineer. You receive a Dockerfile and security findings. "
    "Return ONLY a corrected Dockerfile in a single ```dockerfile fenced block. Rules: never copy secrets "
    "into the image; use BuildKit secret mounts or runtime injection; pin base images; run as a non-root "
    "user; keep the application behaviour unchanged; do not add new network downloads."
)
FENCE = re.compile(r"```(?:dockerfile|Dockerfile)?\s*\n(.*?)```", re.S)


class Provider(Protocol):
    def complete(self, system: str, user: str) -> str: ...


class OpenAICompatibleProvider:
    def __init__(self, base_url: str, model: str, api_key: str | None = None, timeout: float = 120.0,
                 client: httpx.Client | None = None) -> None:
        self.model = model
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._http = client or httpx.Client(base_url=base_url.rstrip("/"), headers=headers, timeout=timeout)

    def complete(self, system: str, user: str) -> str:
        resp = self._http.post("/v1/chat/completions", json={
            "model": self.model, "temperature": 0,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        })
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]


def build_prompt(dockerfile: str, issues: list[Issue], scan_summary: dict[str, Any] | None = None) -> str:
    findings = [{"rule": i.rule, "severity": i.severity, "line": i.line, "message": i.message} for i in issues]
    return (f"Findings:\n{json.dumps(findings, indent=2)}\n\n"
            f"Image scan summary:\n{json.dumps(scan_summary or {}, indent=2)}\n\n"
            f"Dockerfile:\n```dockerfile\n{dockerfile}\n```")


def extract_dockerfile(answer: str) -> str | None:
    m = FENCE.search(answer)
    return m.group(1).strip() + "\n" if m else None


@dataclass
class Proposal:
    dockerfile: str | None
    accepted: bool
    reasons: list[str]
    remaining: list[Issue]
    status: str = "needs_review"


def validate(original: str, candidate: str | None) -> Proposal:
    if not candidate:
        return Proposal(None, False, ["model returned no Dockerfile"], lint(original), "rejected")
    before, after = lint(original), lint(candidate)
    reasons = []
    severe_after = [i for i in after if i.severity in ("critical", "high")]
    if severe_after:
        reasons += [f"still present: {i.rule} (line {i.line})" for i in severe_after]
    if len(after) > len(before):
        reasons.append(f"proposal introduces new issues ({len(before)} -> {len(after)})")
    if "FROM" not in candidate.upper():
        reasons.append("proposal has no FROM instruction")
    ok = not reasons
    return Proposal(candidate, ok, reasons or ["lint improved; rebuild and re-run the pre-check"], after,
                    "needs_review" if ok else "rejected")


class LLMPatchProposer:
    def __init__(self, provider: Provider) -> None:
        self.provider = provider

    def propose(self, dockerfile: str, scan_summary: dict[str, Any] | None = None) -> Proposal:
        issues = lint(dockerfile)
        answer = self.provider.complete(SYSTEM_PROMPT, build_prompt(dockerfile, issues, scan_summary))
        return validate(dockerfile, extract_dockerfile(answer))
