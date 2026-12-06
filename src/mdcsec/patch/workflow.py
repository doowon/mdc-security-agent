"""Patch workflow triggered by periodic/runtime detections (report Figure 4: 'Update or Patch').

1. rule-based remediation of the Dockerfile (deterministic, always runs);
2. optional LLM proposal when rule-based fixes leave critical/high issues;
3. validation: lint must improve; the rebuilt image must pass the pre-check
   (``rescan`` callback) before the patch becomes a redeploy candidate;
4. the result is a *review record*; applying it is an operator decision.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .dockerfile import Remediation, lint, remediate
from .llm import LLMPatchProposer, Proposal

Rescan = Callable[[str], dict[str, Any]]  # patched Dockerfile -> scan summary of the rebuilt image


@dataclass
class PatchRecord:
    service: str
    created_at: float
    remediation: Remediation
    llm: Proposal | None = None
    rescan: dict[str, Any] | None = None
    status: str = "needs_review"  # needs_review | rejected | ready_for_redeploy
    notes: list[str] = field(default_factory=list)

    def final_dockerfile(self) -> str:
        if self.llm and self.llm.accepted and self.llm.dockerfile:
            return self.llm.dockerfile
        return self.remediation.patched

    def to_dict(self) -> dict[str, Any]:
        return {
            "service": self.service,
            "created_at": self.created_at,
            "status": self.status,
            "applied_rules": self.remediation.applied,
            "issues_before": [i.__dict__ for i in self.remediation.issues],
            "issues_after": [i.__dict__ for i in lint(self.final_dockerfile())],
            "llm": None if self.llm is None else {"accepted": self.llm.accepted, "reasons": self.llm.reasons},
            "rescan": self.rescan,
            "diff": self.remediation.diff(),
            "notes": self.notes,
        }


class PatchWorkflow:
    def __init__(self, proposer: LLMPatchProposer | None = None, rescan: Rescan | None = None) -> None:
        self.proposer = proposer
        self.rescan = rescan

    def run(self, service: str, dockerfile: str, scan_summary: dict[str, Any] | None = None,
            base_image_fix: str | None = None) -> PatchRecord:
        rem = remediate(dockerfile, base_image_fix=base_image_fix)
        rec = PatchRecord(service, time.time(), rem)
        remaining = [i for i in lint(rem.patched) if i.severity in ("critical", "high")]
        if remaining and self.proposer is not None:
            rec.llm = self.proposer.propose(rem.patched, scan_summary)
            rec.notes.append("rule-based fixes left severe issues; LLM proposal requested")
        elif remaining:
            rec.notes.append("severe issues remain that need manual changes: "
                             + ", ".join(sorted({i.rule for i in remaining})))
        if self.rescan is not None:
            rec.rescan = self.rescan(rec.final_dockerfile())
            decision = (rec.rescan or {}).get("decision")
            if decision == "allow":
                rec.status = "ready_for_redeploy"
            else:
                rec.status = "rejected"
                rec.notes.append(f"rebuilt image did not pass the pre-check (decision={decision})")
        elif rec.llm is not None and not rec.llm.accepted:
            rec.status = "rejected"
        return rec
