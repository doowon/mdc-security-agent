"""Fault-vs-attack correlation (report Table 2).

Operational symptoms and runtime findings for the same container within a
time window are correlated:

========================  =================================  ======================================
symptom                   treated as an operational fault    treated as a security event
========================  =================================  ======================================
CrashLoopBackOff          config/dependency errors, exit 1   unauthorised binary before restart,
                                                             policy-enforced kill
OOMKilled                 memory growth matching workload    exec storm, unknown executable (miner)
ImagePullBackOff          registry outage, wrong tag         signature/digest/admission denial
outbound connections      allowed destinations               outside allow-list, internal scanning
accelerator errors        device-plugin/driver errors        open of a device not allocated
========================  =================================  ======================================

Faults are routed to operations (category ``fault``); security outcomes to
the security response path (``suspicious``/``malicious``).
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

from ..common.events import Category, ResourceRef, SecurityEvent, Severity, Source
from .collectors.kube import ADMISSION_DENIED, CRASHLOOP, DEVICE_ERROR, IMAGEPULL, OOMKILLED
from .rawevent import K8S, RawEvent
from .rules import Finding

SIGNATURE_HINTS = ("signature", "digest", "cosign", "not signed", "mdcsec", "attestation", "verify")
POLICY_KILL_SIGNALS = (9, 31)  # SIGKILL (enforcer) / SIGSYS (seccomp)


@dataclass
class _Recent:
    ts: float
    finding: Finding


class Analyzer:
    def __init__(self, resource: ResourceRef, window_s: float = 120.0) -> None:
        self.resource = resource
        self.window_s = window_s
        self._recent: dict[str, deque[_Recent]] = defaultdict(deque)
        self._exec_rate: dict[str, int] = {}

    def _remember(self, key: str, ts: float, findings: list[Finding]) -> None:
        dq = self._recent[key]
        for f in findings:
            dq.append(_Recent(ts, f))
        while dq and ts - dq[0].ts > self.window_s:
            dq.popleft()

    def _window(self, key: str, ts: float) -> list[Finding]:
        return [r.finding for r in self._recent.get(key, ()) if ts - r.ts <= self.window_s]

    def note_exec_rate(self, key: str, rate: int) -> None:
        self._exec_rate[key] = rate

    def process(self, ev: RawEvent, findings: list[Finding]) -> list[SecurityEvent]:
        """Turn one raw observation (+ its rule findings) into zero or more security events."""
        out: list[SecurityEvent] = []
        key = ev.correlation_key
        if ev.type != K8S:
            self._remember(key, ev.ts, findings)
            for f in findings:
                out.append(self._event(ev, f.category, f.severity, f"runtime.{f.rule}", f.message, f.evidence))
            return out
        recent = self._window(key, ev.ts)
        sec = [f for f in recent if f.category in (Category.SUSPICIOUS, Category.MALICIOUS)]
        msg = (ev.message or "").lower()
        reason = ev.reason
        if reason == CRASHLOOP or reason == "ErrorExit":
            policy_kill = ev.extra.get("signal") in POLICY_KILL_SIGNALS or ev.extra.get("exit_code") in (137, 159)
            if sec or (policy_kill and recent):
                worst = max(sec or recent, key=lambda f: f.severity.rank)
                out.append(self._event(ev, Category.MALICIOUS if worst.category == Category.MALICIOUS
                                       else Category.SUSPICIOUS, Severity.max(worst.severity, Severity.MEDIUM),
                                       "correlated.crashloop", f"restart loop after: {worst.message}",
                                       {"related": [f.rule for f in sec]}))
            else:
                out.append(self._event(ev, Category.FAULT, Severity.LOW, "fault.crashloop",
                                       ev.message or "container keeps restarting (configuration/dependency)", {}))
        elif reason == OOMKILLED:
            miner = [f for f in sec if f.rule in ("crypto-miner", "exec-from-temp", "process-drift")]
            storm = any(f.rule == "exec-storm" for f in recent) or self._exec_rate.get(key, 0) > 50
            if miner or storm:
                out.append(self._event(ev, Category.MALICIOUS if miner else Category.SUSPICIOUS, Severity.HIGH,
                                       "correlated.oom", "memory exhaustion together with "
                                       + ("unknown executable" if miner else "process storm"),
                                       {"related": [f.rule for f in miner] or ["exec-storm"]}))
            else:
                out.append(self._event(ev, Category.FAULT, Severity.LOW, "fault.oom",
                                       "out of memory consistent with workload (check batch size/limits)", {}))
        elif reason in (IMAGEPULL, ADMISSION_DENIED):
            if any(h in msg for h in SIGNATURE_HINTS) or reason == ADMISSION_DENIED:
                out.append(self._event(ev, Category.SUSPICIOUS, Severity.HIGH, "correlated.image-rejected",
                                       ev.message or "image rejected by signature/digest/admission check", {}))
            else:
                out.append(self._event(ev, Category.FAULT, Severity.LOW, "fault.image-pull",
                                       ev.message or "image pull failed (registry or tag)", {}))
        elif reason == DEVICE_ERROR:
            dev = [f for f in sec if f.rule == "unallocated-device"]
            if dev:
                out.append(self._event(ev, Category.SUSPICIOUS, Severity.HIGH, "correlated.device",
                                       dev[0].message, dev[0].evidence))
            else:
                out.append(self._event(ev, Category.FAULT, Severity.MEDIUM, "fault.device",
                                       ev.message or "accelerator device plugin/driver error", {}))
        return out

    def _event(self, ev: RawEvent, category: Category, severity: Severity, kind: str, message: str,
               evidence: dict) -> SecurityEvent:
        return SecurityEvent(
            resource=ResourceRef(self.resource.mdc_id, self.resource.cluster_id, ev.node or self.resource.node_id),
            agent_id="", source=ev.source if ev.type != K8S else Source.ANALYZER, category=category,
            severity=severity, kind=kind, timestamp=ev.ts, subject=ev.subject(),
            detail={"message": message, "evidence": evidence, "observation": ev.type,
                    "profile": ev.profile, "reason": ev.reason},
        )
