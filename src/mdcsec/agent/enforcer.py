"""Response actions: quarantine (label + deny-all NetworkPolicy) or delete a pod.

Runs in dry-run mode by default: intended actions are logged and reported as
events so operators can validate the rules before enabling enforcement.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..common.events import Category, SecurityEvent, Severity
from ..common.log import get_logger
from .k8s import KubeClient

log = get_logger("agent.enforcer")

QUARANTINE_LABEL = "mdcsec.io/quarantine"
NONE, QUARANTINE, DELETE = "none", "quarantine", "delete"


@dataclass
class EnforcementPolicy:
    quarantine_at: Severity = Severity.HIGH  # malicious events at/above this severity are quarantined
    delete_rules: tuple[str, ...] = ("runtime.crypto-miner",)  # kinds that warrant deleting the pod
    protected_namespaces: tuple[str, ...] = ("kube-system", "mdcsec-system")


@dataclass
class Action:
    kind: str
    namespace: str | None
    pod: str | None
    reason: str
    executed: bool = False
    error: str | None = None
    detail: dict = field(default_factory=dict)


class Enforcer:
    def __init__(self, kube: KubeClient | None, policy: EnforcementPolicy | None = None, dry_run: bool = True) -> None:
        self.kube = kube
        self.policy = policy or EnforcementPolicy()
        self.dry_run = dry_run or kube is None
        self.history: list[Action] = []

    def decide(self, ev: SecurityEvent) -> str:
        ns = ev.subject.get("namespace")
        if not ns or not ev.subject.get("pod") or ns in self.policy.protected_namespaces:
            return NONE
        if ev.category != Category.MALICIOUS:
            return NONE
        if ev.kind in self.policy.delete_rules:
            return DELETE
        if ev.severity.rank >= self.policy.quarantine_at.rank:
            return QUARANTINE
        return NONE

    def handle(self, ev: SecurityEvent) -> Action | None:
        kind = self.decide(ev)
        if kind == NONE:
            return None
        ns, pod = ev.subject.get("namespace"), ev.subject.get("pod")
        action = Action(kind, ns, pod, ev.kind)
        if self.dry_run:
            log.info("dry-run: would %s %s/%s (%s)", kind, ns, pod, ev.kind)
        else:
            try:
                if kind == QUARANTINE:
                    self.kube.patch_labels(ns, pod, {QUARANTINE_LABEL: "true"})  # type: ignore[union-attr]
                elif kind == DELETE:
                    self.kube.patch_labels(ns, pod, {QUARANTINE_LABEL: "true"})  # type: ignore[union-attr]
                    self.kube.delete_pod(ns, pod)  # type: ignore[union-attr]
                action.executed = True
            except Exception as exc:
                action.error = str(exc)
                log.error("enforcement %s on %s/%s failed: %s", kind, ns, pod, exc)
        self.history.append(action)
        ev.detail["response"] = {"action": kind, "executed": action.executed, "dry_run": self.dry_run,
                                 "error": action.error}
        return action
