"""Pull, verify and apply signed policy bundles from the manager."""

from __future__ import annotations

import base64
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ..common.crypto import VerifyKey
from ..common.events import Category, ResourceRef, SecurityEvent, Severity, Source
from ..common.log import get_logger
from ..policy.bundle import BundleCheck, extract_bundle, verify_bundle
from .buffer import EventEmitter
from .client import ManagerClient, UpstreamError

log = get_logger("controller.policy")

Applier = Callable[[dict[str, Any]], None]


SAFE_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


@dataclass
class SyncResult:
    changed: bool
    version: str | None
    policy_hash: str | None
    problems: list[str]
    applied: int = 0


class PolicySync:
    def __init__(self, client: ManagerClient, key: VerifyKey, policy_dir: str | Path,
                 emitter: EventEmitter | None = None, resource: ResourceRef | None = None,
                 applier: Applier | None = None) -> None:
        self.client = client
        self.key = key
        self.policy_dir = Path(policy_dir)
        self.emitter = emitter
        self.resource = resource
        self.applier = applier

    @property
    def current_hash(self) -> str:
        f = self.policy_dir / "current" / "POLICY_HASH"
        return f.read_text().strip() if f.exists() else ""

    def sync_once(self) -> SyncResult:
        pol = self.client.get_policy("latest")
        if pol is None:
            return SyncResult(False, None, None, ["manager has no policy yet"])
        if pol["hash"] == self.current_hash:
            return SyncResult(False, pol["version"], pol["hash"], [])
        return self.install(pol["version"], base64.b64decode(pol["bundle_b64"]), pol["manifest"], pol["signature"])

    def install(self, version: str, bundle: bytes, manifest: dict[str, Any], signature: dict[str, Any]) -> SyncResult:
        """Verify a signed bundle, switch ``current`` to it atomically and apply it (Enforce interface)."""
        pol = {"version": version}
        if not SAFE_VERSION.fullmatch(version or ""):
            return SyncResult(False, version, None, [f"invalid policy version {version!r}"])
        if manifest.get("version") != version:
            return SyncResult(False, version, None, ["version does not match the signed manifest"])
        check = verify_bundle(bundle, manifest, signature, self.key)
        if not check.ok:
            self._event(False, pol, check)
            return SyncResult(False, pol["version"], check.policy_hash, check.problems)
        target = self.policy_dir / "versions" / pol["version"]
        extract_bundle(check, target)
        current = self.policy_dir / "current"
        tmp_link = self.policy_dir / ".current.tmp"
        tmp_link.unlink(missing_ok=True)
        tmp_link.symlink_to(target.resolve(), target_is_directory=True)
        tmp_link.replace(current)  # atomic switch
        applied = self._apply(check) if self.applier else 0
        self._event(True, pol, check, applied)
        return SyncResult(True, pol["version"], check.policy_hash, [], applied)

    def _apply(self, check: BundleCheck) -> int:
        n = 0
        for name, data in sorted(check.files.items()):
            if not name.endswith((".yaml", ".yml")):
                continue
            for doc in yaml.safe_load_all(data):
                if doc:
                    self.applier(doc)  # type: ignore[misc]
                    n += 1
        return n

    def _event(self, ok: bool, pol: dict[str, Any], check: BundleCheck, applied: int = 0) -> None:
        if not (self.emitter and self.resource):
            return
        self.emitter.emit(SecurityEvent(
            resource=self.resource, agent_id=self.emitter.agent_id, source=Source.POLICY,
            category=Category.NORMAL if ok else Category.SUSPICIOUS,
            severity=Severity.INFO if ok else Severity.HIGH,
            kind="policy.applied" if ok else "policy.rejected",
            policy_version=pol["version"],
            detail={"version": pol["version"], "hash": check.policy_hash, "problems": check.problems,
                    "applied_objects": applied},
        ))
        if ok:
            self.emitter.policy_version = pol["version"]

    def run(self, stop: threading.Event, interval_s: float) -> None:
        while not stop.is_set():
            try:
                res = self.sync_once()
                if res.changed:
                    log.info("policy %s (%s) applied", res.version, res.policy_hash)
                elif res.problems:
                    log.warning("policy sync: %s", "; ".join(res.problems))
            except UpstreamError as exc:
                log.warning("policy sync: manager unavailable: %s", exc)
            stop.wait(interval_s)
