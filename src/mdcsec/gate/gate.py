"""Migration security gate.

Source side (:meth:`MigrationGate.precheck`)
    1. integrity: image config/layer digests, optional cosign signature,
       chunk manifests for model weights and datasets;
    2. credential detection on every layer (+ config/history);
    3. SBOM + CVE matching against the local dataset (+ Trivy if present);
    4. policy decision allow / block / quarantine;
    5. on *allow*, a signed attestation for the target MDC.

Destination side (:meth:`MigrationGate.verify_arrival`)
    verify the attestation signature and binding, re-compute the digests of
    the received image and artifacts, and only then admit the service.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..common.crypto import SigningKey, TrustStore
from ..common.events import Category, ResourceRef, SecurityEvent, Severity, Source
from ..scanner.image import ImageArchive
from ..scanner.report import ALLOW, ImageScanner, ImageScanReport
from .attestation import Attestation, AttestationCheck, sign_attestation, verify_attestation
from .chunks import ChunkManifest, build_manifest, verify_file


def cosign_verify(image_ref: str, public_key: str | None = None, timeout: int = 120) -> bool | None:
    """Return True/False from ``cosign verify``; None if cosign is not installed."""
    binary = shutil.which("cosign")
    if not binary:
        return None
    cmd = [binary, "verify", image_ref, "--output", "json"]
    if public_key:
        cmd += ["--key", public_key]
    try:
        return subprocess.run(cmd, capture_output=True, timeout=timeout).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@dataclass
class GateResult:
    service: str
    decision: str
    report: ImageScanReport
    manifests: dict[str, ChunkManifest] = field(default_factory=dict)
    envelope: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "service": self.service,
            "decision": self.decision,
            "reasons": self.report.decision.reasons if self.report.decision else [],
            "warnings": self.report.decision.warnings if self.report.decision else [],
            "summary": self.report.summary(),
            "artifacts": {k: m.root for k, m in self.manifests.items()},
            "attestation": self.envelope,
        }


@dataclass
class ArrivalResult:
    admitted: bool
    check: AttestationCheck
    artifact_problems: dict[str, list[int]] = field(default_factory=dict)

    @property
    def problems(self) -> list[str]:
        extra = [f"artifact {name}: corrupted chunks {chunks}" for name, chunks in self.artifact_problems.items()]
        return self.check.problems + extra


class MigrationGate:
    def __init__(self, mdc_id: str, key: SigningKey, trust: TrustStore, scanner: ImageScanner | None = None,
                 cosign_key: str | None = None, ttl_s: float = 3600.0) -> None:
        self.mdc_id = mdc_id
        self.key = key
        self.trust = trust
        self.scanner = scanner or ImageScanner(use_trivy=False, use_git_secrets=False)
        self.cosign_key = cosign_key
        self.ttl_s = ttl_s
        self._seen_nonces: set[str] = set()

    # -- source MDC ------------------------------------------------------
    def precheck(self, service: str, image_tar: str | Path, target_mdc: str,
                 artifacts: Mapping[str, str | Path] | None = None,
                 image_ref: str | None = None) -> GateResult:
        signature = cosign_verify(image_ref, self.cosign_key) if image_ref else None
        report = self.scanner.scan(image_tar, signature_verified=signature)
        manifests = {name: build_manifest(path, name=name) for name, path in (artifacts or {}).items()}
        decision = report.decision.action if report.decision else ALLOW
        result = GateResult(service, decision, report, manifests)
        if decision == ALLOW:
            att = Attestation(
                service=service,
                image_ref=image_ref or (report.image.get("repo_tags") or [""])[0],
                config_digest=report.image["config_digest"],
                layer_digests=[layer["digest"] for layer in report.image["layers"]],
                source_mdc=self.mdc_id,
                target_mdc=target_mdc,
                decision=decision,
                scan_summary=report.summary(),
                dataset_version=report.dataset_version,
                artifacts={k: m.root for k, m in manifests.items()},
            )
            result.envelope = sign_attestation(att, self.key, self.ttl_s)
        return result

    # -- destination MDC -------------------------------------------------
    def verify_arrival(self, envelope: Mapping[str, Any], image_tar: str | Path,
                       artifacts: Mapping[str, tuple[str | Path, ChunkManifest]] | None = None) -> ArrivalResult:
        with ImageArchive.open(image_tar) as image:
            config_digest = image.config_digest
            layer_digests = [layer.digest for layer in image.layers]
        roots: dict[str, str] = {}
        bad: dict[str, list[int]] = {}
        for name, (path, manifest) in (artifacts or {}).items():
            chk = verify_file(path, manifest)
            roots[name] = chk.root
            if not chk.ok:
                bad[name] = chk.bad_chunks or [-1]
        check = verify_attestation(envelope, self.trust, expected_target=self.mdc_id,
                                   config_digest=config_digest, layer_digests=layer_digests,
                                   artifacts=roots, seen_nonces=self._seen_nonces)
        return ArrivalResult(check.ok and not bad, check, bad)

    # -- events ------------------------------------------------------------
    def to_event(self, result: GateResult | ArrivalResult, resource: ResourceRef, agent_id: str) -> SecurityEvent:
        if isinstance(result, GateResult):
            blocked = result.decision != ALLOW
            return SecurityEvent(
                resource=resource, agent_id=agent_id, source=Source.GATE,
                category=Category.MALICIOUS if result.decision == "block" else
                (Category.SUSPICIOUS if blocked else Category.NORMAL),
                severity=Severity.HIGH if blocked else Severity.INFO,
                kind=f"migration.precheck.{result.decision}",
                subject={"service": result.service, "image_digest": result.report.image["config_digest"]},
                detail=result.to_dict() | {"attestation": bool(result.envelope)},
            )
        return SecurityEvent(
            resource=resource, agent_id=agent_id, source=Source.GATE,
            category=Category.NORMAL if result.admitted else Category.SUSPICIOUS,
            severity=Severity.INFO if result.admitted else Severity.HIGH,
            kind="migration.arrival.admitted" if result.admitted else "migration.arrival.rejected",
            subject={"service": result.check.attestation.service if result.check.attestation else None},
            detail={"problems": result.problems, "signer": result.check.signer},
        )
