"""Image scan orchestration and the allow / block / quarantine decision.

``ImageScanner.scan`` runs, in order:

1. the layer-aware credential scanner (always);
2. git-secrets patterns on every extracted layer (if installed);
3. SBOM extraction and matching against the local CWE/CVE dataset;
4. Trivy vulnerability + secret scanning (if installed).

``ScanPolicy.evaluate`` turns the combined report into a decision that the
migration gate, the admission webhook and the periodic re-scan all share.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..common.log import get_logger
from . import gitsecrets, trivy
from .image import ImageArchive
from .sbom import Component, extract_components, to_cyclonedx
from .secrets import SecretFinding, SecretScanner
from .vulndb import VulnDB, VulnMatch

log = get_logger("scanner")

ALLOW, BLOCK, QUARANTINE = "allow", "block", "quarantine"


@dataclass
class Decision:
    action: str
    reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"action": self.action, "reasons": self.reasons, "warnings": self.warnings}


@dataclass
class ScanPolicy:
    block_on_secrets: bool = True
    secret_block_severities: tuple[str, ...] = ("critical", "high")
    block_severities: tuple[str, ...] = ("CRITICAL",)
    block_container_escape: bool = True
    quarantine_high_threshold: int = 5
    require_signature: bool = False

    @classmethod
    def from_config(cls, gate_cfg: dict[str, Any]) -> ScanPolicy:
        return cls(
            block_on_secrets=bool(gate_cfg.get("block_on_secrets", True)),
            block_severities=tuple(s.upper() for s in gate_cfg.get("block_severities", ["critical"])),
            quarantine_high_threshold=int(gate_cfg.get("quarantine_high_threshold", 5)),
            require_signature=bool(gate_cfg.get("require_signature", False)),
        )

    def evaluate(self, report: ImageScanReport, signature_verified: bool | None = None) -> Decision:
        d = Decision(ALLOW)
        creds = [f for f in report.secrets if f.kind == "credential"]
        blocking = [f for f in creds if f.severity in self.secret_block_severities]
        if self.block_on_secrets and blocking:
            d.action = BLOCK
            for f in blocking[:10]:
                where = f"layer {f.layer_index} {f.path}" if f.layer_index is not None else (f.path or f.source)
                hidden = " (deleted in a later layer, still shipped)" if f.hidden else ""
                d.reasons.append(f"credential {f.rule_id} at {where}{hidden}")
        for f in report.secrets:
            if f.kind == "sensitive-file":
                d.warnings.append(f"sensitive file {f.path} in layer {f.layer_index}")
        vulns = report.vulnerabilities
        escape = [v for v in vulns if v.container_escape and v.severity in ("HIGH", "CRITICAL")]
        if self.block_container_escape and escape:
            d.action = BLOCK
            d.reasons += [f"{v.cve_id} ({v.package} {v.installed}) enables container escape" for v in escape[:10]]
        severe = [v for v in vulns if v.severity in self.block_severities and v not in escape]
        if severe:
            d.action = BLOCK
            d.reasons += [f"{v.cve_id} {v.severity} in {v.package} {v.installed}" for v in severe[:10]]
        highs = [v for v in vulns if v.severity == "HIGH"]
        if len(highs) > self.quarantine_high_threshold and d.action == ALLOW:
            d.action = QUARANTINE
            d.reasons.append(f"{len(highs)} HIGH vulnerabilities exceed threshold {self.quarantine_high_threshold}")
        if self.require_signature and signature_verified is not True:
            if d.action == ALLOW:
                d.action = QUARANTINE
            d.reasons.append("image signature not verified")
        return d


@dataclass
class ImageScanReport:
    image: dict[str, Any]
    secrets: list[SecretFinding]
    components: list[Component]
    vulnerabilities: list[VulnMatch]
    tools: dict[str, Any]
    stats: dict[str, Any]
    dataset_version: str = "0"
    decision: Decision | None = None
    started_at: float = 0.0
    duration_s: float = 0.0

    def summary(self) -> dict[str, Any]:
        sev: dict[str, int] = {}
        for v in self.vulnerabilities:
            sev[v.severity] = sev.get(v.severity, 0) + 1
        return {
            "secrets": sum(1 for f in self.secrets if f.kind == "credential"),
            "hidden_secrets": sum(1 for f in self.secrets if f.hidden and f.kind == "credential"),
            "sensitive_files": sum(1 for f in self.secrets if f.kind == "sensitive-file"),
            "components": len(self.components),
            "vulnerabilities": len(self.vulnerabilities),
            "by_severity": sev,
            "container_escape": sum(1 for v in self.vulnerabilities if v.container_escape),
            "decision": self.decision.action if self.decision else None,
        }

    def to_dict(self, include_sbom: bool = False) -> dict[str, Any]:
        d = {
            "image": self.image,
            "summary": self.summary(),
            "decision": self.decision.to_dict() if self.decision else None,
            "secrets": [f.to_dict() for f in self.secrets],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "tools": self.tools,
            "stats": self.stats,
            "dataset_version": self.dataset_version,
            "started_at": self.started_at,
            "duration_s": round(self.duration_s, 3),
        }
        if include_sbom:
            d["components"] = [c.to_dict() for c in self.components]
        return d


class ImageScanner:
    def __init__(self, vulndb: VulnDB | None = None, secret_scanner: SecretScanner | None = None,
                 policy: ScanPolicy | None = None, use_trivy: bool = True, use_git_secrets: bool = True) -> None:
        self.vulndb = vulndb
        self.secret_scanner = secret_scanner or SecretScanner()
        self.policy = policy or ScanPolicy()
        self.use_trivy = use_trivy
        self.use_git_secrets = use_git_secrets

    def scan(self, path: str | Path, signature_verified: bool | None = None) -> ImageScanReport:
        started = time.time()
        tools: dict[str, Any] = {"mdcsec-secrets": "builtin"}
        with ImageArchive.open(path) as image:
            sres = self.secret_scanner.scan_image(image)
            secrets = list(sres.findings)
            if self.use_git_secrets:
                try:
                    secrets += gitsecrets.scan_image_layers(image)
                    tools["git-secrets"] = "used"
                except trivy.ToolUnavailable as exc:
                    tools["git-secrets"] = f"unavailable: {exc}"
            components = extract_components(image)
            vulns: list[VulnMatch] = self.vulndb.match(components) if self.vulndb else []
            tools["local-dataset"] = self.vulndb.version if self.vulndb else "not configured"
            if self.use_trivy:
                try:
                    tres = trivy.scan_image_tar(path)
                    tools["trivy"] = tres.version or "used"
                    known = {(v.cve_id, v.package) for v in vulns}
                    vulns += [v for v in tres.vulnerabilities if (v.cve_id, v.package) not in known]
                    secrets += tres.secrets
                except trivy.ToolUnavailable as exc:
                    tools["trivy"] = f"unavailable: {exc}"
                except Exception as exc:  # trivy errors must not break the pipeline
                    log.warning("trivy failed: %s", exc)
                    tools["trivy"] = f"error: {exc}"
            report = ImageScanReport(
                image=image.summary(),
                secrets=_dedupe_secrets(secrets),
                components=components,
                vulnerabilities=_enrich(vulns, self.vulndb),
                tools=tools,
                stats={k: v for k, v in sres.to_dict()["summary"].items() if k.startswith(("files", "bytes", "skipped"))},
                dataset_version=self.vulndb.version if self.vulndb else "0",
                started_at=started,
            )
            report.decision = self.policy.evaluate(report, signature_verified)
            report.duration_s = time.time() - started
            return report

    def sbom(self, path: str | Path) -> dict[str, Any]:
        with ImageArchive.open(path) as image:
            return to_cyclonedx(image, extract_components(image))


def _dedupe_secrets(findings: list[SecretFinding]) -> list[SecretFinding]:
    seen, out = set(), []
    for f in findings:
        key = (f.secret_sha256, f.layer_index, f.path, f.line) if f.rule_id != "git-secrets" else \
              (f.secret_sha256, f.layer_index, f.path)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _enrich(vulns: list[VulnMatch], db: VulnDB | None) -> list[VulnMatch]:
    """Attach container-attack tags from the local dataset to Trivy-only findings."""
    if db is None:
        return vulns
    for v in vulns:
        if v.attack_type is None:
            rec = db.get(v.cve_id)
            if rec:
                v.attack_type, v.impact, v.container_escape = rec.attack_type, rec.impact, rec.container_escape
    return vulns
