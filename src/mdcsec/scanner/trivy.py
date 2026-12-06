"""Integration with Aqua Security Trivy (optional external tool).

Trivy contributes its vulnerability database and secret rules.  Its secret
scanner skips base-image layers for speed, which is why mdcsec runs its own
layer-aware scanner and git-secrets patterns alongside it (see the report,
item "AI 서비스 이동 ... 보안 검증").
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .secrets import SecretFinding
from .vulndb import VulnMatch


class ToolUnavailable(RuntimeError):
    pass


@dataclass
class TrivyResult:
    vulnerabilities: list[VulnMatch] = field(default_factory=list)
    secrets: list[SecretFinding] = field(default_factory=list)
    version: str | None = None
    raw_targets: int = 0


def trivy_path() -> str | None:
    return shutil.which("trivy")


def trivy_version(binary: str | None = None) -> str | None:
    binary = binary or trivy_path()
    if not binary:
        return None
    try:
        out = subprocess.run([binary, "--version", "--format", "json"], capture_output=True, text=True, timeout=30)
        return json.loads(out.stdout).get("Version")
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None


def scan_image_tar(archive: str | Path, scanners: tuple[str, ...] = ("vuln", "secret"),
                   timeout: int = 900, binary: str | None = None, offline: bool = False) -> TrivyResult:
    binary = binary or trivy_path()
    if not binary:
        raise ToolUnavailable("trivy binary not found on PATH")
    cmd = [binary, "image", "--input", str(archive), "--format", "json", "--quiet",
           "--scanners", ",".join(scanners)]
    if offline:
        cmd += ["--skip-db-update", "--offline-scan"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"trivy failed ({proc.returncode}): {proc.stderr.strip()[:500]}")
    result = parse_report(json.loads(proc.stdout or "{}"))
    result.version = trivy_version(binary)
    return result


def parse_report(data: dict[str, Any]) -> TrivyResult:
    """Convert Trivy's JSON report into mdcsec types."""
    out = TrivyResult()
    for target in data.get("Results") or []:
        out.raw_targets += 1
        tname = target.get("Target", "")
        for v in target.get("Vulnerabilities") or []:
            cvss = None
            for src in (v.get("CVSS") or {}).values():
                score = src.get("V3Score") or src.get("V2Score")
                if score is not None:
                    cvss = max(cvss or 0.0, float(score))
            out.vulnerabilities.append(VulnMatch(
                cve_id=v.get("VulnerabilityID", ""),
                package=v.get("PkgName", ""),
                installed=v.get("InstalledVersion", ""),
                ecosystem=target.get("Type", ""),
                severity=(v.get("Severity") or "UNKNOWN").upper(),
                cvss=cvss,
                attack_type=None,
                impact=None,
                container_escape=False,
                fixed=v.get("FixedVersion") or None,
            ))
        for s in target.get("Secrets") or []:
            layer = s.get("Layer") or {}
            key = f"{s.get('RuleID')}|{tname}|{s.get('StartLine')}|{layer.get('Digest')}"
            out.secrets.append(SecretFinding(
                rule_id=f"trivy:{s.get('RuleID', 'secret')}",
                description=s.get("Title", ""),
                severity=(s.get("Severity") or "HIGH").lower(),
                kind="credential",
                source="layer-file",
                preview=(s.get("Match") or "")[:80],
                secret_sha256=hashlib.sha256(key.encode()).hexdigest(),
                path=tname,
                line=s.get("StartLine"),
                layer_digest=layer.get("Digest"),
            ))
    return out
