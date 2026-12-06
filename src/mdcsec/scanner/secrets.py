"""Layer-aware credential scanner.

Scans (1) every regular file in every layer, including files later deleted by
a whiteout or overwritten by another layer, and (2) the image configuration:
environment variables, labels and build history (``docker history``), where
``--build-arg`` values and inline ``RUN echo $TOKEN`` commands leak.

Findings never contain the secret itself: only a SHA-256 fingerprint, a short
redacted preview and its location (layer digest + path + line).  This keeps
the scan report from becoming a second leak.
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

from .image import ImageArchive
from .rules import BUILTIN_RULES, SECRET_ENV_NAME, Rule, looks_like_placeholder, shannon_entropy

DEFAULT_IGNORE_GLOBS = (
    "usr/share/doc/*",
    "usr/share/man/*",
    "usr/share/locale/*",
    "usr/share/zoneinfo/*",
    "usr/lib/python3*/test/*",
    "usr/local/lib/python3*/test/*",
    "*/site-packages/*/tests/*",
    "*/node_modules/*/test/*",
    "etc/ssl/certs/*",
    "usr/share/ca-certificates/*",
)
BUILD_ARG_RE = re.compile(r"^\|\d+\s+((?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+)")


def redact(secret: str) -> str:
    if secret.startswith("-----BEGIN"):
        return secret
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}…{secret[-2:]} (len={len(secret)})"


def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "ignore")).hexdigest()


@dataclass
class SecretFinding:
    rule_id: str
    description: str
    severity: str
    kind: str
    source: str  # layer-file | env | label | history | entrypoint
    preview: str
    secret_sha256: str
    path: str | None = None
    line: int | None = None
    layer_index: int | None = None
    layer_digest: str | None = None
    visible_in_final: bool = True
    deleted_in_layer: int | None = None
    shadowed_in_layer: int | None = None
    in_base_layer: bool = False

    @property
    def hidden(self) -> bool:
        """True when the secret is not visible in the final filesystem but still shipped."""
        return self.source == "layer-file" and not self.visible_in_final

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["hidden"] = self.hidden
        return d


@dataclass
class SecretScanResult:
    image: dict[str, Any]
    findings: list[SecretFinding] = field(default_factory=list)
    files_scanned: int = 0
    bytes_scanned: int = 0
    skipped_large: int = 0
    skipped_binary: int = 0
    skipped_ignored: int = 0

    @property
    def unique_secrets(self) -> int:
        return len({(f.rule_id, f.secret_sha256) for f in self.findings if f.kind == "credential"})

    def by_severity(self) -> dict[str, int]:
        return dict(Counter(f.severity for f in self.findings))

    def to_dict(self) -> dict[str, Any]:
        return {
            "image": self.image,
            "summary": {
                "findings": len(self.findings),
                "unique_secrets": self.unique_secrets,
                "hidden_in_layers": sum(1 for f in self.findings if f.hidden),
                "by_severity": self.by_severity(),
                "files_scanned": self.files_scanned,
                "bytes_scanned": self.bytes_scanned,
                "skipped_large": self.skipped_large,
                "skipped_binary": self.skipped_binary,
                "skipped_ignored": self.skipped_ignored,
            },
            "findings": [f.to_dict() for f in self.findings],
        }


class SecretScanner:
    def __init__(self, rules: Sequence[Rule] | None = None, max_file_size: int = 5 * 1024 * 1024,
                 ignore_globs: Iterable[str] = DEFAULT_IGNORE_GLOBS,
                 allow_fingerprints: Iterable[str] = (), base_layers: int = 0) -> None:
        self.rules = list(rules or BUILTIN_RULES)
        self.max_file_size = max_file_size
        self.ignore_globs = tuple(ignore_globs)
        self.allow = set(allow_fingerprints)
        self.base_layers = base_layers

    # -- public API ------------------------------------------------------
    def scan_image(self, image: ImageArchive) -> SecretScanResult:
        result = SecretScanResult(image=image.summary())
        for lf in image.files():
            if lf.size > self.max_file_size and not lf.is_symlink:
                result.skipped_large += 1
        for lf, data in image.iter_file_contents(self.max_file_size):
            if self._ignored(lf.path):
                result.skipped_ignored += 1
                continue
            result.files_scanned += 1
            result.bytes_scanned += len(data)
            layer = image.layers[lf.layer]
            for f in self.scan_bytes(lf.path, data, result):
                f.source = "layer-file"
                f.layer_index = lf.layer
                f.layer_digest = layer.digest
                f.visible_in_final = lf.visible
                f.deleted_in_layer = lf.deleted_in
                f.shadowed_in_layer = lf.shadowed_in
                f.in_base_layer = lf.layer < self.base_layers
                self._add(result, f)
        for f in self.scan_config(image):
            self._add(result, f)
        result.findings.sort(key=lambda f: (-_rank(f.severity), f.layer_index or -1, f.path or ""))
        return result

    def scan_bytes(self, path: str, data: bytes, stats: SecretScanResult | None = None) -> list[SecretFinding]:
        findings: list[SecretFinding] = []
        applicable = [r for r in self.rules if r.applies_to(path)]
        for rule in applicable:
            if rule.path_only:
                findings.append(SecretFinding(
                    rule_id=rule.id, description=rule.description, severity=rule.severity, kind=rule.kind,
                    source="layer-file", preview=path, secret_sha256=fingerprint(path), path=path))
        if b"\x00" in data[:8192]:
            if stats is not None:
                stats.skipped_binary += 1
            return findings
        text = data.decode("utf-8", errors="ignore")
        line_starts = _line_starts(text)
        for rule in applicable:
            if rule.path_only:
                continue
            for start, _end, secret in rule.find(text):
                findings.append(SecretFinding(
                    rule_id=rule.id, description=rule.description, severity=rule.severity, kind=rule.kind,
                    source="layer-file", preview=redact(secret), secret_sha256=fingerprint(secret),
                    path=path, line=_line_of(line_starts, start)))
        return _dedupe_overlaps(findings)

    def scan_config(self, image: ImageArchive) -> list[SecretFinding]:
        cfg = image.config
        out: list[SecretFinding] = []
        for env in cfg.env:
            name, _, value = env.partition("=")
            out += self._scan_kv("env", name, value, f"ENV {name}")
        for name, value in cfg.labels.items():
            out += self._scan_kv("label", name, value, f"LABEL {name}")
        for i, h in enumerate(cfg.history):
            text = h.created_by or ""
            m = BUILD_ARG_RE.match(text)
            if m:
                for pair in m.group(1).split():
                    name, _, value = pair.partition("=")
                    out += self._scan_kv("history", name, value, f"build-arg {name} (history #{i})")
            for f in self._scan_text(text, "history", f"history #{i}"):
                out.append(f)
        for f in self._scan_text(" ".join(cfg.entrypoint + cfg.cmd), "entrypoint", "ENTRYPOINT/CMD"):
            out.append(f)
        return out

    # -- internals -------------------------------------------------------
    def _scan_kv(self, source: str, name: str, value: str, where: str) -> list[SecretFinding]:
        out = self._scan_text(f"{name}={value}", source, where)
        if out:
            return out
        if SECRET_ENV_NAME.search(name) and len(value) >= 8 and not looks_like_placeholder(value) \
                and shannon_entropy(value) >= 3.0:
            out.append(SecretFinding(
                rule_id=f"{source}-secret-name", description=f"Secret-named {source} value",
                severity="high", kind="credential", source=source, preview=redact(value),
                secret_sha256=fingerprint(value), path=where))
        return out

    def _scan_text(self, text: str, source: str, where: str) -> list[SecretFinding]:
        out = []
        for rule in self.rules:
            if rule.path_only or rule.path_pattern:
                continue
            for _s, _e, secret in rule.find(text):
                out.append(SecretFinding(
                    rule_id=rule.id, description=rule.description, severity=rule.severity, kind=rule.kind,
                    source=source, preview=redact(secret), secret_sha256=fingerprint(secret), path=where))
        return _dedupe_overlaps(out)

    def _ignored(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, g) for g in self.ignore_globs)

    def _add(self, result: SecretScanResult, finding: SecretFinding) -> None:
        if finding.secret_sha256 in self.allow:
            return
        result.findings.append(finding)


def _rank(sev: str) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(sev, 0)


def _line_starts(text: str) -> list[int]:
    starts = [0]
    starts += [i + 1 for i, ch in enumerate(text) if ch == "\n"]
    return starts


def _line_of(starts: list[int], pos: int) -> int:
    lo, hi = 0, len(starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if starts[mid] <= pos:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1


def _dedupe_overlaps(findings: list[SecretFinding]) -> list[SecretFinding]:
    """Drop generic findings when a specific rule already matched the same secret."""
    specific = {(f.path, f.line, f.secret_sha256) for f in findings if not f.rule_id.startswith("generic")}
    out, seen = [], set()
    for f in findings:
        key = (f.rule_id, f.path, f.line, f.secret_sha256)
        if key in seen:
            continue
        if f.rule_id.startswith("generic") and (f.path, f.line, f.secret_sha256) in specific:
            continue
        seen.add(key)
        out.append(f)
    return out

