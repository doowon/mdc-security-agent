"""Integration with AWS Labs git-secrets (optional external tool).

git-secrets is a pattern scanner normally used as a git hook.  Here its
pattern set (``--register-aws`` plus project patterns) is applied to every
image layer extracted to a temporary directory, so that secrets in base-image
layers -- which Trivy deliberately skips -- are also covered.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterable
from pathlib import Path

from .image import ImageArchive
from .secrets import SecretFinding, redact
from .trivy import ToolUnavailable

MATCH_LINE = re.compile(r"^(?P<path>.+?):(?P<line>\d+):(?P<text>.*)$")
TOKEN = re.compile(r"[A-Za-z0-9/+_\-]{16,}")

DEFAULT_EXTRA_PATTERNS = (
    r"hf_[A-Za-z0-9]{34,}",
    r"(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}",
    r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
)


def git_secrets_available() -> bool:
    git = shutil.which("git")
    if not git:
        return False
    try:
        proc = subprocess.run([git, "secrets", "--list"], capture_output=True, text=True, timeout=20,
                              cwd=tempfile.gettempdir())
    except (OSError, subprocess.SubprocessError):
        return False
    return "is not a git command" not in proc.stderr


def _prepare_repo(workdir: Path, extra_patterns: Iterable[str]) -> None:
    subprocess.run(["git", "init", "-q", str(workdir)], check=True)
    subprocess.run(["git", "secrets", "--register-aws"], cwd=workdir, check=True, capture_output=True)
    for pat in extra_patterns:
        subprocess.run(["git", "secrets", "--add", pat], cwd=workdir, check=True, capture_output=True)


def parse_output(text: str, root: Path) -> list[tuple[str, int, str]]:
    out = []
    for line in text.splitlines():
        m = MATCH_LINE.match(line.strip())
        if not m:
            continue
        p = Path(m.group("path"))
        try:
            rel = str(p.resolve().relative_to(root.resolve()))
        except ValueError:
            rel = m.group("path")
        out.append((rel, int(m.group("line")), m.group("text")))
    return out


def scan_directory(directory: Path, repo: Path, timeout: int = 600) -> list[tuple[str, int, str]]:
    proc = subprocess.run(["git", "secrets", "--scan", "-r", str(directory)], cwd=repo,
                          capture_output=True, text=True, timeout=timeout)
    return parse_output(proc.stdout + "\n" + proc.stderr, directory)


def scan_image_layers(image: ImageArchive, extra_patterns: Iterable[str] = DEFAULT_EXTRA_PATTERNS,
                      timeout: int = 600) -> list[SecretFinding]:
    if not git_secrets_available():
        raise ToolUnavailable("git-secrets is not installed (https://github.com/awslabs/git-secrets)")
    findings: list[SecretFinding] = []
    visibility = {(f.layer, f.path): f for f in image.files()}
    with tempfile.TemporaryDirectory(prefix="mdcsec-gs-") as tmp:
        tmpdir = Path(tmp)
        repo = tmpdir / "repo"
        _prepare_repo(repo, extra_patterns)
        for layer in image.layers:
            dest = image.extract_layer(layer, tmpdir / f"layer-{layer.index}")
            for rel, line, text in scan_directory(dest, repo, timeout):
                lf = visibility.get((layer.index, rel))
                token = TOKEN.search(text)
                secret = token.group(0) if token else text.strip()
                findings.append(SecretFinding(
                    rule_id="git-secrets",
                    description="git-secrets prohibited pattern",
                    severity="high",
                    kind="credential",
                    source="layer-file",
                    preview=redact(secret),
                    secret_sha256=hashlib.sha256(secret.encode()).hexdigest(),
                    path=rel,
                    line=line,
                    layer_index=layer.index,
                    layer_digest=layer.digest,
                    visible_in_final=lf.visible if lf else True,
                    deleted_in_layer=lf.deleted_in if lf else None,
                    shadowed_in_layer=lf.shadowed_in if lf else None,
                ))
    return findings
