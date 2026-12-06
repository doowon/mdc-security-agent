"""Dockerfile analysis and rule-based remediation.

Detects the build patterns that produce the image findings of the scanner
(secrets copied into layers, secrets in ENV/ARG, unpinned base images,
download-and-execute, root user) and rewrites the Dockerfile:

* ``COPY``/``ADD`` of secret files      -> removed; BuildKit ``--mount=type=secret`` hint
* ``ENV``/``ARG`` with secret values    -> removed; inject at run time (Kubernetes Secret)
* vulnerable/unpinned base image        -> bumped to a caller-supplied fixed tag
* missing ``USER``                       -> non-root ``USER 10001`` appended
"""

from __future__ import annotations

import difflib
import re
import shlex
from dataclasses import dataclass, field

SECRET_FILE = re.compile(
    r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519|\.env(\.\w+)?|credentials(\.json)?|\.npmrc|\.pypirc|"
    r"\.netrc|.*\.pem|.*\.key|.*\.p12|.*\.pfx|kubeconfig|\.docker/config\.json|service-account.*\.json)$")
SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api_?key|access_?key|private_?key|credential)")
PIPE_TO_SHELL = re.compile(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")


@dataclass
class Instruction:
    line: int  # 1-based first line
    end_line: int
    keyword: str
    args: str
    raw: str


@dataclass
class Issue:
    rule: str
    severity: str
    line: int
    message: str
    fixable: bool = True


@dataclass
class Remediation:
    original: str
    patched: str
    issues: list[Issue] = field(default_factory=list)
    applied: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.original != self.patched

    def diff(self, path: str = "Dockerfile") -> str:
        return "".join(difflib.unified_diff(self.original.splitlines(keepends=True),
                                            self.patched.splitlines(keepends=True),
                                            fromfile=f"a/{path}", tofile=f"b/{path}"))


def parse(text: str) -> list[Instruction]:
    out: list[Instruction] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        parts = [raw]
        while parts[-1].rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            parts.append(lines[i])
        joined = " ".join(p.rstrip().rstrip("\\").strip() for p in parts)
        keyword, _, args = joined.partition(" ")
        out.append(Instruction(start + 1, i + 1, keyword.upper(), args.strip(), "\n".join(parts)))
        i += 1
    return out


def _copy_sources(args: str) -> list[str]:
    try:
        tokens = shlex.split(args)
    except ValueError:
        tokens = args.split()
    tokens = [t for t in tokens if not t.startswith("--")]
    if tokens and tokens[0].startswith("["):
        return []
    return tokens[:-1]


def _env_pairs(args: str) -> list[tuple[str, str]]:
    if "=" not in args:
        name, _, value = args.partition(" ")
        return [(name, value.strip())]
    try:
        return [tuple(t.split("=", 1)) for t in shlex.split(args) if "=" in t]  # type: ignore[misc]
    except ValueError:
        return []


def lint(text: str) -> list[Issue]:
    ins = parse(text)
    issues: list[Issue] = []
    has_user = False
    for inst in ins:
        if inst.keyword == "FROM":
            image = inst.args.split()[0] if inst.args else ""
            if "@sha256:" not in image and (":" not in image.split("/")[-1] or image.endswith(":latest")):
                issues.append(Issue("unpinned-base", "medium", inst.line, f"base image {image} is not pinned"))
        elif inst.keyword in ("COPY", "ADD"):
            for src in _copy_sources(inst.args):
                if SECRET_FILE.search(src.rstrip("/")):
                    issues.append(Issue("secret-copied", "critical", inst.line,
                                        f"{inst.keyword} of secret file {src} bakes it into an image layer"))
            if inst.keyword == "ADD" and re.search(r"https?://", inst.args):
                issues.append(Issue("remote-add", "medium", inst.line, "ADD from URL without checksum", False))
        elif inst.keyword in ("ENV", "ARG"):
            for name, value in _env_pairs(inst.args):
                if SECRET_NAME.search(name) and value:
                    issues.append(Issue(f"secret-in-{inst.keyword.lower()}", "high", inst.line,
                                        f"{inst.keyword} {name} carries a secret value (visible in image history)"))
        elif inst.keyword == "RUN":
            if PIPE_TO_SHELL.search(inst.args):
                issues.append(Issue("pipe-to-shell", "high", inst.line,
                                    "download piped to a shell (unverified code execution at build)", False))
            if re.search(r"\b(chmod\s+(-R\s+)?777)\b", inst.args):
                issues.append(Issue("world-writable", "medium", inst.line, "chmod 777", False))
        elif inst.keyword == "USER":
            has_user = inst.args.strip() not in ("root", "0", "0:0")
    if not has_user:
        issues.append(Issue("runs-as-root", "medium", len(text.splitlines()), "no non-root USER instruction"))
    return issues


def remediate(text: str, base_image_fix: str | None = None, user: str = "10001") -> Remediation:
    ins = parse(text)
    issues = lint(text)
    lines = text.splitlines()
    replacement: dict[int, list[str]] = {}  # first line -> new lines; other lines of the instruction dropped
    applied: list[str] = []
    last_from = max((i for i in ins if i.keyword == "FROM"), key=lambda i: i.line, default=None)
    for inst in ins:
        if inst.keyword == "FROM" and base_image_fix and inst is last_from:
            parts = inst.args.split()
            old = parts[0]
            parts[0] = base_image_fix
            replacement[inst.line] = [f"FROM {' '.join(parts)}"]
            applied.append(f"base image {old} -> {base_image_fix}")
        elif inst.keyword in ("COPY", "ADD"):
            srcs = _copy_sources(inst.args)
            secret = [s for s in srcs if SECRET_FILE.search(s.rstrip("/"))]
            if secret:
                keep = [s for s in srcs if s not in secret]
                new = [f"# mdcsec: removed secret file(s) {', '.join(secret)} from the image;",
                       "# use `RUN --mount=type=secret,id=<name>` at build time or a Kubernetes Secret at run time"]
                if keep:
                    dest = shlex.split(inst.args)[-1]
                    flags = [t for t in shlex.split(inst.args) if t.startswith("--")]
                    new.append(" ".join([inst.keyword, *flags, *keep, dest]))
                replacement[inst.line] = new
                applied.append(f"removed {', '.join(secret)} from {inst.keyword} (line {inst.line})")
        elif inst.keyword in ("ENV", "ARG"):
            pairs = _env_pairs(inst.args)
            secret = [(n, v) for n, v in pairs if SECRET_NAME.search(n) and v]
            if secret:
                keep = [(n, v) for n, v in pairs if (n, v) not in secret]
                new = [f"# mdcsec: {inst.keyword} {', '.join(n for n, _ in secret)} removed; "
                       "inject at run time from a Kubernetes Secret (envFrom/secretKeyRef)"]
                if keep:
                    new.append(f"{inst.keyword} " + " ".join(f"{n}={shlex.quote(v)}" for n, v in keep))
                replacement[inst.line] = new
                applied.append(f"removed secret {inst.keyword} {', '.join(n for n, _ in secret)} (line {inst.line})")
    out: list[str] = []
    skip_until = 0
    for idx, line in enumerate(lines, start=1):
        if idx <= skip_until:
            continue
        if idx in replacement:
            inst = next(i for i in ins if i.line == idx)
            out.extend(replacement[idx])
            skip_until = inst.end_line
        else:
            out.append(line)
    if any(i.rule == "runs-as-root" for i in issues):
        out += ["", "# mdcsec: run as an unprivileged user (required by the AI container policies)", f"USER {user}"]
        applied.append(f"added USER {user}")
    patched = "\n".join(out) + ("\n" if text.endswith("\n") or out else "")
    return Remediation(text, patched, issues, applied)


def suggest_base_fix(image: str, available_tags: list[str]) -> str | None:
    """Pick the newest tag with the same major.minor (e.g. python:3.11-slim -> python:3.11.9-slim)."""
    from ..scanner.versions import sort_versions

    name, _, tag = image.partition(":")
    m = re.match(r"(\d+)\.(\d+)", tag)
    if not m:
        return None
    suffix = tag[len(re.match(r"[\d.]+", tag).group(0)):]  # type: ignore[union-attr]
    candidates = [t for t in available_tags if t.startswith(f"{m.group(1)}.{m.group(2)}") and t.endswith(suffix)
                  and re.fullmatch(r"[\d.]+" + re.escape(suffix), t)]
    if not candidates:
        return None
    best = sort_versions([c[: len(c) - len(suffix)] if suffix else c for c in candidates])[-1]
    return f"{name}:{best}{suffix}"
