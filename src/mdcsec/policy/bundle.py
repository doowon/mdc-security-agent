"""Signed policy bundles.

A bundle is a gzip'd tarball of policy files plus a manifest listing every
file with its SHA-256.  The manager's policy key signs the manifest; the
*policy hash* -- SHA-256 of the canonical manifest -- is what agents report in
their heartbeats, so the manager can see at a glance which MDC is running an
out-of-date or modified policy set.
"""

from __future__ import annotations

import hashlib
import io
import tarfile
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from ..common.crypto import SigningKey, VerifyKey
from ..common.events import canonical_json


def policy_hash(manifest: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(dict(manifest))).hexdigest()


def _safe_name(name: str) -> bool:
    p = PurePosixPath(name)
    return not p.is_absolute() and ".." not in p.parts and name == str(p)


def build_bundle(files: Mapping[str, bytes], version: str, key: SigningKey,
                 metadata: Mapping[str, Any] | None = None) -> tuple[bytes, dict[str, Any], dict[str, Any], str]:
    """Return (bundle bytes, manifest, signature envelope, policy hash)."""
    for name in files:
        if not _safe_name(name):
            raise ValueError(f"unsafe file name in bundle: {name!r}")
    manifest = {
        "version": version,
        "created_at": int(time.time()),
        "files": [{"path": n, "sha256": hashlib.sha256(files[n]).hexdigest(), "size": len(files[n])}
                  for n in sorted(files)],
        "metadata": dict(metadata or {}),
        "generator": "mdcsec.policy",
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name in sorted(files):
            info = tarfile.TarInfo(name)
            info.size = len(files[name])
            info.mtime = manifest["created_at"]
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(files[name]))
    envelope = key.sign(manifest)
    return buf.getvalue(), manifest, envelope, policy_hash(manifest)


@dataclass
class BundleCheck:
    ok: bool
    policy_hash: str
    problems: list[str] = field(default_factory=list)
    files: dict[str, bytes] = field(default_factory=dict)


def verify_bundle(bundle: bytes, manifest: Mapping[str, Any], envelope: Mapping[str, Any],
                  key: VerifyKey) -> BundleCheck:
    problems: list[str] = []
    phash = policy_hash(manifest)
    if canonical_json(dict(envelope.get("payload") or {})) != canonical_json(dict(manifest)):
        problems.append("signature envelope does not cover this manifest")
    if not key.verify(envelope):
        problems.append("manifest signature invalid")
    files: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(bundle), mode="r:gz") as tar:
            for member in tar:
                if not member.isfile() or not _safe_name(member.name):
                    problems.append(f"unexpected entry {member.name!r}")
                    continue
                fh = tar.extractfile(member)
                files[member.name] = fh.read() if fh else b""
    except (tarfile.TarError, OSError) as exc:
        problems.append(f"bundle is not a valid tar.gz: {exc}")
    listed = {f["path"]: f for f in manifest.get("files") or []}
    for path, meta in listed.items():
        data = files.get(path)
        if data is None:
            problems.append(f"{path} listed in manifest but missing from bundle")
        elif hashlib.sha256(data).hexdigest() != meta["sha256"]:
            problems.append(f"{path} content does not match manifest hash")
    for extra in set(files) - set(listed):
        problems.append(f"{extra} present in bundle but not in manifest")
    return BundleCheck(not problems, phash, problems, files if not problems else {})


def extract_bundle(check: BundleCheck, dest: str | Path) -> list[Path]:
    if not check.ok:
        raise ValueError("refusing to extract an unverified bundle")
    root = Path(dest).resolve()
    written = []
    for name, data in check.files.items():
        target = (root / name).resolve()
        if not str(target).startswith(str(root)):
            raise ValueError(f"path escapes destination: {name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        written.append(target)
    (root / "POLICY_HASH").write_text(check.policy_hash + "\n")
    return written
