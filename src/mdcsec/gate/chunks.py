"""Chunk manifests for large model/dataset transfers between MDCs.

A file is split into fixed-size chunks; each chunk is hashed and the hashes
are folded into a Merkle root.  The root goes into the signed attestation;
the destination re-hashes what it received and can name exactly which chunks
were corrupted or truncated, so only those need to be re-sent.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CHUNK = 8 * 1024 * 1024


def merkle_root(leaves: Iterable[str]) -> str:
    level = [bytes.fromhex(h) for h in leaves]
    if not level:
        return hashlib.sha256(b"").hexdigest()
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()


@dataclass
class ChunkManifest:
    name: str
    size: int
    chunk_size: int
    chunks: list[str] = field(default_factory=list)
    root: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ChunkManifest:
        return cls(**d)


def _leaf(data: bytes) -> str:
    return hashlib.sha256(b"\x00" + data).hexdigest()


def build_manifest(path: str | os.PathLike[str], chunk_size: int = DEFAULT_CHUNK,
                   name: str | None = None) -> ChunkManifest:
    p = Path(path)
    chunks = []
    with open(p, "rb") as fh:
        for block in iter(lambda: fh.read(chunk_size), b""):
            chunks.append(_leaf(block))
    return ChunkManifest(name=name or p.name, size=p.stat().st_size, chunk_size=chunk_size,
                         chunks=chunks, root=merkle_root(chunks))


@dataclass
class ChunkCheck:
    ok: bool
    bad_chunks: list[int]
    size_ok: bool
    root: str


def verify_file(path: str | os.PathLike[str], manifest: ChunkManifest) -> ChunkCheck:
    received = build_manifest(path, manifest.chunk_size, manifest.name)
    bad = [i for i, h in enumerate(manifest.chunks) if i >= len(received.chunks) or received.chunks[i] != h]
    bad += list(range(len(manifest.chunks), len(received.chunks)))  # unexpected trailing data
    size_ok = received.size == manifest.size
    ok = not bad and size_ok and received.root == manifest.root
    return ChunkCheck(ok, sorted(set(bad)), size_ok, received.root)
