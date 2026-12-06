"""Layer-by-layer access to container images.

Supported inputs
----------------
* ``docker save`` archives (``manifest.json`` + per-layer tarballs; Docker >= 25
  writes an OCI layout inside the same tarball, which is also handled);
* OCI image layouts, either as a directory or as a tarball
  (``oci-layout`` + ``index.json`` + ``blobs/sha256/...``).

Why layer-by-layer?  Layers are immutable.  ``RUN rm /root/.ssh/id_rsa`` in a
later layer only adds a *whiteout* entry; the key is still inside the earlier
layer tarball and is extracted by anyone who pulls the image.  Scanning only
the merged (final) filesystem therefore misses it.  :class:`ImageArchive`
exposes every file of every layer together with its visibility in the final
filesystem (visible / deleted by a whiteout / shadowed by a later copy).
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import posixpath
import tarfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

WHITEOUT_PREFIX = ".wh."
OPAQUE_MARKER = ".wh..wh..opq"

MEDIA_OCI_INDEX = "application/vnd.oci.image.index.v1+json"
MEDIA_DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"


class ImageFormatError(ValueError):
    """Raised when an archive is not a recognised image format."""


def normalize(path: str) -> str:
    """Normalize a tar member name to a relative POSIX path ('./a/../b' -> 'b')."""
    p = path
    while p.startswith("./"):
        p = p[2:]
    p = posixpath.normpath("/" + p).lstrip("/")
    return "" if p == "." else p


# --------------------------------------------------------------------------
# storage backends: a directory or a tarball
# --------------------------------------------------------------------------
class _Store:
    def exists(self, name: str) -> bool: ...
    def open(self, name: str) -> IO[bytes]: ...
    def read(self, name: str) -> bytes:
        with self.open(name) as fh:
            return fh.read()
    def close(self) -> None: ...


class _DirStore(_Store):
    def __init__(self, root: Path) -> None:
        self.root = root

    def exists(self, name: str) -> bool:
        return (self.root / name).is_file()

    def open(self, name: str) -> IO[bytes]:
        return open(self.root / name, "rb")


class _TarStore(_Store):
    def __init__(self, path: Path) -> None:
        self.tar = tarfile.open(path, "r:*")
        self.members = {normalize(m.name): m for m in self.tar.getmembers() if m.isfile()}

    def exists(self, name: str) -> bool:
        return normalize(name) in self.members

    def open(self, name: str) -> IO[bytes]:
        member = self.members.get(normalize(name))
        if member is None:
            raise FileNotFoundError(name)
        fh = self.tar.extractfile(member)
        if fh is None:
            raise FileNotFoundError(name)
        return fh

    def close(self) -> None:
        self.tar.close()


# --------------------------------------------------------------------------
# data model
# --------------------------------------------------------------------------
@dataclass
class HistoryEntry:
    created_by: str
    created: str | None = None
    empty_layer: bool = False
    comment: str | None = None


@dataclass
class Layer:
    index: int
    digest: str  # sha256:<hex> of the stored blob (compressed or not)
    blob: str  # path of the blob inside the store
    diff_id: str | None = None
    created_by: str | None = None
    size: int = 0


@dataclass
class LayerFile:
    layer: int
    path: str
    size: int
    mode: int
    is_symlink: bool = False
    link_target: str | None = None
    deleted_in: int | None = None  # index of the layer whose whiteout removed it
    shadowed_in: int | None = None  # index of a later layer that overwrote it

    @property
    def visible(self) -> bool:
        return self.deleted_in is None and self.shadowed_in is None


@dataclass
class ImageConfig:
    env: list[str] = field(default_factory=list)
    labels: dict[str, str] = field(default_factory=dict)
    entrypoint: list[str] = field(default_factory=list)
    cmd: list[str] = field(default_factory=list)
    user: str = ""
    working_dir: str = ""
    exposed_ports: list[str] = field(default_factory=list)
    history: list[HistoryEntry] = field(default_factory=list)
    os: str = "linux"
    architecture: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> ImageConfig:
        c = data.get("config") or data.get("container_config") or {}
        hist = [
            HistoryEntry(
                created_by=h.get("created_by", ""),
                created=h.get("created"),
                empty_layer=bool(h.get("empty_layer", False)),
                comment=h.get("comment"),
            )
            for h in data.get("history", []) or []
        ]
        return cls(
            env=list(c.get("Env") or []),
            labels=dict(c.get("Labels") or {}),
            entrypoint=list(c.get("Entrypoint") or []),
            cmd=list(c.get("Cmd") or []),
            user=c.get("User") or "",
            working_dir=c.get("WorkingDir") or "",
            exposed_ports=sorted((c.get("ExposedPorts") or {}).keys()),
            history=hist,
            os=data.get("os", "linux"),
            architecture=data.get("architecture", ""),
            raw=data,
        )


# --------------------------------------------------------------------------
# archive
# --------------------------------------------------------------------------
class ImageArchive:
    """A container image opened for layer-level inspection."""

    def __init__(self, store: _Store, config_name: str, layer_blobs: list[str],
                 repo_tags: list[str], manifest_digest: str | None = None) -> None:
        self._store = store
        self.repo_tags = repo_tags
        self.manifest_digest = manifest_digest
        config_bytes = store.read(config_name)
        self.config_digest = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
        self.config = ImageConfig.from_json(json.loads(config_bytes))
        diff_ids = (self.config.raw.get("rootfs") or {}).get("diff_ids") or []
        non_empty = [h for h in self.config.history if not h.empty_layer]
        self.layers: list[Layer] = []
        for i, blob in enumerate(layer_blobs):
            digest = _digest_from_blob_name(blob) or _hash_member(store, blob)
            self.layers.append(Layer(
                index=i,
                digest=digest,
                blob=blob,
                diff_id=diff_ids[i] if i < len(diff_ids) else None,
                created_by=non_empty[i].created_by if i < len(non_empty) else None,
            ))
        self._index: list[LayerFile] | None = None

    # -- construction ---------------------------------------------------
    @classmethod
    def open(cls, path: str | os.PathLike[str]) -> ImageArchive:
        p = Path(path)
        store: _Store = _DirStore(p) if p.is_dir() else _TarStore(p)
        try:
            if store.exists("index.json") and store.exists("oci-layout"):
                return cls._from_oci(store)
            if store.exists("manifest.json"):
                return cls._from_docker_save(store)
        except Exception:
            store.close()
            raise
        store.close()
        raise ImageFormatError(f"{path}: neither a docker-save archive nor an OCI layout")

    @classmethod
    def _from_docker_save(cls, store: _Store) -> ImageArchive:
        manifest = json.loads(store.read("manifest.json"))
        if not manifest:
            raise ImageFormatError("empty manifest.json")
        entry = manifest[0]
        return cls(store, entry["Config"], list(entry["Layers"]), list(entry.get("RepoTags") or []))

    @classmethod
    def _from_oci(cls, store: _Store, platform: str = "linux/amd64") -> ImageArchive:
        index = json.loads(store.read("index.json"))
        desc = _pick_manifest(store, index, platform)
        manifest_name = _blob_path(desc["digest"])
        manifest = json.loads(store.read(manifest_name))
        if manifest.get("mediaType") in (MEDIA_OCI_INDEX, MEDIA_DOCKER_LIST) or "manifests" in manifest:
            desc = _pick_manifest(store, manifest, platform)
            manifest_name = _blob_path(desc["digest"])
            manifest = json.loads(store.read(manifest_name))
        tags = []
        ann = desc.get("annotations") or {}
        if "org.opencontainers.image.ref.name" in ann:
            tags.append(ann["org.opencontainers.image.ref.name"])
        return cls(
            store,
            _blob_path(manifest["config"]["digest"]),
            [_blob_path(layer["digest"]) for layer in manifest["layers"]],
            tags,
            manifest_digest=desc["digest"],
        )

    def close(self) -> None:
        self._store.close()

    def __enter__(self) -> ImageArchive:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- layer access ---------------------------------------------------
    @contextlib.contextmanager
    def _open_layer(self, layer: Layer) -> Iterator[tarfile.TarFile]:
        raw = self._store.open(layer.blob)
        try:
            head = raw.read(4)
            raw.seek(0)
            if head[:4] == b"\x28\xb5\x2f\xfd":
                raise ImageFormatError(f"layer {layer.digest}: zstd-compressed layers are not supported")
            with tarfile.open(fileobj=raw, mode="r:*") as tar:
                yield tar
        finally:
            raw.close()

    def iter_layer(self, layer: Layer) -> Iterator[tuple[tarfile.TarInfo, str]]:
        """Yield (member, normalized path) for every entry in one layer."""
        with self._open_layer(layer) as tar:
            for member in tar:
                yield member, normalize(member.name)

    def read_member(self, layer: Layer, path: str, limit: int | None = None) -> bytes:
        with self._open_layer(layer) as tar:
            for member in tar:
                if normalize(member.name) == path and member.isfile():
                    fh = tar.extractfile(member)
                    if fh is None:
                        return b""
                    return fh.read(limit) if limit else fh.read()
        raise FileNotFoundError(f"{path} not in layer {layer.index}")

    def iter_file_contents(self, max_size: int) -> Iterator[tuple[LayerFile, bytes]]:
        """Yield every regular file (any layer) whose size <= max_size, with its bytes."""
        index = {(f.layer, f.path): f for f in self.files()}
        for layer in self.layers:
            with self._open_layer(layer) as tar:
                for member in tar:
                    if not member.isfile() or member.size > max_size:
                        continue
                    path = normalize(member.name)
                    if posixpath.basename(path).startswith(WHITEOUT_PREFIX):
                        continue
                    lf = index.get((layer.index, path))
                    fh = tar.extractfile(member)
                    if lf is None or fh is None:
                        continue
                    yield lf, fh.read()

    # -- filesystem model ----------------------------------------------
    def files(self) -> list[LayerFile]:
        """Every file entry in every layer, annotated with final visibility."""
        if self._index is not None:
            return self._index
        added: list[dict[str, LayerFile]] = []
        deletions: list[set[str]] = []
        opaque: list[set[str]] = []
        for layer in self.layers:
            a: dict[str, LayerFile] = {}
            d: set[str] = set()
            o: set[str] = set()
            for member, path in self.iter_layer(layer):
                base = posixpath.basename(path)
                parent = posixpath.dirname(path)
                if base == OPAQUE_MARKER:
                    o.add(parent)
                    continue
                if base.startswith(WHITEOUT_PREFIX):
                    d.add(posixpath.join(parent, base[len(WHITEOUT_PREFIX):]))
                    continue
                if member.isfile() or member.issym() or member.islnk():
                    a[path] = LayerFile(
                        layer=layer.index,
                        path=path,
                        size=member.size,
                        mode=member.mode,
                        is_symlink=member.issym(),
                        link_target=member.linkname or None,
                    )
            layer.size = sum(f.size for f in a.values())
            added.append(a)
            deletions.append(d)
            opaque.append(o)

        result: list[LayerFile] = []
        for i, layer_files in enumerate(added):
            for path, lf in layer_files.items():
                ancestors = _ancestors(path)
                for j in range(i + 1, len(added)):
                    if path in added[j]:
                        lf.shadowed_in = j
                        break
                    if path in deletions[j] or any(a in deletions[j] for a in ancestors):
                        lf.deleted_in = j
                        break
                    if any(a in opaque[j] for a in ancestors):
                        lf.deleted_in = j
                        break
                result.append(lf)
        self._index = result
        return result

    def final_view(self) -> dict[str, LayerFile]:
        """Merged filesystem: path -> the visible file entry."""
        return {f.path: f for f in self.files() if f.visible}

    def read_final(self, path: str, limit: int | None = None) -> bytes | None:
        f = self.final_view().get(normalize(path))
        if f is None or f.is_symlink:
            return None
        return self.read_member(self.layers[f.layer], f.path, limit)

    def iter_final(self, predicate) -> Iterator[tuple[LayerFile, bytes]]:
        """Yield (file, bytes) for visible files whose path matches *predicate*."""
        wanted: dict[int, dict[str, LayerFile]] = {}
        for path, f in self.final_view().items():
            if not f.is_symlink and predicate(path):
                wanted.setdefault(f.layer, {})[path] = f
        for layer_idx, paths in sorted(wanted.items()):
            with self._open_layer(self.layers[layer_idx]) as tar:
                for member in tar:
                    path = normalize(member.name)
                    if path in paths and member.isfile():
                        fh = tar.extractfile(member)
                        if fh is not None:
                            yield paths[path], fh.read()

    def summary(self) -> dict[str, Any]:
        return {
            "repo_tags": self.repo_tags,
            "config_digest": self.config_digest,
            "manifest_digest": self.manifest_digest,
            "layers": [{"index": layer.index, "digest": layer.digest, "created_by": layer.created_by}
                       for layer in self.layers],
            "os": self.config.os,
            "architecture": self.config.architecture,
            "user": self.config.user,
        }

    def extract_layer(self, layer: Layer, dest: str | os.PathLike[str]) -> Path:
        """Safely extract one layer (no absolute paths, no traversal, no devices)."""
        root = Path(dest).resolve()
        root.mkdir(parents=True, exist_ok=True)
        with self._open_layer(layer) as tar:
            for member in tar:
                path = normalize(member.name)
                base = posixpath.basename(path)
                if not path or base.startswith(WHITEOUT_PREFIX):
                    continue
                target = (root / path).resolve()
                if not str(target).startswith(str(root)):
                    continue
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    fh = tar.extractfile(member)
                    if fh is not None:
                        target.write_bytes(fh.read())
        return root


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _ancestors(path: str) -> list[str]:
    parts = path.split("/")
    return ["/".join(parts[:k]) for k in range(1, len(parts))]


def _blob_path(digest: str) -> str:
    algo, _, hexd = digest.partition(":")
    return f"blobs/{algo}/{hexd}"


def _digest_from_blob_name(name: str) -> str | None:
    parts = normalize(name).split("/")
    if len(parts) == 3 and parts[0] == "blobs" and len(parts[2]) == 64:
        return f"{parts[1]}:{parts[2]}"
    return None


def _hash_member(store: _Store, name: str) -> str:
    h = hashlib.sha256()
    with store.open(name) as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return "sha256:" + h.hexdigest()


def _pick_manifest(store: _Store, index: dict[str, Any], platform: str) -> dict[str, Any]:
    manifests = index.get("manifests") or []
    if not manifests:
        raise ImageFormatError("index has no manifests")
    os_name, _, arch = platform.partition("/")
    for m in manifests:
        p = m.get("platform") or {}
        if p.get("os") == os_name and p.get("architecture") == arch:
            return m
    return manifests[0]


def build_layer_tar(files: dict[str, bytes | None], gzip_layer: bool = False) -> bytes:
    """Build a layer tarball in memory (``None`` value => whiteout for that path).

    Used by tests, examples and the synthetic-image generator.
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz" if gzip_layer else "w") as tar:
        for path, content in files.items():
            if content is None:
                parent, base = posixpath.split(path)
                info = tarfile.TarInfo(posixpath.join(parent, WHITEOUT_PREFIX + base))
                info.size = 0
                tar.addfile(info, io.BytesIO(b""))
                continue
            info = tarfile.TarInfo(path)
            info.size = len(content)
            info.mode = 0o600 if "ssh" in path or path.endswith((".pem", ".key")) else 0o644
            tar.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def build_docker_save(dest: str | os.PathLike[str], layers: list[dict[str, bytes | None]],
                      config: dict[str, Any] | None = None, repo_tag: str = "example/app:latest",
                      history: list[str] | None = None) -> Path:
    """Write a minimal ``docker save``-format archive (for tests and demos)."""
    layer_blobs = [build_layer_tar(files) for files in layers]
    diff_ids = ["sha256:" + hashlib.sha256(b).hexdigest() for b in layer_blobs]
    hist = [{"created_by": h} for h in (history or [f"layer {i}" for i in range(len(layers))])]
    cfg = {
        "architecture": "amd64",
        "os": "linux",
        "config": config or {},
        "rootfs": {"type": "layers", "diff_ids": diff_ids},
        "history": hist,
    }
    cfg_bytes = json.dumps(cfg).encode()
    cfg_name = hashlib.sha256(cfg_bytes).hexdigest() + ".json"
    out = Path(dest)
    with tarfile.open(out, "w") as tar:
        def add(name: str, data: bytes) -> None:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))

        names = []
        for i, blob in enumerate(layer_blobs):
            name = f"layer{i}/layer.tar"
            add(name, blob)
            names.append(name)
        add(cfg_name, cfg_bytes)
        add("manifest.json", json.dumps([{"Config": cfg_name, "RepoTags": [repo_tag], "Layers": names}]).encode())
    return out
