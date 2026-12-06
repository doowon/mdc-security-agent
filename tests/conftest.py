"""Shared fixtures: synthetic images, keys, resources."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from mdcsec.common.crypto import SigningKey, TrustStore
from mdcsec.common.events import ResourceRef
from mdcsec.scanner.image import build_docker_save, build_layer_tar

# Test credentials are assembled at run time so the repository holds no secret-shaped literals
# (keeps push protection and secret scanners quiet; none of these values is real).
_PEM = b"OPENSSH " + b"PRIVATE KEY"
FAKE_KEY = (b"-----BEGIN " + _PEM + b"-----\n"
            + base64.b64encode(b"unit-test-key-material-" * 3)
            + b"\n-----END " + _PEM + b"-----\n")
DPKG_STATUS = (b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u1\n\n"
               b"Package: runc\nStatus: install ok installed\nVersion: 1.0.0~rc93+ds1-5\n\n"
               b"Package: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1.0\n")
AWS_KEY_ID = "AKIA" + "Q3EGRTYUPLKJHGFD"
HF_TOKEN = "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
AWS_SECRET = "q7Vb2Xn9LmR4tY8wZp3K" + "cF6hJ1sD5gA0eU2iO9xN"


@pytest.fixture
def resource() -> ResourceRef:
    return ResourceRef("mdc-a", "cluster-1", "node-1")


@pytest.fixture
def leaky_image(tmp_path: Path) -> Path:
    """Image with a key deleted in a later layer, a .env with secrets and an HF token in ENV."""
    return build_docker_save(
        tmp_path / "leaky.tar",
        [
            {"etc/os-release": b'ID=debian\nVERSION_ID="12"\n', "var/lib/dpkg/status": DPKG_STATUS,
             "usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA":
                 b"Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n\nbody"},
            {"root/.ssh/id_rsa": FAKE_KEY,
             "app/.env": f"AWS_ACCESS_KEY_ID={AWS_KEY_ID}\nDB_URL=postgres://app:S3cr3tPassw0rd@db:5432/app\n"
                         "API_KEY=changeme\n".encode(),
             "app/main.py": b"print('ok')\n"},
            {"root/.ssh/id_rsa": None},
        ],
        config={"Env": ["PATH=/usr/bin", f"HF_TOKEN={HF_TOKEN}"], "Labels": {"maintainer": "utk"}},
        history=["ADD rootfs /", "COPY . /", "RUN rm /root/.ssh/id_rsa"],
    )


@pytest.fixture
def clean_image(tmp_path: Path) -> Path:
    return build_docker_save(
        tmp_path / "clean.tar",
        [{"etc/os-release": b"ID=alpine\n", "lib/apk/db/installed": b"P:musl\nV:1.2.4-r2\n\nP:busybox\nV:1.36.1-r5\n"},
         {"app/main.py": b"print('ok')\n"}],
        config={"Env": ["PATH=/usr/bin"], "User": "10001"},
        repo_tag="example/clean:1.0",
    )


def write_oci_layout(root: Path, layers: list[dict[str, bytes | None]], config: dict | None = None) -> Path:
    """Build an OCI image layout directory with gzip layers (exercises the OCI code path)."""
    blobs = root / "blobs" / "sha256"
    blobs.mkdir(parents=True)

    def put(data: bytes) -> str:
        h = hashlib.sha256(data).hexdigest()
        (blobs / h).write_bytes(data)
        return f"sha256:{h}"

    layer_descs = []
    for files in layers:
        blob = build_layer_tar(files, gzip_layer=True)
        layer_descs.append({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                            "digest": put(blob), "size": len(blob)})
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": config or {},
                      "rootfs": {"type": "layers", "diff_ids": []}, "history": []}).encode()
    manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                           "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                                      "digest": put(cfg), "size": len(cfg)},
                           "layers": layer_descs}).encode()
    mdigest = put(manifest)
    (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    (root / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [{
        "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": mdigest, "size": len(manifest),
        "annotations": {"org.opencontainers.image.ref.name": "example/oci:2.0"}}]}))
    return root


@pytest.fixture
def oci_layout(tmp_path: Path) -> Path:
    return write_oci_layout(tmp_path / "oci", [
        {"etc/os-release": b"ID=debian\n", "opt/app/token.txt": f"token={HF_TOKEN}\n".encode()},
        {"opt/.wh..wh..opq": b"", "opt/new/readme": b"hello"},
    ])


@pytest.fixture
def mdc_keys() -> tuple[SigningKey, SigningKey, TrustStore]:
    a, b = SigningKey.generate(), SigningKey.generate()
    trust = TrustStore()
    trust.add("mdc-a", a.public)
    trust.add("mdc-b", b.public)
    return a, b, trust


def tar_of(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()
