"""Signing helpers for attestations, policy bundles and route updates.

Ed25519 is used for component keys (MDC gate keys, the manager's policy key).
Signed envelopes have the shape::

    {"payload": {...}, "key_id": "<16 hex>", "alg": "Ed25519", "signature": "<base64>"}

The signature covers the canonical JSON encoding of ``payload``.
"""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .events import canonical_json

ALG = "Ed25519"
CHUNK = 1 << 20


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | os.PathLike[str]) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


@dataclass
class SigningKey:
    private_key: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> SigningKey:
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def load(cls, path: str | os.PathLike[str], password: bytes | None = None) -> SigningKey:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=password)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError(f"{path} is not an Ed25519 private key")
        return cls(key)

    def save(self, path: str | os.PathLike[str], password: bytes | None = None) -> None:
        enc = (
            serialization.BestAvailableEncryption(password)
            if password
            else serialization.NoEncryption()
        )
        pem = self.private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)
        p = Path(path)
        p.write_bytes(pem)
        os.chmod(p, 0o600)

    @property
    def public(self) -> VerifyKey:
        return VerifyKey(self.private_key.public_key())

    @property
    def key_id(self) -> str:
        return key_id(self.private_key.public_key())

    def sign(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        sig = self.private_key.sign(canonical_json(dict(payload)))
        return {
            "payload": dict(payload),
            "key_id": self.key_id,
            "alg": ALG,
            "signature": base64.b64encode(sig).decode(),
        }

    def sign_bytes(self, data: bytes) -> str:
        return base64.b64encode(self.private_key.sign(data)).decode()


@dataclass
class VerifyKey:
    public_key: Ed25519PublicKey

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> VerifyKey:
        return cls.from_pem(Path(path).read_bytes())

    @classmethod
    def from_pem(cls, pem: bytes) -> VerifyKey:
        key = serialization.load_pem_public_key(pem)
        if not isinstance(key, Ed25519PublicKey):
            raise TypeError("not an Ed25519 public key")
        return cls(key)

    def to_pem(self) -> bytes:
        return self.public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def save(self, path: str | os.PathLike[str]) -> None:
        Path(path).write_bytes(self.to_pem())

    @property
    def key_id(self) -> str:
        return key_id(self.public_key)

    def verify(self, envelope: Mapping[str, Any]) -> bool:
        if envelope.get("alg") != ALG or envelope.get("key_id") != self.key_id:
            return False
        try:
            self.public_key.verify(base64.b64decode(envelope["signature"]), canonical_json(envelope["payload"]))
            return True
        except (InvalidSignature, KeyError, ValueError):
            return False

    def verify_bytes(self, data: bytes, signature_b64: str) -> bool:
        try:
            self.public_key.verify(base64.b64decode(signature_b64), data)
            return True
        except (InvalidSignature, ValueError):
            return False


class TrustStore:
    """Maps key ids to verify keys (e.g. one per MDC gate, one for the manager)."""

    def __init__(self) -> None:
        self._keys: dict[str, tuple[str, VerifyKey]] = {}

    def add(self, name: str, key: VerifyKey) -> None:
        self._keys[key.key_id] = (name, key)

    @classmethod
    def from_directory(cls, path: str | os.PathLike[str]) -> TrustStore:
        """Load every ``<name>.pub.pem`` file in *path*."""
        store = cls()
        for f in sorted(Path(path).glob("*.pub.pem")):
            store.add(f.name.removesuffix(".pub.pem"), VerifyKey.load(f))
        return store

    def owner_of(self, envelope: Mapping[str, Any]) -> str | None:
        """Return the trusted signer name if *envelope* verifies, else None."""
        entry = self._keys.get(str(envelope.get("key_id")))
        if entry and entry[1].verify(envelope):
            return entry[0]
        return None

    def __len__(self) -> int:
        return len(self._keys)
