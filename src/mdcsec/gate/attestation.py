"""Signed migration attestations.

The source MDC signs a statement binding *what* was checked (image config
digest, layer digests, model/dataset chunk-manifest roots) to *the result*
(decision + scan summary) and *the route* (source -> target MDC), with a
validity window and a nonce.  The destination re-verifies the signature
against its trust store and re-computes the digests of what actually
arrived before admitting the workload.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from typing import Any

from ..common.crypto import SigningKey, TrustStore

ATTESTATION_TYPE = "mdcsec.io/migration-attestation/v1"


class AttestationError(ValueError):
    pass


@dataclass
class Attestation:
    service: str
    image_ref: str
    config_digest: str
    layer_digests: list[str]
    source_mdc: str
    target_mdc: str
    decision: str
    scan_summary: dict[str, Any]
    dataset_version: str = "0"
    artifacts: dict[str, str] = field(default_factory=dict)  # name -> chunk-manifest merkle root
    issued_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    nonce: str = field(default_factory=lambda: secrets.token_hex(12))
    type: str = ATTESTATION_TYPE

    def payload(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_payload(cls, p: Mapping[str, Any]) -> Attestation:
        if p.get("type") != ATTESTATION_TYPE:
            raise AttestationError(f"unexpected attestation type {p.get('type')!r}")
        return cls(**{k: p[k] for k in cls.__dataclass_fields__ if k in p})


def sign_attestation(att: Attestation, key: SigningKey, ttl_s: float = 3600.0) -> dict[str, Any]:
    if not att.expires_at:
        att.expires_at = att.issued_at + ttl_s
    return key.sign(att.payload())


@dataclass
class AttestationCheck:
    ok: bool
    signer: str | None
    attestation: Attestation | None
    problems: list[str]


def verify_attestation(envelope: Mapping[str, Any], trust: TrustStore, *, expected_target: str | None = None,
                       config_digest: str | None = None, layer_digests: list[str] | None = None,
                       artifacts: Mapping[str, str] | None = None, now: float | None = None,
                       seen_nonces: set[str] | None = None) -> AttestationCheck:
    problems: list[str] = []
    if not isinstance(envelope, Mapping) or "payload" not in envelope:
        return AttestationCheck(False, None, None, ["no attestation provided"])
    signer = trust.owner_of(envelope)
    if signer is None:
        return AttestationCheck(False, None, None, ["signature does not verify against any trusted MDC key"])
    try:
        att = Attestation.from_payload(envelope["payload"])
    except (AttestationError, KeyError, TypeError) as exc:
        return AttestationCheck(False, signer, None, [f"malformed attestation: {exc}"])
    now = time.time() if now is None else now
    if now > att.expires_at:
        problems.append("attestation expired")
    if att.issued_at > now + 300:
        problems.append("attestation issued in the future (clock skew > 5 min)")
    if signer != att.source_mdc:
        problems.append(f"signed by {signer} but claims source {att.source_mdc}")
    if expected_target and att.target_mdc != expected_target:
        problems.append(f"attestation is for {att.target_mdc}, not {expected_target}")
    if att.decision != "allow":
        problems.append(f"source gate decision was {att.decision}")
    if config_digest and att.config_digest != config_digest:
        problems.append("image config digest differs from the attested image")
    if layer_digests is not None and list(layer_digests) != list(att.layer_digests):
        problems.append("image layers differ from the attested layers")
    for name, root in (artifacts or {}).items():
        if att.artifacts.get(name) != root:
            problems.append(f"artifact {name} differs from the attested chunk manifest")
    if seen_nonces is not None:
        if att.nonce in seen_nonces:
            problems.append("attestation nonce replayed")
        else:
            seen_nonces.add(att.nonce)
    return AttestationCheck(not problems, signer, att, problems)
