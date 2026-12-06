"""Migration security gate (report Figure 6): source pre-check, signed attestation, arrival check."""

from .attestation import Attestation, AttestationError, sign_attestation, verify_attestation
from .chunks import ChunkManifest, build_manifest, verify_file
from .gate import ArrivalResult, GateResult, MigrationGate

__all__ = [
    "ArrivalResult", "Attestation", "AttestationError", "ChunkManifest", "GateResult", "MigrationGate",
    "build_manifest", "sign_attestation", "verify_attestation", "verify_file",
]
