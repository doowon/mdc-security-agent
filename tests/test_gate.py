from __future__ import annotations

import copy
import os
import time

from mdcsec.common.crypto import SigningKey
from mdcsec.common.events import Category
from mdcsec.gate import ChunkManifest, MigrationGate
from mdcsec.gate.attestation import Attestation, sign_attestation, verify_attestation
from mdcsec.gate.chunks import build_manifest, merkle_root, verify_file
from mdcsec.scanner.image import build_docker_save


def test_merkle_root_properties():
    a, b, c = ("aa" * 32, "bb" * 32, "cc" * 32)
    assert merkle_root([a, b]) != merkle_root([b, a])
    assert merkle_root([a, b, c]) == merkle_root([a, b, c, c])  # odd level duplicates the last node
    assert len(merkle_root([])) == 64


def test_chunk_manifest_localizes_corruption(tmp_path):
    weights = tmp_path / "model.safetensors"
    weights.write_bytes(os.urandom(10_000))
    m = build_manifest(weights, chunk_size=1024)
    assert len(m.chunks) == 10
    assert verify_file(weights, m).ok
    data = bytearray(weights.read_bytes())
    data[5 * 1024 + 7] ^= 0xFF
    weights.write_bytes(bytes(data))
    chk = verify_file(weights, ChunkManifest.from_dict(m.to_dict()))
    assert not chk.ok and chk.bad_chunks == [5]
    weights.write_bytes(bytes(data[:3000]))
    chk = verify_file(weights, m)
    assert not chk.size_ok and chk.bad_chunks[0] == 2


def _gate(name, key, trust):
    return MigrationGate(name, key, trust)


def test_precheck_blocks_leaky_image_without_attestation(leaky_image, mdc_keys, resource):
    a, _, trust = mdc_keys
    res = _gate("mdc-a", a, trust).precheck("llm", leaky_image, "mdc-b")
    assert res.decision == "block" and res.envelope is None
    ev = _gate("mdc-a", a, trust).to_event(res, resource, "gate-a")
    assert ev.category is Category.MALICIOUS and ev.detail


def test_attested_migration_end_to_end(clean_image, tmp_path, mdc_keys):
    a, b, trust = mdc_keys
    weights = tmp_path / "w.bin"
    weights.write_bytes(os.urandom(5000))
    src, dst = _gate("mdc-a", a, trust), _gate("mdc-b", b, trust)
    res = src.precheck("llm", clean_image, "mdc-b", {"weights": weights})
    assert res.decision == "allow" and res.envelope
    manifests = {k: ChunkManifest.from_dict(m.to_dict()) for k, m in res.manifests.items()}

    ok = dst.verify_arrival(res.envelope, clean_image, {"weights": (weights, manifests["weights"])})
    assert ok.admitted and ok.check.signer == "mdc-a"

    replay = dst.verify_arrival(res.envelope, clean_image, {"weights": (weights, manifests["weights"])})
    assert not replay.admitted and "replayed" in " ".join(replay.problems)

    wrong_target = _gate("mdc-c", SigningKey.generate(), trust).verify_arrival(res.envelope, clean_image)
    assert any("not mdc-c" in p for p in wrong_target.problems)


def test_arrival_rejects_swapped_image_and_tampered_weights(clean_image, tmp_path, mdc_keys):
    a, b, trust = mdc_keys
    weights = tmp_path / "w.bin"
    weights.write_bytes(b"x" * 4096)
    res = _gate("mdc-a", a, trust).precheck("llm", clean_image, "mdc-b", {"weights": weights})
    other = build_docker_save(tmp_path / "other.tar", [{"app/main.py": b"print('evil')\n"}],
                              config={"User": "10001"})
    out = _gate("mdc-b", b, trust).verify_arrival(copy.deepcopy(res.envelope), other)
    assert not out.admitted and any("digest" in p or "layers" in p for p in out.problems)

    weights.write_bytes(b"y" * 4096)
    out = _gate("mdc-b", b, trust).verify_arrival(copy.deepcopy(res.envelope), clean_image,
                                                  {"weights": (weights, res.manifests["weights"])})
    assert not out.admitted and out.artifact_problems["weights"] == [0]


def test_attestation_signature_and_claims(mdc_keys):
    a, b, trust = mdc_keys
    att = Attestation("svc", "img", "sha256:c", ["sha256:l"], "mdc-a", "mdc-b", "allow", {})
    env = sign_attestation(att, a)
    assert verify_attestation(env, trust, expected_target="mdc-b", config_digest="sha256:c").ok

    forged = copy.deepcopy(env)
    forged["payload"]["decision"] = "allow"
    forged["payload"]["layer_digests"] = ["sha256:other"]
    assert verify_attestation(forged, trust).problems[0].startswith("signature does not verify")

    impostor = sign_attestation(Attestation("svc", "img", "sha256:c", [], "mdc-a", "mdc-b", "allow", {}), b)
    assert any("claims source" in p for p in verify_attestation(impostor, trust).problems)

    expired = sign_attestation(Attestation("svc", "img", "sha256:c", [], "mdc-a", "mdc-b", "allow", {},
                                           issued_at=time.time() - 7200), a, ttl_s=60)
    assert "attestation expired" in verify_attestation(expired, trust).problems
