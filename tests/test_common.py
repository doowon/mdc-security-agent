from __future__ import annotations

import pytest

from mdcsec.common.config import deep_merge, env_overrides, load_config
from mdcsec.common.crypto import SigningKey, TrustStore, VerifyKey, sha256_bytes
from mdcsec.common.events import (
    GENESIS_HASH,
    Category,
    HashChain,
    ResourceRef,
    SecurityEvent,
    Severity,
    Source,
    canonical_json,
)


def make_event(resource: ResourceRef, kind: str = "test", sev: Severity = Severity.HIGH) -> SecurityEvent:
    return SecurityEvent(resource, "agent-1", Source.EBPF, Category.SUSPICIOUS, sev, kind,
                         subject={"pod": "p"}, detail={"x": 1})


def test_resource_parse_roundtrip():
    r = ResourceRef.parse("mdc-a/cluster-1/node-3/gpu-0")
    assert r.accelerator_id == "gpu-0"
    assert r.path() == "mdc-a/cluster-1/node-3/gpu-0"
    assert ResourceRef.parse("/mdc-a/c/").node_id is None
    with pytest.raises(ValueError):
        ResourceRef.parse("only-one")


def test_canonical_json_is_order_independent():
    assert canonical_json({"b": 1, "a": [2, 3]}) == canonical_json({"a": [2, 3], "b": 1})


def test_hash_chain_detects_tamper_gap_and_relink(resource):
    chain = HashChain()
    events = [chain.append(make_event(resource, f"k{i}")) for i in range(5)]
    assert [e.seq for e in events] == [1, 2, 3, 4, 5]
    assert events[0].prev_hash == GENESIS_HASH
    assert HashChain.verify(events).ok

    events[2].detail["x"] = 999  # modification after hashing
    check = HashChain.verify(events)
    assert not check.ok and check.at_seq == 3 and "modified" in check.reason
    events[2].detail["x"] = 1

    assert "gap" in HashChain.verify([events[0], events[2]]).reason
    # continuing verification from a checkpoint
    assert HashChain.verify(events[3:], start_seq=3, start_hash=events[2].hash).ok
    assert not HashChain.verify(events[3:], start_seq=3, start_hash="f" * 64).ok


def test_event_dict_roundtrip(resource):
    ev = HashChain().append(make_event(resource))
    again = SecurityEvent.from_dict(ev.to_dict())
    assert again.verify_hash() and again.hash == ev.hash
    assert Severity.max(Severity.LOW, Severity.CRITICAL, Severity.MEDIUM) is Severity.CRITICAL


def test_signing_envelope_and_truststore(tmp_path):
    key = SigningKey.generate()
    env = key.sign({"service": "llm", "n": 1})
    assert key.public.verify(env)
    env_bad = dict(env, payload={"service": "llm", "n": 2})
    assert not key.public.verify(env_bad)

    key.save(tmp_path / "mdc-a.key.pem")
    key.public.save(tmp_path / "mdc-a.pub.pem")
    assert SigningKey.load(tmp_path / "mdc-a.key.pem").key_id == key.key_id
    trust = TrustStore.from_directory(tmp_path)
    assert trust.owner_of(env) == "mdc-a"
    assert trust.owner_of(SigningKey.generate().sign({"x": 1})) is None
    assert VerifyKey.from_pem(key.public.to_pem()).verify_bytes(b"abc", key.sign_bytes(b"abc"))
    assert len(sha256_bytes(b"")) == 64


def test_config_merge_env_and_file(tmp_path):
    assert deep_merge({"a": {"b": 1, "c": 2}}, {"a": {"c": 3}}) == {"a": {"b": 1, "c": 3}}
    env = env_overrides({"MDCSEC_AGENT__ID": "n1", "MDCSEC_GATE__QUARANTINE_HIGH_THRESHOLD": "7", "OTHER": "x"})
    assert env["agent"]["id"] == "n1"
    cfg_file = tmp_path / "c.yaml"
    cfg_file.write_text("resource:\n  mdc_id: mdc-z\n")
    cfg = load_config(cfg_file, environ={"MDCSEC_RESOURCE__CLUSTER_ID": "k1"})
    assert cfg["resource"]["mdc_id"] == "mdc-z"
    assert cfg["resource"]["cluster_id"] == "k1"
    assert "manager" in cfg and "gate" in cfg
