from __future__ import annotations

import dataclasses
import time

import pytest

from mdcsec.common.events import ResourceRef
from mdcsec.ipsec import Topology, render_all
from mdcsec.ipsec.status import missing_tunnels, parse_list_sas, tunnel_events
from mdcsec.routing.ca import ProjectCA, service_identity, spiffe_id
from mdcsec.routing.consistency import ConsistencyChecker
from mdcsec.routing.migration import Migration, MigrationOrchestrator, State
from mdcsec.routing.registry import RouteRegistry, RouteUpdate, sign_route_update

RES = ResourceRef("mdc-a", "cluster-1")


@pytest.fixture(scope="module")
def ca() -> ProjectCA:
    return ProjectCA.create(trust_domain="mdc.test")


@pytest.fixture
def registry(ca):
    return RouteRegistry(ca, ["mdc-a", "mdc-b", "mdc-c"])


def signed(ca, service="llm", mdc="mdc-b", endpoint="10.2.0.10:8443", version=1, issued=None, issued_cert=None):
    issued_cert = issued_cert or ca.issue_service(mdc, service)
    upd = RouteUpdate(service, mdc, endpoint, version, issued if issued is not None else time.time())
    return sign_route_update(upd, issued_cert.cert, issued_cert.key), issued_cert


# -------------------------------------------------------------------------- CA
def test_ca_issue_verify_revoke_and_persist(ca, tmp_path):
    svc = ca.issue_service("mdc-a", "llm", days=1)
    assert service_identity(svc.cert) == spiffe_id("mdc.test", "mdc-a", "llm") == "spiffe://mdc.test/mdc/mdc-a/svc/llm"
    assert ca.verify(svc.cert) == []
    gw = ca.issue_gateway("mdc-a-gw", dns=["mdc-a-gw.mdc.test"], ips=["192.0.2.1"])
    assert ca.verify(gw.cert) == []
    ca.revoke(gw.cert.serial_number)
    assert any("revoked" in p for p in ca.verify(gw.cert))
    assert any(r.serial_number == gw.cert.serial_number for r in ca.crl())

    ca.save(tmp_path / "pki")
    again = ProjectCA.load(tmp_path / "pki")
    assert again.is_revoked(gw.cert.serial_number) and again.verify(svc.cert) == []
    other = ProjectCA.create(trust_domain="mdc.test")
    assert ca.verify(other.issue_service("mdc-a", "llm").cert)  # foreign issuer is rejected


# ------------------------------------------------------------- signed routing
def test_route_update_accept_and_reject(ca, registry):
    upd, _ = signed(ca)
    assert registry.apply(upd) == (True, [])
    assert registry.get("llm").mdc == "mdc-b"

    ok, problems = registry.apply(upd)  # replay of the same version
    assert not ok and "stale or replayed" in problems[0]

    wrong_identity, _ = signed(ca, issued_cert=ca.issue_service("mdc-b", "other-svc"), version=2)
    assert any("does not match" in p for p in registry.apply(wrong_identity)[1])

    tampered, _ = signed(ca, version=3)
    tampered["payload"]["endpoint"] = "203.0.113.66:8443"
    assert "route update signature invalid" in registry.apply(tampered)[1]

    old, _ = signed(ca, version=4, issued=time.time() - 3600)
    assert any("clock skew" in p for p in registry.apply(old)[1])

    unknown, _ = signed(ca, mdc="mdc-x", version=5)
    assert any("IPSec gateway" in p for p in registry.apply(unknown)[1])

    rogue_ca = ProjectCA.create(trust_domain="mdc.test")
    foreign, _ = signed(rogue_ca, version=6)
    assert not registry.apply(foreign)[0]

    revoked_cert = ca.issue_service("mdc-b", "llm")
    ca.revoke(revoked_cert.cert.serial_number)
    rev, _ = signed(ca, version=7, issued_cert=revoked_cert)
    assert not registry.apply(rev)[0]
    assert [h["accepted"] for h in registry.history("llm")][0] is True
    assert registry.get("llm").version == 1


# ------------------------------------------------------------------- migration
def test_migration_success_revokes_old_endpoint(ca, registry):
    first = ca.issue_service("mdc-a", "llm")
    registry.apply(sign_route_update(RouteUpdate("llm", "mdc-a", "10.1.0.5:8443", 1, time.time()),
                                     first.cert, first.key))
    events = []
    orch = MigrationOrchestrator(registry, ca, RES, health_check=lambda ep: True, emit=events.append)
    new = ca.issue_service("mdc-b", "llm")
    m = orch.run(Migration("llm", "mdc-a", "mdc-b", "10.2.0.10:8443"), True, new.cert, new.key)
    assert m.state is State.COMPLETED
    assert [h[0] for h in m.history] == ["gate_verified", "endpoint_registered", "route_updated",
                                         "traffic_switched", "old_revoked", "completed"]
    assert registry.get("llm").endpoint == "10.2.0.10:8443" and registry.get("llm").version == 2
    assert ca.is_revoked(first.cert.serial_number) and m.old_route["endpoint"] == "10.1.0.5:8443"
    assert len(events) == 6 and all(e.category.value == "normal" for e in events)


def test_migration_rollbacks(ca, registry):
    orch = MigrationOrchestrator(registry, ca, RES, health_check=lambda ep: False)
    new = ca.issue_service("mdc-b", "embed")
    m = orch.run(Migration("embed", "mdc-a", "mdc-b", "10.2.0.11:8443"), True, new.cert, new.key)
    assert m.state is State.ROLLED_BACK and ca.is_revoked(new.cert.serial_number)
    assert registry.get("embed").state == "rollback"

    gated = orch.run(Migration("x", "mdc-a", "mdc-b", "e"), False, new.cert, new.key)
    assert gated.state is State.ROLLED_BACK and len(gated.history) == 1

    bad = ca.issue_service("mdc-b", "not-x")
    m = MigrationOrchestrator(registry, ca, RES, lambda ep: True).run(
        Migration("x", "mdc-a", "mdc-b", "e"), True, bad.cert, bad.key)
    assert m.state is State.ROLLED_BACK and "does not match" in m.history[-1][2]


def test_consistency_checker_detects_hijack(ca, registry):
    svc = ca.issue_service("mdc-b", "llm")
    registry.apply(sign_route_update(RouteUpdate("llm", "mdc-b", "10.2.0.10:8443", 1, time.time()),
                                     svc.cert, svc.key))
    certs = {"10.2.0.10:8443": svc.cert}
    chk = ConsistencyChecker(registry, ca, fetch=lambda ep: certs.get(ep))
    assert chk.check() == []
    certs["10.2.0.10:8443"] = ca.issue_service("mdc-b", "attacker").cert
    events = chk.check_and_block(RES)
    assert events[0].category.value == "malicious" and registry.get("llm").state == "blocked"
    certs.clear()
    registry.mark("llm", "active")
    assert chk.check()[0].problems == ["endpoint unreachable"]


# ----------------------------------------------------------------------- IPSec
TOPO = {
    "hub": "mdc-a",
    "trust_domain": "mdc.test",
    "sites": {
        "mdc-a": {"gateway": "192.0.2.1", "subnets": ["10.1.0.0/16"]},
        "mdc-b": {"gateway": "192.0.2.2", "subnets": ["10.2.0.0/16"]},
        "mdc-c": {"gateway": "192.0.2.3", "subnets": ["10.3.0.0/16"]},
        "mdc-d": {"gateway": "192.0.2.4", "subnets": ["10.4.0.0/16", "fd00:4::/64"]},
    },
    "direct_tunnels": [["mdc-b", "mdc-c"]],
}


def test_topology_tunnels_and_hub_transit():
    t = Topology.from_dict(TOPO)
    names = [x.name for x in t.tunnels()]
    assert names == ["mdc-a--mdc-b", "mdc-a--mdc-c", "mdc-a--mdc-d", "mdc-b--mdc-c"]
    assert t.reachable_via_hub("mdc-b") == ["10.1.0.0/16", "10.4.0.0/16", "fd00:4::/64"]  # mdc-c is direct


@pytest.mark.parametrize("patch,msg", [
    ({"hub": "mdc-z"}, "hub"),
    ({"sites": {**TOPO["sites"], "mdc-e": {"gateway": "192.0.2.5", "subnets": ["10.2.128.0/17"]}}}, "overlaps"),
    ({"sites": {**TOPO["sites"], "mdc-e": {"gateway": "gw.example", "subnets": ["10.9.0.0/16"]}}}, "not an IP"),
    ({"direct_tunnels": [["mdc-a", "mdc-b"]]}, "duplicates a hub tunnel"),
    ({"direct_tunnels": [["mdc-b", "mdc-q"]]}, "unknown site"),
])
def test_topology_validation(patch, msg):
    with pytest.raises(ValueError, match=msg):
        Topology.from_dict({**TOPO, **patch})


def test_swanctl_rendering():
    confs = render_all(Topology.from_dict(TOPO))
    hub, b = confs["mdc-a"], confs["mdc-b"]
    assert hub.count("version = 2") == 3 and b.count("version = 2") == 2
    assert "aes256gcm16-prfsha384-ecp384" in hub and "revocation = strict" in hub
    assert "dpd_action = restart" in b and "start_action = start" in b
    assert "start_action = trap" in hub  # hub waits for spokes
    spoke_child = b.split("mdc-a--mdc-b-net {")[1].split("}")[0]
    assert "remote_ts = 10.1.0.0/16,10.4.0.0/16,fd00:4::/64" in spoke_child
    assert "local_ts = 10.2.0.0/16" in spoke_child
    hub_child = hub.split("mdc-a--mdc-b-net {")[1].split("}")[0]
    assert "local_ts = 10.1.0.0/16,10.4.0.0/16,fd00:4::/64" in hub_child
    assert b.count("{") == b.count("}")


LIST_SAS = """\
mdc-a--mdc-b: #3, ESTABLISHED, IKEv2, 1f2e3d4c5b6a7980_i* 0a1b2c3d4e5f6789_r
  local  'mdc-b-gw.mdc.test' @ 192.0.2.2[4500]
  remote 'mdc-a-gw.mdc.test' @ 192.0.2.1[4500]
  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384
  established 1234s ago, rekeying in 12000s
  mdc-a--mdc-b-net: #7, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256
    installed 600s ago, rekeying in 2900s, expires in 3600s
    in  c1d2e3f4,  52428800 bytes, 40000 packets,     1s ago
    out c5d6e7f8,  1048576 bytes,  9000 packets,     1s ago
    local  10.2.0.0/16
    remote 10.1.0.0/16 10.4.0.0/16
mdc-b--mdc-c: #4, CONNECTING, IKEv2, 2f2e3d4c5b6a7980_i* 0000000000000000_r
  local  '192.0.2.2' @ 192.0.2.2[500]
  remote '%any' @ 192.0.2.3[500]
"""


def test_list_sas_parsing_and_events():
    st = parse_list_sas(LIST_SAS)
    a, c = st
    assert (a.name, a.state, a.established_s, a.bytes_in, a.bytes_out) == (
        "mdc-a--mdc-b", "ESTABLISHED", 1234, 52428800, 1048576)
    assert a.healthy and not c.healthy and a.children[0].mode == "TUNNEL"
    expected = ["mdc-a--mdc-b", "mdc-b--mdc-c"]
    assert missing_tunnels(expected, st) == ["mdc-b--mdc-c"]
    ev = tunnel_events(expected, st, RES)
    assert len(ev) == 1 and ev[0].kind == "ipsec.tunnel-down" and ev[0].subject["tunnel"] == "mdc-b--mdc-c"
    assert dataclasses.asdict(a)["children"][0]["state"] == "INSTALLED"
