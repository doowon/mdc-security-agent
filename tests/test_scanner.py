from __future__ import annotations

import json

import pytest

from mdcsec.scanner import ImageScanner, ScanPolicy, SecretScanner, VulnDB
from mdcsec.scanner.image import ImageArchive, ImageFormatError, normalize
from mdcsec.scanner.rules import looks_like_placeholder, shannon_entropy
from mdcsec.scanner.sbom import (
    extract_components,
    parse_apk_installed,
    parse_dpkg_status,
    parse_python_metadata,
    to_cyclonedx,
)
from mdcsec.scanner.secrets import fingerprint, redact
from mdcsec.scanner.versions import compare, compare_deb, in_range, sort_versions
from mdcsec.scanner.vulndb import AffectedRange, CveRecord

from conftest import AWS_KEY_ID, HF_TOKEN


# ------------------------------------------------------------------ image archive
def test_normalize_keeps_dotfiles():
    assert normalize("./app/.env") == "app/.env"
    assert normalize("/root/.ssh/../.ssh/id_rsa") == "root/.ssh/id_rsa"


def test_docker_save_layers_and_whiteouts(leaky_image):
    with ImageArchive.open(leaky_image) as img:
        assert len(img.layers) == 3
        files = {(f.layer, f.path): f for f in img.files()}
        key = files[(1, "root/.ssh/id_rsa")]
        assert key.deleted_in == 2 and not key.visible
        final = img.final_view()
        assert "root/.ssh/id_rsa" not in final
        assert img.read_final("app/main.py") == b"print('ok')\n"
        assert any(f"HF_TOKEN={HF_TOKEN}" == e for e in img.config.env)


def test_oci_layout_and_opaque_whiteout(oci_layout):
    with ImageArchive.open(oci_layout) as img:
        assert len(img.layers) == 2
        final = img.final_view()
        assert "opt/app/token.txt" not in final  # removed by opaque whiteout on /opt
        assert "opt/new/readme" in final
        assert "example/oci:2.0" in img.summary()["repo_tags"]


def test_open_rejects_garbage(tmp_path):
    bad = tmp_path / "x.tar"
    bad.write_bytes(b"not a tar")
    with pytest.raises((ImageFormatError, Exception)):
        ImageArchive.open(bad)


# ----------------------------------------------------------------------- secrets
def test_entropy_and_placeholders():
    assert shannon_entropy("aaaaaaaa") == 0
    assert shannon_entropy("aZ8#kP2!x") > 3
    assert looks_like_placeholder("changeme")
    assert looks_like_placeholder("${DB_PASSWORD}")
    assert not looks_like_placeholder("S3cr3tPassw0rd-9f8e7d")
    assert redact("abcdefghijklmnop").startswith("abcd") and "ghijklm" not in redact("abcdefghijklmnop")
    assert fingerprint("x") == fingerprint("x") != fingerprint("y")


def test_secret_scanner_layer_aware(leaky_image):
    with ImageArchive.open(leaky_image) as img:
        res = SecretScanner().scan_image(img)
    by_rule = {}
    for f in res.findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    hidden = [f for f in res.findings if f.hidden and f.kind == "credential"]
    assert hidden, "private key deleted by a later layer must still be reported"
    assert hidden[0].deleted_in_layer == 2 and hidden[0].layer_index == 1
    assert any(f.source == "env" for f in res.findings)  # HF token in ENV
    previews = " ".join(f.preview for f in res.findings)
    assert AWS_KEY_ID not in previews and HF_TOKEN not in previews  # never leak raw secrets
    assert not any("changeme" in f.preview for f in res.findings)  # placeholder ignored
    assert res.unique_secrets >= 3


def test_secret_scanner_respects_allowlist_and_base_layers(leaky_image):
    with ImageArchive.open(leaky_image) as img:
        full = SecretScanner().scan_image(img)
        allow = {f.secret_sha256 for f in full.findings}
        assert not [f for f in SecretScanner(allow_fingerprints=allow).scan_image(img).findings
                    if f.source == "layer-file"]
        based = SecretScanner(base_layers=2).scan_image(img)
        assert all(f.in_base_layer for f in based.findings if f.layer_index is not None and f.layer_index < 2)


# ------------------------------------------------------------------ versions / sbom
@pytest.mark.parametrize("a,b,expected", [
    ("1.0", "1.0.0", -1), ("1.2.10", "1.2.9", 1), ("1.0~rc1", "1.0", -1), ("1:0.9", "2.0", 1),
    ("3.0.11-1~deb12u1", "3.0.11-1", -1), ("1.0.0~rc93+ds1-5", "1.1.12", -1),
])
def test_debian_version_ordering(a, b, expected):
    assert compare_deb(a, b) == expected


def test_generic_versions_and_ranges():
    assert compare("2.31.0", "2.4.0") == 1
    assert compare("1.0", "1.0.0") == 0  # generic: trailing zeros are insignificant
    assert in_range("1.1.11", end_excl="1.1.12")
    assert not in_range("1.1.12", end_excl="1.1.12")
    assert in_range("1.5", start_incl="1.0", end_incl="1.5")
    assert sort_versions(["1.10", "1.2", "1.9"]) == ["1.2", "1.9", "1.10"]


def test_package_parsers():
    assert parse_dpkg_status("Package: a\nStatus: install ok installed\nVersion: 1\n\n"
                             "Package: b\nStatus: deinstall ok config-files\nVersion: 2\n") == [("a", "1")]
    assert parse_apk_installed("P:musl\nV:1.2.4-r2\n\nP:zlib\nV:1.3\n") == [("musl", "1.2.4-r2"), ("zlib", "1.3")]
    assert parse_python_metadata("Name: torch\nVersion: 2.3.0\n") == ("torch", "2.3.0")


def test_sbom_components_and_cyclonedx(leaky_image, clean_image):
    with ImageArchive.open(leaky_image) as img:
        comps = extract_components(img)
        names = {(c.ecosystem, c.name, c.version) for c in comps}
        assert ("deb", "openssl", "3.0.11-1~deb12u1") in names
        assert ("pypi", "requests", "2.31.0") in names
        assert not any(c.name == "removed-pkg" for c in comps)
        doc = to_cyclonedx(img, comps)
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5"
    assert all(c["purl"].startswith("pkg:") for c in doc["components"])
    with ImageArchive.open(clean_image) as img:
        assert {c.name for c in extract_components(img)} == {"musl", "busybox"}


# ------------------------------------------------------------------------ vulndb
def _record(cve: str, pkg: str, **rng) -> CveRecord:
    return CveRecord(id=cve, description=f"{pkg} issue", cwes=["CWE-269"], cvss=8.6, severity="HIGH",
                     published="2024-01-31", affected=[AffectedRange(ecosystem="*", package=pkg, **rng)],
                     attack_type="privilege_escalation", container_escape=True)


def test_vulndb_upsert_match_and_stats(tmp_path):
    from mdcsec.scanner.sbom import Component

    db = VulnDB(tmp_path / "v.db")
    assert db.upsert([_record("CVE-2024-21626", "runc", end_excl="1.1.12"),
                      _record("CVE-2099-0001", "openssl", end_excl="1.0.0")]) == 2
    assert db.upsert([_record("CVE-2024-21626", "runc", end_excl="1.1.12")]) == 1  # idempotent update
    comps = [Component("runc", "1.0.0~rc93+ds1-5", "deb"), Component("openssl", "3.0.11-1", "deb")]
    matches = db.match(comps)
    assert [m.cve_id for m in matches] == ["CVE-2024-21626"]
    assert matches[0].container_escape
    assert db.get("CVE-2024-21626").cwes == ["CWE-269"]
    assert db.stats()["cves"] == 2 and db.stats()["container_escape"] == 2
    db.close()


# ----------------------------------------------------------------- full pipeline
def test_image_scanner_blocks_leaky_image(leaky_image, tmp_path):
    from mdcsec.dataset.seed import seed_records

    db = VulnDB(tmp_path / "v.db")
    db.upsert(seed_records())
    report = ImageScanner(db, use_trivy=False, use_git_secrets=False).scan(leaky_image)
    assert report.decision.action == "block"
    s = report.summary()
    assert s["hidden_secrets"] >= 1 and s["container_escape"] >= 1
    runc = {v.cve_id for v in report.vulnerabilities if v.package == "runc"}
    assert {"CVE-2021-30465", "CVE-2024-21626"} <= runc and "CVE-2019-5736" not in runc
    json.dumps(report.to_dict(include_sbom=True))  # serializable


def test_image_scanner_allows_clean_image(clean_image):
    report = ImageScanner(None, use_trivy=False, use_git_secrets=False).scan(clean_image)
    assert report.decision.action == "allow", report.decision.reasons


def test_scan_policy_quarantine_threshold(clean_image):
    from mdcsec.scanner.vulndb import VulnMatch

    scanner = ImageScanner(None, policy=ScanPolicy(quarantine_high_threshold=2), use_trivy=False,
                           use_git_secrets=False)
    report = scanner.scan(clean_image)
    def vm(cve: str, sev: str, cvss: float) -> VulnMatch:
        return VulnMatch(cve, "musl", "1.2.4-r2", "apk", sev, cvss, None, None, False, None)

    report.vulnerabilities = [vm(f"CVE-2024-000{i}", "HIGH", 7.5) for i in range(3)]
    assert scanner.policy.evaluate(report).action == "quarantine"
    report.vulnerabilities.append(vm("CVE-2024-9999", "CRITICAL", 9.8))
    assert scanner.policy.evaluate(report).action == "block"
    report.vulnerabilities = report.vulnerabilities[:1]
    unsigned = ScanPolicy(require_signature=True).evaluate(report, signature_verified=False)
    assert unsigned.action == "quarantine" and "signature" in unsigned.reasons[-1]
