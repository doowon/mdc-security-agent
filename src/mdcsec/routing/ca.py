"""Project certificate authority for service and gateway identities.

* Root CA: ECDSA P-384, used to issue
* service certificates with a URI SAN ``spiffe://<trust-domain>/mdc/<mdc>/svc/<service>``
  (identity of an AI service module, used to sign route updates and for mTLS), and
* IPSec gateway certificates with DNS/IP SANs (IKEv2 peer authentication).

Revocation produces a CRL that the route registry and strongSwan consume.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_TRUST_DOMAIN = "mdc.project"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def spiffe_id(trust_domain: str, mdc: str, service: str) -> str:
    return f"spiffe://{trust_domain}/mdc/{mdc}/svc/{service}"


def service_identity(cert: x509.Certificate) -> str | None:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return None
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    return next((u for u in uris if u.startswith("spiffe://")), None)


@dataclass
class Issued:
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    def cert_pem(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.PEM)

    def key_pem(self) -> bytes:
        return self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption())

    def write(self, directory: str | Path, name: str) -> tuple[Path, Path]:
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        cert_path, key_path = d / f"{name}.crt", d / f"{name}.key"
        cert_path.write_bytes(self.cert_pem())
        key_path.write_bytes(self.key_pem())
        os.chmod(key_path, 0o600)
        return cert_path, key_path


class ProjectCA:
    def __init__(self, cert: x509.Certificate, key: ec.EllipticCurvePrivateKey,
                 trust_domain: str = DEFAULT_TRUST_DOMAIN, revoked: dict[int, float] | None = None) -> None:
        self.cert = cert
        self.key = key
        self.trust_domain = trust_domain
        self.revoked: dict[int, float] = dict(revoked or {})

    # -- lifecycle --------------------------------------------------------------
    @classmethod
    def create(cls, common_name: str = "MDC Project Root CA", trust_domain: str = DEFAULT_TRUST_DOMAIN,
               days: int = 3650) -> ProjectCA:
        key = ec.generate_private_key(ec.SECP384R1())
        name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MDC Scale-out Cloud Project"),
                          x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        now = _now()
        cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA384())
        )
        return cls(cert, key, trust_domain)

    def save(self, directory: str | Path) -> None:
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        (d / "ca.crt").write_bytes(self.cert.public_bytes(serialization.Encoding.PEM))
        key_path = d / "ca.key"
        key_path.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
        os.chmod(key_path, 0o600)
        (d / "ca.json").write_text(json.dumps({"trust_domain": self.trust_domain,
                                               "revoked": {str(k): v for k, v in self.revoked.items()}}, indent=2))
        (d / "ca.crl").write_bytes(self.crl().public_bytes(serialization.Encoding.PEM))

    @classmethod
    def load(cls, directory: str | Path) -> ProjectCA:
        d = Path(directory)
        cert = x509.load_pem_x509_certificate((d / "ca.crt").read_bytes())
        key = serialization.load_pem_private_key((d / "ca.key").read_bytes(), password=None)
        meta = json.loads((d / "ca.json").read_text()) if (d / "ca.json").exists() else {}
        assert isinstance(key, ec.EllipticCurvePrivateKey)
        return cls(cert, key, meta.get("trust_domain", DEFAULT_TRUST_DOMAIN),
                   {int(k): float(v) for k, v in (meta.get("revoked") or {}).items()})

    # -- issuance --------------------------------------------------------------
    def _leaf(self, subject_cn: str, san: list[x509.GeneralName], eku: list[x509.ObjectIdentifier],
              days: int) -> Issued:
        key = ec.generate_private_key(ec.SECP256R1())
        now = _now()
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
            .issuer_name(self.cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.ExtendedKeyUsage(eku), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
            .sign(self.key, hashes.SHA384())
        )
        return Issued(cert, key)

    def issue_service(self, mdc: str, service: str, days: int = 30) -> Issued:
        sid = spiffe_id(self.trust_domain, mdc, service)
        return self._leaf(f"{service}.{mdc}", [x509.UniformResourceIdentifier(sid)],
                          [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH], days)

    def issue_gateway(self, name: str, dns: list[str] | None = None, ips: list[str] | None = None,
                      days: int = 365) -> Issued:
        san: list[x509.GeneralName] = [x509.DNSName(d) for d in (dns or [name])]
        san += [x509.IPAddress(ipaddress.ip_address(i)) for i in ips or []]
        # strongSwan accepts serverAuth/clientAuth; the IKE-intermediate OID is added for Windows/macOS peers.
        eku = [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH, x509.ObjectIdentifier("1.3.6.1.5.5.8.2.2")]
        return self._leaf(name, san, eku, days)

    # -- validation / revocation ----------------------------------------------------
    def revoke(self, serial: int) -> None:
        self.revoked[serial] = _now().timestamp()

    def is_revoked(self, serial: int) -> bool:
        return serial in self.revoked

    def verify(self, cert: x509.Certificate, at: dt.datetime | None = None) -> list[str]:
        """Return problems with *cert* (empty list = valid and issued by this CA)."""
        problems = []
        at = at or _now()
        try:
            cert.verify_directly_issued_by(self.cert)
        except Exception as exc:  # InvalidSignature, wrong issuer or key type
            return [f"not issued by the project CA: {type(exc).__name__}"]
        if at < cert.not_valid_before_utc or at > cert.not_valid_after_utc:
            problems.append("certificate outside its validity period")
        if self.is_revoked(cert.serial_number):
            problems.append("certificate revoked")
        return problems

    def crl(self, days: int = 7) -> x509.CertificateRevocationList:
        now = _now()
        builder = (x509.CertificateRevocationListBuilder().issuer_name(self.cert.subject)
                   .last_update(now).next_update(now + dt.timedelta(days=days)))
        for serial, ts in sorted(self.revoked.items()):
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(serial)
                .revocation_date(dt.datetime.fromtimestamp(ts, dt.timezone.utc)).build())
        return builder.sign(self.key, hashes.SHA384())
