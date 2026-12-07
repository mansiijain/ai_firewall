"""Multi-tenancy RBAC, constant-time token verification, SPIFFE IDs, and local mTLS CA."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_SAFE_SLUG_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_MIN_TOKEN_LENGTH = 16

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"read:alerts", "read:models", "read:topology", "read:audit"}),
    "operator": frozenset(
        {"read:alerts", "read:models", "read:topology", "read:audit", "write:observe"}
    ),
    "secops": frozenset(
        {
            "read:alerts",
            "read:models",
            "read:topology",
            "read:audit",
            "write:observe",
            "write:policy",
            "approve:enforce",
        }
    ),
    "admin": frozenset(
        {
            "read:alerts",
            "read:models",
            "read:topology",
            "read:audit",
            "write:observe",
            "write:policy",
            "approve:enforce",
            "admin:models",
            "admin:audit",
        }
    ),
}


def _validate_slug(value: str, label: str) -> str:
    if not _SAFE_SLUG_RE.fullmatch(value) or ".." in value or "/" in value or "\\" in value:
        raise ValueError(f"Unsafe {label}: {value!r}")
    return value


@dataclass(frozen=True)
class Principal:
    """Authenticated multi-tenant security principal."""

    subject: str
    tenant_id: str
    role: str
    spiffe_id: str


@dataclass
class TokenAuthenticator:
    """Scoped constant-time SHA-256 token authenticator preventing timing & cross-tenant attacks."""

    _tokens: dict[str, Principal] = field(default_factory=dict)

    def register_token(
        self,
        raw_token: str,
        *,
        subject: str,
        tenant_id: str,
        role: str,
        service: str = "cli",
    ) -> Principal:
        if len(raw_token.strip()) < _MIN_TOKEN_LENGTH:
            raise ValueError(f"API token must be at least {_MIN_TOKEN_LENGTH} characters")
        if role not in ROLE_PERMISSIONS:
            raise ValueError(f"Unknown RBAC role {role!r}")
        if tenant_id != "*":
            _validate_slug(tenant_id, "tenant_id")
        _validate_slug(service, "service")
        digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        p = Principal(
            subject=subject,
            tenant_id=tenant_id,
            role=role,
            spiffe_id=spiffe_uri(tenant_id, service),
        )
        self._tokens[digest] = p
        return p

    def authenticate(
        self,
        raw_token: str,
        *,
        required_permission: str,
        target_tenant: str | None = None,
    ) -> Principal:
        cand_digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        matched: Principal | None = None
        for stored_digest, principal in self._tokens.items():
            if hmac.compare_digest(cand_digest, stored_digest):
                matched = principal
        if matched is None:
            raise PermissionError("Invalid or missing API token")
        perms = ROLE_PERMISSIONS.get(matched.role, frozenset())
        if required_permission not in perms:
            raise PermissionError(
                f"Principal '{matched.subject}' role '{matched.role}' lacks '{required_permission}'"
            )
        is_platform_admin = matched.role == "admin" and matched.tenant_id in {"*", "platform"}
        if (
            target_tenant is not None
            and not is_platform_admin
            and matched.tenant_id != target_tenant
        ):
            raise PermissionError(
                f"Cross-tenant access denied: tenant '{matched.tenant_id}' != '{target_tenant}'"
            )
        return matched


def spiffe_uri(tenant_id: str, service_account: str) -> str:
    """Return canonical SPIFFE workload identifier after slug validation."""
    safe_tenant = "platform" if tenant_id == "*" else _validate_slug(tenant_id, "tenant_id")
    safe_sa = _validate_slug(service_account, "service_account")
    return f"spiffe://fogguard.local/ns/{safe_tenant}/sa/{safe_sa}"


def _write_secret_0600(path: Path, content: bytes) -> None:
    fd = os.open(os.fspath(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def issue_local_mtls_bundle(
    out_dir: Path,
    *,
    service_name: str = "fogguard-orchestrator",
    tenant_id: str = "campus-edge",
    valid_days: int = 30,
) -> dict[str, Path]:
    """Generate a local CA + SPIFFE-SAN leaf certificate with KeyUsage & 0o600 key creation."""
    safe_svc = _validate_slug(service_name, "service_name")
    safe_tenant = _validate_slug(tenant_id, "tenant_id")
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FogGuard Local Root CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, safe_svc)])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName(safe_svc),
            x509.DNSName("localhost"),
            x509.UniformResourceIdentifier(spiffe_uri(safe_tenant, safe_svc)),
        ]
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
        .add_extension(san, critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_cert_p = out_dir / "ca.cert.pem"
    leaf_cert_p = out_dir / f"{safe_svc}.cert.pem"
    leaf_key_p = out_dir / f"{safe_svc}.key.pem"
    ca_cert_p.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    leaf_cert_p.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    _write_secret_0600(
        leaf_key_p,
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    return {"ca_cert": ca_cert_p, "leaf_cert": leaf_cert_p, "leaf_key": leaf_key_p}
