"""Start the company-profile API with a private, verified container-network TLS link."""
from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

TLS_DIR = Path("/run/cybershadow-tls")
CA_DIR = Path("/run/cybershadow-ca")
CA_CERT = CA_DIR / "ca.crt"
SERVER_CERT = TLS_DIR / "api.crt"
SERVER_KEY = TLS_DIR / "api.key"

# This profile listens on a company network. LOCAL mode only warns about development secrets, placeholder bootstrap
# passwords, and plaintext SQLite; those warnings must never be the last line of defence for a reachable endpoint.
COMPANY_MODES = {"ON_PREMISES", "CLOUD"}


def require_company_mode() -> None:
    """Refuse to start the network-reachable profile in LOCAL mode or with no mode configured.

    The API's own validate_for_runtime() then enforces the remaining non-LOCAL requirements (strong secrets, SQLCipher).
    Reading the environment directly avoids a cached Settings object hiding a bad value."""
    mode = os.getenv("CYBERSHADOW_MODE", "").strip().upper()
    if mode not in COMPANY_MODES:
        configured = mode or "unset"
        raise RuntimeError(
            "The company-network profile requires CYBERSHADOW_MODE=ON_PREMISES or CLOUD; "
            f"refusing to start with {configured}"
        )


def _write_private(path: Path, data: bytes) -> None:
    temporary = path.with_name(path.name + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def ensure_tls_material() -> None:
    """Create a one-time CA and API certificate in the company-only Docker volume."""
    TLS_DIR.mkdir(parents=True, exist_ok=True)
    CA_DIR.mkdir(parents=True, exist_ok=True)
    paths = (CA_CERT, SERVER_CERT, SERVER_KEY)
    present = tuple(path.exists() for path in paths)
    if all(present):
        return
    if any(present):
        raise RuntimeError("Company API TLS volume is incomplete; remove it while stopped to regenerate certificates")

    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CyberShadow Company API CA")])
    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    server_key = ec.generate_private_key(ec.SECP256R1())
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cybershadow-api")])
    server_certificate = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_certificate.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=397))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("cybershadow-api")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = ca_certificate.public_bytes(serialization.Encoding.PEM)
    cert_pem = server_certificate.public_bytes(serialization.Encoding.PEM)
    key_pem = server_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption())
    # Keep the public CA in its own volume so Caddy never receives the API's private key.
    # The private CA key only exists in memory. Write the CA last to mark both volumes initialized.
    _write_private(SERVER_KEY, key_pem)
    _write_private(SERVER_CERT, cert_pem)
    os.chmod(SERVER_CERT, 0o644)
    _write_private(CA_CERT, ca_pem)
    os.chmod(CA_CERT, 0o644)


def main() -> None:
    require_company_mode()
    ensure_tls_material()
    os.execvp(
        "uvicorn",
        ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8443",
         "--ssl-certfile", str(SERVER_CERT), "--ssl-keyfile", str(SERVER_KEY)],
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"Could not start the company API: {exc}", file=sys.stderr)
        raise
