"""Deployment tests for the company profile TLS and secure-cookie requirements."""

from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from scripts.company_tls import api_entrypoint as company_tls


@pytest.mark.parametrize("mode", [None, "", "LOCAL", "local", "STAGING"])
def test_company_api_refuses_locally_configured_or_unset_modes(monkeypatch, mode):
    if mode is None:
        monkeypatch.delenv("CYBERSHADOW_MODE", raising=False)
    else:
        monkeypatch.setenv("CYBERSHADOW_MODE", mode)
    with pytest.raises(RuntimeError, match="requires CYBERSHADOW_MODE=ON_PREMISES or CLOUD"):
        company_tls.require_company_mode()


@pytest.mark.parametrize("mode", ["ON_PREMISES", "CLOUD", "on_premises"])
def test_company_api_accepts_explicit_company_modes(monkeypatch, mode):
    monkeypatch.setenv("CYBERSHADOW_MODE", mode)
    company_tls.require_company_mode()


def test_company_api_tls_material_is_ca_signed_and_persisted_once(tmp_path, monkeypatch):
    ca_path = tmp_path / "ca.crt"
    cert_path = tmp_path / "api.crt"
    key_path = tmp_path / "api.key"
    ca_dir = tmp_path / "public-ca"
    monkeypatch.setattr(company_tls, "TLS_DIR", tmp_path)
    monkeypatch.setattr(company_tls, "CA_DIR", ca_dir)
    monkeypatch.setattr(company_tls, "CA_CERT", ca_dir / "ca.crt")
    monkeypatch.setattr(company_tls, "SERVER_CERT", cert_path)
    monkeypatch.setattr(company_tls, "SERVER_KEY", key_path)

    company_tls.ensure_tls_material()
    before = tuple(path.read_bytes() for path in (ca_dir / "ca.crt", cert_path, key_path))
    company_tls.ensure_tls_material()

    ca = x509.load_pem_x509_certificate((ca_dir / "ca.crt").read_bytes())
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    assert ca.subject == cert.issuer
    ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    assert cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) == ["cybershadow-api"]
    assert cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value == x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH])
    assert cert.public_key().public_numbers() == key.public_key().public_numbers()
    assert all(path.read_bytes() == content for path, content in zip((ca_dir / "ca.crt", cert_path, key_path), before))
    assert not (ca_dir / "ca.key").exists()


def test_company_api_tls_refuses_partial_volume(tmp_path, monkeypatch):
    ca_dir = tmp_path / "public-ca"
    monkeypatch.setattr(company_tls, "TLS_DIR", tmp_path)
    monkeypatch.setattr(company_tls, "CA_DIR", ca_dir)
    monkeypatch.setattr(company_tls, "CA_CERT", ca_dir / "ca.crt")
    monkeypatch.setattr(company_tls, "SERVER_CERT", tmp_path / "api.crt")
    monkeypatch.setattr(company_tls, "SERVER_KEY", tmp_path / "api.key")
    ca_dir.mkdir()
    (ca_dir / "ca.crt").write_text("partial")

    with pytest.raises(RuntimeError, match="volume is incomplete"):
        company_tls.ensure_tls_material()


def test_company_proxy_enforces_a_content_security_policy_for_the_ui():
    caddyfile = (Path(__file__).parents[2] / "deploy" / "company" / "Caddyfile").read_text(encoding="utf-8")
    policy = next(line for line in caddyfile.splitlines() if "Content-Security-Policy" in line)
    for directive in ("default-src 'self'", "script-src 'self'", "style-src 'self' 'unsafe-inline'",
                      "object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'"):
        assert directive in policy
    assert "unsafe-eval" not in policy
    assert "'unsafe-inline'" not in policy.split("script-src", 1)[1].split(";", 1)[0]
