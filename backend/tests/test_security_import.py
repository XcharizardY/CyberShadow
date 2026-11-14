"""SA1-2: structured security record normalization and validation.

The import pipeline receives scanner rows and CVE snapshots from files, so validation must happen before any database
write. These tests pin the documented scanner contract (plan Appendix B): required fields, bounded lengths, canonical
enums, UTC timestamps, CVE casing, ports, identifiers and URL hygiene. Error text must name the row and field without
echoing the raw value, because scanner evidence can contain paths or secrets.
"""
from datetime import date, datetime, timedelta, timezone

import pytest

from app.services.security_import import (
    MAX_IDENTIFIERS,
    SecurityValidationError,
    canonical_payload_hash,
    normalize_asset,
    normalize_cve_id,
    normalize_finding,
    normalize_identifier,
    normalize_identifiers,
    normalize_port,
    normalize_protocol,
    normalize_scanner_row,
    normalize_severity,
    normalize_url,
    normalize_vulnerability,
    normalize_vulnerability_id,
    parse_boolean,
    parse_utc_timestamp,
)

CANARY = "SECRET-CANARY-9F2"


def scanner_row(**overrides):
    row = {
        "asset_key": "srv-001",
        "asset_name": "Prod API 01",
        "asset_ip": "10.0.0.5",
        "kind": "host",
        "business_unit": "Payments",
        "criticality": "tier1",
        "exposure": "internet",
        "data_classification": "sensitive",
        "environment": "production",
        "identifiers": [
            {"kind": "hostname", "value": "PROD-API-01.Example.COM."},
            {"kind": "hostname", "value": "prod-api-01.example.com"},
        ],
        "finding_id": "F-1001",
        "cve_id": "cve-2026-1234",
        "title": "  Deserialization   flaw  ",
        "severity": "High",
        "port": "443",
        "protocol": "TCP",
        "first_seen": "2026-09-15T00:00:00Z",
        "last_seen": "2026-11-01T12:34:56+03:00",
        "description": "First line\nSecond line",
        "evidence": "Detected on /var/log/app.log\nRule 9001",
    }
    row.update(overrides)
    return row


def test_scanner_row_normalizes_asset_and_finding_together():
    normalized = normalize_scanner_row(scanner_row(), row=3)

    asset = normalized.asset
    assert asset.asset_key == "srv-001"
    assert asset.name == "Prod API 01"
    assert asset.kind == "server"                  # "host" alias
    assert asset.business_unit == "Payments"
    assert asset.criticality == "high"             # Tier 1
    assert asset.exposure == "public"              # "internet"
    assert asset.data_classification == "confidential"  # "sensitive"
    assert asset.environment == "prod"
    assert asset.status == "unknown"
    assert asset.first_seen == datetime(2026, 9, 15)
    assert asset.last_seen == datetime(2026, 11, 1, 9, 34, 56)  # +03:00 converted to UTC
    assert [(item.kind, item.normalized_value) for item in asset.identifiers] == [
        ("hostname", "prod-api-01.example.com"),
        ("ip", "10.0.0.5"),
    ]

    finding = normalized.finding
    assert finding.asset_key == "srv-001"
    assert finding.external_id == "F-1001"
    assert finding.finding_id == "F-1001"
    assert finding.title == "Deserialization flaw"
    assert finding.scanner_severity == "high"
    assert finding.cve_id == "CVE-2026-1234"
    assert finding.last_seen == datetime(2026, 11, 1, 9, 34, 56)
    assert finding.last_seen_estimated is False
    assert finding.first_seen == datetime(2026, 9, 15)
    assert finding.port == 443
    assert finding.protocol == "tcp"
    assert finding.status == "open"
    assert finding.description == "First line\nSecond line"
    assert finding.evidence == "Detected on /var/log/app.log\nRule 9001"


@pytest.mark.parametrize(
    ("key", "field"),
    [
        ("asset_key", "asset_key"),
        ("asset_name", "asset_name"),
        ("finding_id", "finding_id"),
        ("title", "title"),
        ("severity", "severity"),
        ("last_seen", "last_seen"),
    ],
)
def test_required_scanner_fields_fail_with_bounded_row_errors(key, field):
    row = scanner_row(evidence=CANARY)
    row[key] = "   "

    with pytest.raises(SecurityValidationError) as caught:
        normalize_scanner_row(row, row=7)

    assert caught.value.field == field
    assert caught.value.row == 7
    assert str(caught.value).startswith("row 7: ")
    assert CANARY not in str(caught.value)


def test_missing_last_seen_uses_the_scan_time_and_marks_it_estimated():
    row = scanner_row()
    row.pop("last_seen")

    finding = normalize_finding(row, scan_time=datetime(2026, 11, 2, 3, 4, 5, tzinfo=timezone.utc))

    assert finding.last_seen == datetime(2026, 11, 2, 3, 4, 5)
    assert finding.last_seen_estimated is True

    with pytest.raises(SecurityValidationError) as caught:
        normalize_finding(row)
    assert caught.value.field == "last_seen"


def test_external_id_is_an_alias_for_a_blank_finding_id():
    row = scanner_row(finding_id="", external_id="EXT-77")
    assert normalize_finding(row).external_id == "EXT-77"

    row = scanner_row()
    row["external_id"] = row.pop("finding_id")
    assert normalize_finding(row).external_id == "F-1001"


def test_first_seen_after_last_seen_is_rejected():
    row = scanner_row(first_seen="2026-12-01T00:00:00Z")
    with pytest.raises(SecurityValidationError) as caught:
        normalize_scanner_row(row)
    assert caught.value.field == "first_seen"

    with pytest.raises(SecurityValidationError) as caught:
        normalize_asset({
            "asset_key": "a", "asset_name": "A",
            "first_seen": "2026-12-01", "last_seen": "2026-11-01",
        })
    assert caught.value.field == "first_seen"


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "not-a-date",
        "2026-13-01T00:00:00",
        "1989-12-31T23:59:59Z",
        "2100-01-01T00:00:00Z",
        123,
        datetime(1989, 12, 31),
    ],
)
def test_invalid_timestamps_are_rejected(value):
    with pytest.raises(SecurityValidationError) as caught:
        parse_utc_timestamp(value)
    assert caught.value.field == "timestamp"


def test_timestamps_are_converted_to_naive_utc():
    assert parse_utc_timestamp(date(2026, 11, 1)) == datetime(2026, 11, 1)
    assert parse_utc_timestamp("2026-11-01T12:00:00Z") == datetime(2026, 11, 1, 12)
    assert parse_utc_timestamp("2026-11-01T12:00:00+03:00") == datetime(2026, 11, 1, 9)
    assert parse_utc_timestamp(datetime(2026, 11, 1, 12, tzinfo=timezone(timedelta(hours=-5)))) == datetime(2026, 11, 1, 17)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("critical", "critical"),
        ("CRIT", "critical"),
        ("Sev0", "critical"),
        ("important", "high"),
        ("Sev1", "high"),
        ("moderate", "medium"),
        ("s2", "medium"),
        ("minor", "low"),
        ("s4", "low"),
        ("informational", "unknown"),
        ("CVSS:9.8", "critical"),
        (9.0, "critical"),
        (8.9, "high"),
        (7.0, "high"),
        (6.9, "medium"),
        (4.0, "medium"),
        (3.9, "low"),
        (0.1, "low"),
        (0.0, "unknown"),
        (None, "unknown"),
    ],
)
def test_severity_aliases_and_numeric_scores_map_to_the_canonical_scale(value, expected):
    assert normalize_severity(value) == expected


@pytest.mark.parametrize("value", ["urgent!!", "11", "-0.1", True])
def test_invalid_severities_are_rejected_without_echoing_the_value(value):
    with pytest.raises(SecurityValidationError) as caught:
        normalize_severity(value, row=4)
    assert caught.value.field == "severity"
    assert str(value) not in str(caught.value)


def test_cve_and_vendor_identifiers_are_uppercase_and_validated():
    assert normalize_cve_id(" cve-2026-1234 ") == "CVE-2026-1234"
    assert normalize_cve_id(None) == ""
    assert normalize_vulnerability_id("cve-2026-12345") == "CVE-2026-12345"
    assert normalize_vulnerability_id("vendor-2026-001") == "VENDOR-2026-001"

    for value in ("CVE-26-1234", "CVE-2026-123", "CVE-2026-1234 extra"):
        with pytest.raises(SecurityValidationError) as caught:
            normalize_cve_id(value)
        assert caught.value.field == "cve_id"

    with pytest.raises(SecurityValidationError):
        normalize_vulnerability_id("bad id")
    with pytest.raises(SecurityValidationError):
        normalize_vulnerability_id("")


@pytest.mark.parametrize(("value", "expected"), [("443", 443), (80, 80), (80.0, 80), (" 65535 ", 65535), (1, 1)])
def test_ports_are_bounded_integers(value, expected):
    assert normalize_port(value) == expected


@pytest.mark.parametrize("value", [None, "", "   "])
def test_blank_ports_are_absent(value):
    assert normalize_port(value) is None


@pytest.mark.parametrize("value", [0, 65536, "abc", 80.5, True, "80.0"])
def test_invalid_ports_are_rejected(value):
    with pytest.raises(SecurityValidationError) as caught:
        normalize_port(value, row=2)
    assert caught.value.field == "port"


@pytest.mark.parametrize(
    ("value", "expected"),
    [("TCP", "tcp"), ("6", "tcp"), ("tcp/443", "tcp"), ("UDP", "udp"), ("17", "udp"), ("udp/53", "udp"), ("icmp", "other")],
)
def test_protocols_are_normalized(value, expected):
    assert normalize_protocol(value) == expected


def test_blank_protocol_is_absent():
    assert normalize_protocol("") is None
    assert normalize_protocol(None) is None


def test_identifiers_are_canonicalized_but_keep_their_display_value():
    hostname = normalize_identifier("hostname", " PROD-API-01.Example.COM. ")
    assert hostname.value == "PROD-API-01.Example.COM."
    assert hostname.normalized_value == "prod-api-01.example.com"

    address = normalize_identifier("ip", "2001:0DB8:0:0:0:0:0:1")
    assert address.normalized_value == "2001:db8::1"

    for value in ("AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff"):
        assert normalize_identifier("mac", value).normalized_value == "aa:bb:cc:dd:ee:ff"

    assert normalize_identifier("serial", "abc-123").normalized_value == "ABC-123"
    assert normalize_identifier("cloud_id", " i-ABC123 ").normalized_value == "i-ABC123"
    assert normalize_identifier("url", "HTTPS://Example.COM:8443/path#frag").normalized_value == "https://example.com:8443/path"


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        ("dns", "example.com"),
        ("hostname", "bad_host"),
        ("hostname", "-bad.example"),
        ("ip", "999.1.1.1"),
        ("mac", "aa:bb"),
        ("url", "ftp://example.com"),
    ],
)
def test_invalid_identifiers_are_rejected_without_echoing_the_value(kind, value):
    with pytest.raises(SecurityValidationError) as caught:
        normalize_identifier(kind, value)
    assert str(value) not in str(caught.value)


def test_identifier_lists_deduplicate_and_are_bounded():
    duplicates = normalize_identifiers([
        {"kind": "hostname", "value": "APP.EXAMPLE.COM"},
        {"kind": "hostname", "value": "app.example.com."},
        {"kind": "ip", "value": "10.0.0.1"},
    ])
    assert [(item.kind, item.normalized_value) for item in duplicates] == [
        ("hostname", "app.example.com"),
        ("ip", "10.0.0.1"),
    ]
    assert normalize_identifiers(None) == ()

    with pytest.raises(SecurityValidationError):
        normalize_identifiers("hostname")
    with pytest.raises(SecurityValidationError):
        normalize_identifiers([{"kind": "ip", "value": "10.0.0.1"}, "bad"])
    with pytest.raises(SecurityValidationError) as caught:
        normalize_identifiers([{"kind": "serial", "value": f"S{index}"} for index in range(MAX_IDENTIFIERS + 1)])
    assert caught.value.field == "identifiers"


def test_asset_ip_is_stored_once_as_a_normalized_identifier():
    asset = normalize_asset({
        "asset_key": "a",
        "asset_name": "A",
        "asset_ip": "10.0.0.1",
        "identifiers": [{"kind": "ip", "value": "10.0.0.1"}],
    })
    assert [(item.kind, item.normalized_value) for item in asset.identifiers] == [("ip", "10.0.0.1")]


def test_asset_enums_use_documented_aliases_and_unknown_for_unmapped_values():
    asset = normalize_asset({
        "asset_key": " a ",
        "asset_name": " Asset ",
        "kind": "VIRTUAL-MACHINE",
        "criticality": "Tier 0",
        "exposure": "External",
        "data_classification": "Secret",
        "environment": "QA",
        "status": "Decommissioned",
    })
    assert asset.asset_key == "a"
    assert asset.name == "Asset"
    assert (asset.kind, asset.criticality, asset.exposure, asset.data_classification, asset.environment, asset.status) == (
        "server", "critical", "public", "restricted", "staging", "retired",
    )
    assert asset.first_seen is None and asset.last_seen is None and asset.identifiers == ()

    unknown = normalize_asset({"asset_key": "b", "asset_name": "B", "kind": "toaster", "criticality": "???", "status": "???"})
    assert (unknown.kind, unknown.criticality, unknown.status) == ("unknown", "unknown", "unknown")


def test_asset_and_vulnerability_required_fields():
    with pytest.raises(SecurityValidationError) as caught:
        normalize_asset({"asset_name": "missing key"})
    assert caught.value.field == "asset_key"

    with pytest.raises(SecurityValidationError) as caught:
        normalize_asset({"asset_key": "a"})
    assert caught.value.field == "asset_name"

    with pytest.raises(SecurityValidationError) as caught:
        normalize_vulnerability({"title": "missing id"})
    assert caught.value.field == "canonical_id"


def test_vulnerability_normalization_parses_cvss_epss_kev_and_dates():
    vulnerability = normalize_vulnerability({
        "cve_id": "cve-2026-12345",
        "title": "  Parser  flaw ",
        "description": "Description",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": "9.8",
        "epss_score": "0.42",
        "kev": "known_exploited",
        "published_at": "2026-02-10",
        "modified_at": "2026-02-11T12:00:00Z",
        "source_url": "HTTPS://Example.INVALID:443/CVE-2026-12345#section",
        "status": "Active",
    })

    assert vulnerability.canonical_id == "CVE-2026-12345"
    assert vulnerability.title == "Parser flaw"
    assert vulnerability.description == "Description"
    assert vulnerability.severity == "critical"
    assert vulnerability.cvss_version == "3.1"
    assert vulnerability.cvss_score == 9.8
    assert vulnerability.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert vulnerability.epss_score == 0.42
    assert vulnerability.kev is True
    assert vulnerability.published_at == datetime(2026, 2, 10)
    assert vulnerability.modified_at == datetime(2026, 2, 11, 12)
    assert vulnerability.source_url == "https://example.invalid/CVE-2026-12345"
    assert vulnerability.status == "active"


def test_vulnerability_aliases_and_severity_precedence():
    vulnerability = normalize_vulnerability({
        "canonical_id": "vendor-2026-1",
        "cve_id": "CVE-2026-9999",
        "severity": "low",
        "cvss_score": 9.8,
    })
    assert vulnerability.canonical_id == "VENDOR-2026-1"
    assert vulnerability.severity == "low"

    aliased = normalize_vulnerability({"cve": "cve-2026-1234", "cvss_score": 5.0})
    assert aliased.canonical_id == "CVE-2026-1234"
    assert aliased.severity == "medium"
    assert aliased.cvss_version == ""

    assert normalize_vulnerability({"cve_id": "CVE-2026-1234", "status": "withdrawn"}).status == "rejected"


@pytest.mark.parametrize(
    "row",
    [
        {"cve_id": "CVE-2026-1234", "cvss_score": 10.1},
        {"cve_id": "CVE-2026-1234", "cvss_score": True},
        {"cve_id": "CVE-2026-1234", "epss_score": 1.1},
        {"cve_id": "CVE-2026-1234", "cvss_version": "3"},
        {"cve_id": "CVE-2026-1234", "kev": "maybe"},
        {"cve_id": "CVE-2026-1234", "published_at": "2026-03-01", "modified_at": "2026-02-01"},
        {"cve_id": "CVE-2026-1234", "source_url": "https://example.com:bad"},
    ],
)
def test_invalid_vulnerability_fields_are_rejected(row):
    with pytest.raises(SecurityValidationError):
        normalize_vulnerability(row)


def test_booleans_accept_documented_aliases_and_reject_unknown_tokens():
    for value in (True, "true", "YES", "1", "kev", "known_exploited"):
        assert parse_boolean(value, field="kev") is True
    for value in (False, "false", "no", "0", "none", "not_known", None):
        assert parse_boolean(value, field="kev") is False
    with pytest.raises(SecurityValidationError):
        parse_boolean("maybe", field="kev")


def test_urls_drop_credentials_fragments_and_default_ports():
    assert normalize_url("HTTPS://Example.COM:443/a?b=1#frag") == "https://example.com/a?b=1"
    assert normalize_url("http://example.com:80/") == "http://example.com/"
    assert normalize_url("http://example.com:8080/x") == "http://example.com:8080/x"
    assert normalize_url("https://[2001:db8::1]:8443/x") == "https://[2001:db8::1]:8443/x"
    assert normalize_url(None) == ""


@pytest.mark.parametrize(
    "value",
    [
        "example.com",
        "ftp://example.com",
        "https://user:pass@example.com",
        "https://example.com:99999",
        "http://[::1",
        "https://example.com/\nheader",
    ],
)
def test_invalid_urls_are_rejected_without_echoing_the_value(value):
    with pytest.raises(SecurityValidationError) as caught:
        normalize_url(value)
    assert str(value) not in str(caught.value)


def test_canonical_payload_hash_is_order_independent_and_rejects_non_json_values():
    first = {"b": 2, "a": [1, {"z": 1, "y": 2}]}
    second = {"a": [1, {"y": 2, "z": 1}], "b": 2}
    assert canonical_payload_hash(first) == canonical_payload_hash(second)
    assert canonical_payload_hash([1, 2]) == canonical_payload_hash((1, 2))
    assert canonical_payload_hash("payload") == canonical_payload_hash(b"payload")
    assert len(canonical_payload_hash(first)) == 64

    for value in (42, {"a": {1, 2}}, {"score": float("nan")}):
        with pytest.raises(SecurityValidationError) as caught:
            canonical_payload_hash(value)
        assert caught.value.field == "payload"


def test_validation_errors_are_bounded_and_value_free():
    error = SecurityValidationError("severity", "x" * 1_000, row=9)
    assert len(str(error)) <= 300
    assert str(error).startswith("row 9: severity: ")
    assert error.field == "severity"
    assert error.row == 9
