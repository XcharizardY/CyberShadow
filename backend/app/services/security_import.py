"""Normalization, validation and import for structured security records (SA1-2/SA1-3/SA1-4, plan section 13).

The normalization half of this module deliberately performs no database work. Adapters hand it canonical dictionaries,
it returns immutable records or a bounded `SecurityValidationError`, and the importer decides how to upsert them.
Keeping validation pure makes the scanner/CVE contracts testable without a fixture database and keeps raw row contents
out of error text. The `import_scanner_file` entry point in the database-facing half parses a bounded CSV/JSON upload,
resolves the connector and run, and writes assets, findings, source records and observations. `import_cve_file` parses a
bounded CVE/advisory JSON snapshot, enriches scanner-created vulnerability stubs, and upserts/links advisory and patch
metadata.

Error messages name a canonical field and, when the caller supplies one, the input row number. They never echo a value:
scanner evidence can contain host paths or secrets, and an error summary must not become a second copy of the source.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from hashlib import sha256
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import (
    SecurityAdvisory,
    SecurityAsset,
    SecurityAssetIdentifier,
    SecurityConnector,
    SecurityConnectorRun,
    SecurityFinding,
    SecurityFindingEvent,
    SecurityFindingObservation,
    SecurityPatch,
    SecuritySourceRecord,
    SecurityVulnerability,
    SecurityVulnerabilityAdvisory,
    SecurityVulnerabilityPatch,
    SecurityVulnerabilitySource,
)
from .audit import audit
from .security_risk import recompute_for_assets, recompute_for_vulnerabilities

logger = logging.getLogger("cybershadow.security_import")

MAX_ASSET_KEY = 160
MAX_ASSET_NAME = 255
MAX_TITLE = 255
MAX_EXTERNAL_ID = 160
MAX_CVE_ID = 80
MAX_ADVISORY_ID = 120
MAX_PATCH_ID = 160
MAX_VENDOR = 120
MAX_VERSION = 80
MAX_DESCRIPTION = 20_000
MAX_EVIDENCE = 8_000
MAX_IDENTIFIER = 500
MAX_IDENTIFIERS = 50
MAX_URL = 500
MIN_TIMESTAMP = datetime(1990, 1, 1)
MAX_TIMESTAMP = datetime(2100, 1, 1)

SEVERITIES = frozenset({"critical", "high", "medium", "low", "unknown"})
ASSET_KINDS = frozenset({"server", "workstation", "cloud_resource", "application", "network_device", "identity", "unknown"})
CRITICALITIES = frozenset({"low", "medium", "high", "critical", "unknown"})
EXPOSURES = frozenset({"internal", "partner", "public", "unknown"})
DATA_CLASSIFICATIONS = frozenset({"public", "internal", "confidential", "restricted", "unknown"})
ENVIRONMENTS = frozenset({"prod", "staging", "dev", "unknown"})
ASSET_STATUSES = frozenset({"active", "retired", "unknown"})
FINDING_STATUSES = frozenset({"open", "triaged", "remediated", "accepted_risk", "false_positive", "closed"})
PROTOCOLS = frozenset({"tcp", "udp", "other"})
VULNERABILITY_STATUSES = frozenset({"active", "rejected", "unknown"})
IDENTIFIER_KINDS = frozenset({"hostname", "ip", "mac", "cloud_id", "serial", "url"})

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_VENDOR_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9._:/-]{0,79}$")
_SOURCE_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9._:/-]{0,159}$")
_VECTOR_VERSION_RE = re.compile(r"^CVSS:(\d+\.\d+)/", re.IGNORECASE)
_VERSION_RE = re.compile(r"^\d+\.\d+$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?:[-:.]?[0-9A-Fa-f]{2}){5}$")

_SEVERITY_ALIASES = {
    "critical": "critical", "crit": "critical", "urgent": "critical", "blocker": "critical",
    "sev0": "critical", "s0": "critical",
    "high": "high", "important": "high", "major": "high", "sev1": "high", "s1": "high",
    "medium": "medium", "med": "medium", "moderate": "medium", "sev2": "medium", "s2": "medium",
    "low": "low", "minor": "low", "sev3": "low", "s3": "low", "sev4": "low", "s4": "low",
    "unknown": "unknown", "none": "unknown", "info": "unknown", "informational": "unknown",
}
_ASSET_KIND_ALIASES = {
    "server": "server", "host": "server", "vm": "server", "virtual_machine": "server",
    "workstation": "workstation", "desktop": "workstation", "laptop": "workstation",
    "cloud_resource": "cloud_resource", "cloud": "cloud_resource", "cloud_instance": "cloud_resource",
    "application": "application", "app": "application", "service": "application",
    "network_device": "network_device", "network": "network_device", "router": "network_device",
    "switch": "network_device", "firewall": "network_device",
    "identity": "identity", "user": "identity", "account": "identity",
    "unknown": "unknown",
}
_CRITICALITY_ALIASES = {
    "low": "low", "medium": "medium", "med": "medium", "moderate": "medium",
    "high": "high", "critical": "critical", "tier0": "critical", "tier1": "high",
    "tier2": "medium", "tier3": "low", "tier 0": "critical", "tier 1": "high",
    "tier 2": "medium", "tier 3": "low", "unknown": "unknown",
}
_EXPOSURE_ALIASES = {
    "internal": "internal", "partner": "partner", "public": "public",
    "external": "public", "internet": "public", "unknown": "unknown",
}
_DATA_ALIASES = {
    "public": "public", "internal": "internal", "confidential": "confidential",
    "restricted": "restricted", "sensitive": "confidential", "secret": "restricted", "unknown": "unknown",
}
_ENVIRONMENT_ALIASES = {
    "prod": "prod", "production": "prod", "staging": "staging", "stage": "staging",
    "test": "staging", "qa": "staging", "dev": "dev", "development": "dev", "unknown": "unknown",
}
_ASSET_STATUS_ALIASES = {
    "active": "active", "retired": "retired", "decommissioned": "retired", "inactive": "retired",
    "unknown": "unknown",
}
_FINDING_STATUS_ALIASES = {
    "open": "open", "new": "open", "active": "open",
    "triaged": "triaged", "in_progress": "triaged", "investigating": "triaged",
    "remediated": "remediated", "fixed": "remediated", "resolved": "remediated",
    "accepted_risk": "accepted_risk", "risk_accepted": "accepted_risk", "accepted": "accepted_risk",
    "false_positive": "false_positive", "false-positive": "false_positive", "fp": "false_positive",
    "closed": "closed", "done": "closed",
}
_VULNERABILITY_STATUS_ALIASES = {
    "active": "active", "rejected": "rejected", "withdrawn": "rejected", "unknown": "unknown",
}
_TRUE = frozenset({"1", "true", "yes", "y", "t", "kev", "known", "known exploited", "known_exploited"})
_FALSE = frozenset({"0", "false", "no", "n", "f", "none", "unknown", "not known", "not_known"})


class SecurityValidationError(ValueError):
    """A bounded, value-free description of one invalid structured record."""

    def __init__(self, field: str, message: str, *, row: int | None = None):
        self.field = field
        self.message = message
        self.row = row
        prefix = f"row {row}: " if row is not None else ""
        super().__init__(f"{prefix}{field}: {message}"[:300])


@dataclass(frozen=True)
class NormalizedIdentifier:
    kind: str
    value: str
    normalized_value: str


@dataclass(frozen=True)
class NormalizedAsset:
    asset_key: str
    name: str
    kind: str = "unknown"
    business_unit: str = ""
    criticality: str = "unknown"
    exposure: str = "unknown"
    data_classification: str = "unknown"
    environment: str = "unknown"
    status: str = "unknown"
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    identifiers: tuple[NormalizedIdentifier, ...] = ()


@dataclass(frozen=True)
class NormalizedFinding:
    asset_key: str
    external_id: str
    title: str
    scanner_severity: str
    last_seen: datetime
    last_seen_estimated: bool
    first_seen: datetime | None = None
    cve_id: str | None = None
    description: str = ""
    evidence: str = ""
    port: int | None = None
    protocol: str | None = None
    service: str | None = None
    path: str | None = None
    status: str = "open"

    @property
    def finding_id(self) -> str:
        """The scanner-facing name for the stable external id."""
        return self.external_id


@dataclass(frozen=True)
class NormalizedVulnerability:
    canonical_id: str
    title: str = ""
    description: str = ""
    severity: str = "unknown"
    cvss_version: str = ""
    cvss_score: float | None = None
    cvss_vector: str = ""
    epss_score: float | None = None
    kev: bool = False
    published_at: datetime | None = None
    modified_at: datetime | None = None
    source_url: str = ""
    status: str = "unknown"


@dataclass(frozen=True)
class NormalizedAdvisory:
    vendor: str
    advisory_id: str
    title: str = ""
    url: str = ""
    published_at: datetime | None = None
    updated_at: datetime | None = None
    severity: str = "unknown"


@dataclass(frozen=True)
class NormalizedPatch:
    vendor: str
    patch_id: str
    title: str = ""
    version: str = ""
    release_date: date | None = None
    url: str = ""
    description: str = ""


@dataclass(frozen=True)
class NormalizedCveRecord:
    """One CVE snapshot row plus the advisory/patch metadata carried with it."""
    vulnerability: NormalizedVulnerability
    advisories: tuple[NormalizedAdvisory, ...] = ()
    patches: tuple[NormalizedPatch, ...] = ()
    patch_refs: tuple[str, ...] = ()
    advisory_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class NormalizedScannerRow:
    asset: NormalizedAsset
    finding: NormalizedFinding


def _missing(value: object) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _first_present(raw: Mapping, *keys: str) -> object:
    """Return the first key that carries a value, so a blank alias does not mask a populated one."""
    for key in keys:
        value = raw.get(key)
        if not _missing(value):
            return value
    return None


def _text(
    value: object,
    field: str,
    *,
    row: int | None = None,
    required: bool = False,
    max_length: int,
    default: str = "",
    one_line: bool = False,
) -> str:
    if _missing(value):
        if required:
            raise SecurityValidationError(field, "is required", row=row)
        return default
    if isinstance(value, (Mapping, list, tuple, set, bool)):
        raise SecurityValidationError(field, "must be text", row=row)
    text = str(value).strip()
    if not text:
        if required:
            raise SecurityValidationError(field, "is required", row=row)
        return default
    if one_line:
        text = " ".join(text.split())
    if len(text) > max_length:
        raise SecurityValidationError(field, f"must be at most {max_length} characters", row=row)
    return text


def _optional_text(value: object, field: str, *, row: int | None = None, max_length: int) -> str | None:
    text = _text(value, field, row=row, max_length=max_length)
    return text or None


def _enum(
    value: object,
    field: str,
    aliases: Mapping[str, str],
    *,
    row: int | None = None,
    default: str,
    unknown: str,
    reject_unknown: bool = False,
) -> str:
    if _missing(value):
        return default
    token = " ".join(str(value).strip().lower().replace("-", "_").split())
    if token in aliases:
        return aliases[token]
    if reject_unknown:
        raise SecurityValidationError(field, "is not a recognized value", row=row)
    return unknown


def normalize_severity(value: object, *, field: str = "severity", row: int | None = None) -> str:
    """Map scanner severity aliases and numeric CVSS scores to the canonical five-level scale."""
    if _missing(value):
        return "unknown"
    token = " ".join(str(value).strip().lower().split())
    if token.startswith("cvss:"):
        token = token[5:].strip()
    if token in _SEVERITY_ALIASES:
        return _SEVERITY_ALIASES[token]
    try:
        number = float(token)
    except ValueError as exc:
        raise SecurityValidationError(field, "is not a recognized severity", row=row) from exc
    if not 0.0 <= number <= 10.0:
        raise SecurityValidationError(field, "must be between 0 and 10", row=row)
    if number >= 9.0:
        return "critical"
    if number >= 7.0:
        return "high"
    if number >= 4.0:
        return "medium"
    if number > 0.0:
        return "low"
    return "unknown"


def normalize_cve_id(value: object, *, field: str = "cve_id", row: int | None = None, required: bool = False) -> str:
    """Uppercase and validate a CVE identifier; an empty optional value returns ''."""
    text = _text(value, field, row=row, required=required, max_length=MAX_CVE_ID, one_line=True).upper()
    if not text:
        return ""
    if not _CVE_RE.fullmatch(text):
        raise SecurityValidationError(field, "must look like CVE-YYYY-NNNN", row=row)
    return text


def normalize_vulnerability_id(
    value: object, *, field: str = "canonical_id", row: int | None = None, required: bool = True,
) -> str:
    """Canonicalize a CVE or vendor vulnerability id; canonical keys are uppercase."""
    text = _text(value, field, row=row, required=required, max_length=MAX_CVE_ID, one_line=True).upper()
    if not text:
        return ""
    if _CVE_RE.fullmatch(text) or _VENDOR_ID_RE.fullmatch(text):
        return text
    raise SecurityValidationError(field, "must be a CVE or vendor vulnerability id", row=row)


def parse_utc_timestamp(value: object, *, field: str = "timestamp", row: int | None = None) -> datetime:
    """Parse ISO-8601 into a naive UTC datetime, matching the existing SQLite DateTime convention."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime.combine(value, datetime.min.time())
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise SecurityValidationError(field, "must be an ISO-8601 timestamp", row=row) from exc
    else:
        raise SecurityValidationError(field, "must be an ISO-8601 timestamp", row=row)
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    if not MIN_TIMESTAMP <= parsed < MAX_TIMESTAMP:
        raise SecurityValidationError(field, "must be between 1990 and 2100", row=row)
    return parsed


def _optional_timestamp(value: object, *, field: str, row: int | None = None) -> datetime | None:
    return None if _missing(value) else parse_utc_timestamp(value, field=field, row=row)


def normalize_url(value: object, *, field: str = "url", row: int | None = None, required: bool = False) -> str:
    """Validate an HTTP(S) URL and produce a stable form without credentials, fragments or default ports."""
    text = _text(value, field, row=row, required=required, max_length=MAX_URL)
    if not text:
        return ""
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        raise SecurityValidationError(field, "must not contain control characters", row=row)
    try:
        parts = urlsplit(text)
        hostname = parts.hostname
    except ValueError as exc:
        raise SecurityValidationError(field, "must be an HTTP or HTTPS URL", row=row) from exc
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not hostname:
        raise SecurityValidationError(field, "must be an HTTP or HTTPS URL", row=row)
    if parts.username or parts.password:
        raise SecurityValidationError(field, "must not contain credentials", row=row)
    try:
        port = parts.port
    except ValueError as exc:
        raise SecurityValidationError(field, "has an invalid port", row=row) from exc
    host = hostname.lower().rstrip(".")
    if not host:
        raise SecurityValidationError(field, "must be an HTTP or HTTPS URL", row=row)
    if ":" in host:
        host = f"[{host}]"
    default_port = 443 if scheme == "https" else 80
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parts.path, parts.query, ""))


def _normalize_hostname(value: str, *, row: int | None) -> str:
    host = value.lower().rstrip(".")
    if len(host) > 253 or not host:
        raise SecurityValidationError("identifier value", "is not a valid hostname", row=row)
    labels = host.split(".")
    if any(not label or len(label) > 63 or not _HOST_LABEL_RE.fullmatch(label) for label in labels):
        raise SecurityValidationError("identifier value", "is not a valid hostname", row=row)
    return host


def normalize_identifier(kind: object, value: object, *, row: int | None = None) -> NormalizedIdentifier:
    """Normalize one asset identifier while preserving its original value for display."""
    identifier_kind = _text(kind, "identifier kind", row=row, required=True, max_length=32, one_line=True).lower()
    if identifier_kind not in IDENTIFIER_KINDS:
        raise SecurityValidationError("identifier kind", "is not a recognized identifier kind", row=row)
    original = _text(value, "identifier value", row=row, required=True, max_length=MAX_IDENTIFIER)
    if identifier_kind == "hostname":
        normalized = _normalize_hostname(original, row=row)
    elif identifier_kind == "ip":
        try:
            normalized = str(ipaddress.ip_address(original))
        except ValueError as exc:
            raise SecurityValidationError("identifier value", "is not a valid IP address", row=row) from exc
    elif identifier_kind == "mac":
        if not _MAC_RE.fullmatch(original):
            raise SecurityValidationError("identifier value", "is not a valid MAC address", row=row)
        digits = re.sub(r"[^0-9A-Fa-f]", "", original).lower()
        normalized = ":".join(digits[index:index + 2] for index in range(0, 12, 2))
    elif identifier_kind == "url":
        normalized = normalize_url(original, field="identifier value", row=row, required=True)
    elif identifier_kind == "serial":
        normalized = original.upper()
    else:  # cloud_id values are opaque and can be case-sensitive
        normalized = original
    return NormalizedIdentifier(kind=identifier_kind, value=original, normalized_value=normalized)


def normalize_identifiers(values: object, *, row: int | None = None) -> tuple[NormalizedIdentifier, ...]:
    """Normalize a bounded identifier list and remove duplicates by canonical kind/value."""
    if values is None:
        return ()
    if isinstance(values, (str, bytes, Mapping)) or not isinstance(values, Iterable):
        raise SecurityValidationError("identifiers", "must be a list", row=row)
    items = list(values)
    if len(items) > MAX_IDENTIFIERS:
        raise SecurityValidationError("identifiers", f"must contain at most {MAX_IDENTIFIERS} entries", row=row)
    normalized: list[NormalizedIdentifier] = []
    seen: set[tuple[str, str]] = set()
    for item in items:
        if isinstance(item, NormalizedIdentifier):
            identifier = item
        elif isinstance(item, Mapping):
            identifier = normalize_identifier(item.get("kind"), item.get("value"), row=row)
        else:
            raise SecurityValidationError("identifiers", "entries must be objects with kind and value", row=row)
        key = (identifier.kind, identifier.normalized_value)
        if key not in seen:
            seen.add(key)
            normalized.append(identifier)
    return tuple(normalized)


def normalize_asset(raw: object, *, row: int | None = None) -> NormalizedAsset:
    """Normalize the asset fields shared by scanner rows and asset imports."""
    if not isinstance(raw, Mapping):
        raise SecurityValidationError("asset", "must be an object", row=row)
    asset_key = _text(raw.get("asset_key"), "asset_key", row=row, required=True, max_length=MAX_ASSET_KEY, one_line=True)
    name = _text(raw.get("asset_name"), "asset_name", row=row, required=True, max_length=MAX_ASSET_NAME, one_line=True)
    identifiers = list(normalize_identifiers(raw.get("identifiers"), row=row))
    for key in ("asset_ip", "ip_address", "ip"):
        if not _missing(raw.get(key)):
            identifiers.append(normalize_identifier("ip", raw.get(key), row=row))
    unique: dict[tuple[str, str], NormalizedIdentifier] = {}
    for identifier in identifiers:
        unique.setdefault((identifier.kind, identifier.normalized_value), identifier)
    first_seen = _optional_timestamp(raw.get("first_seen"), field="first_seen", row=row)
    last_seen = _optional_timestamp(raw.get("last_seen"), field="last_seen", row=row)
    if first_seen is not None and last_seen is not None and first_seen > last_seen:
        raise SecurityValidationError("first_seen", "must not be after last_seen", row=row)
    return NormalizedAsset(
        asset_key=asset_key,
        name=name,
        kind=_enum(raw.get("kind"), "kind", _ASSET_KIND_ALIASES, row=row, default="unknown", unknown="unknown"),
        business_unit=_text(raw.get("business_unit"), "business_unit", row=row, max_length=120, one_line=True),
        criticality=_enum(raw.get("criticality"), "criticality", _CRITICALITY_ALIASES, row=row, default="unknown", unknown="unknown"),
        exposure=_enum(raw.get("exposure"), "exposure", _EXPOSURE_ALIASES, row=row, default="unknown", unknown="unknown"),
        data_classification=_enum(
            raw.get("data_classification"), "data_classification", _DATA_ALIASES,
            row=row, default="unknown", unknown="unknown",
        ),
        environment=_enum(raw.get("environment"), "environment", _ENVIRONMENT_ALIASES, row=row, default="unknown", unknown="unknown"),
        status=_enum(raw.get("status"), "status", _ASSET_STATUS_ALIASES, row=row, default="unknown", unknown="unknown"),
        first_seen=first_seen,
        last_seen=last_seen,
        identifiers=tuple(unique.values()),
    )


def normalize_port(value: object, *, field: str = "port", row: int | None = None) -> int | None:
    if _missing(value):
        return None
    if isinstance(value, bool):
        raise SecurityValidationError(field, "must be an integer between 1 and 65535", row=row)
    if isinstance(value, float):
        if not value.is_integer():
            raise SecurityValidationError(field, "must be an integer between 1 and 65535", row=row)
        number = int(value)
    else:
        try:
            number = int(str(value).strip())
        except ValueError as exc:
            raise SecurityValidationError(field, "must be an integer between 1 and 65535", row=row) from exc
    if not 1 <= number <= 65535:
        raise SecurityValidationError(field, "must be between 1 and 65535", row=row)
    return number


def normalize_protocol(value: object, *, field: str = "protocol", row: int | None = None) -> str | None:
    if _missing(value):
        return None
    token = " ".join(str(value).strip().lower().replace("-", "_").split())
    if token in {"tcp", "6"} or token.startswith("tcp"):
        return "tcp"
    if token in {"udp", "17"} or token.startswith("udp"):
        return "udp"
    return "other"


def normalize_finding_status(value: object, *, field: str = "status", row: int | None = None) -> str:
    if _missing(value):
        return "open"
    token = " ".join(str(value).strip().lower().replace("-", "_").split())
    if token in _FINDING_STATUS_ALIASES:
        return _FINDING_STATUS_ALIASES[token]
    raise SecurityValidationError(field, "is not a recognized finding status", row=row)


def normalize_finding(
    raw: object, *, row: int | None = None, scan_time: datetime | str | None = None,
) -> NormalizedFinding:
    """Normalize one scanner finding. A missing last_seen falls back to scan_time and is marked estimated."""
    if not isinstance(raw, Mapping):
        raise SecurityValidationError("finding", "must be an object", row=row)
    asset_key = _text(raw.get("asset_key"), "asset_key", row=row, required=True, max_length=MAX_ASSET_KEY, one_line=True)
    external_id = _text(
        _first_present(raw, "finding_id", "external_id"), "finding_id",
        row=row, required=True, max_length=MAX_EXTERNAL_ID, one_line=True,
    )
    title = _text(raw.get("title"), "title", row=row, required=True, max_length=MAX_TITLE, one_line=True)
    if _missing(raw.get("severity")):
        raise SecurityValidationError("severity", "is required", row=row)
    severity = normalize_severity(raw.get("severity"), field="severity", row=row)
    estimated = _missing(raw.get("last_seen"))
    if estimated:
        if scan_time is None:
            raise SecurityValidationError("last_seen", "is required unless a scan time is supplied", row=row)
        last_seen = parse_utc_timestamp(scan_time, field="scan_time", row=row)
    else:
        last_seen = parse_utc_timestamp(raw.get("last_seen"), field="last_seen", row=row)
    first_seen = _optional_timestamp(raw.get("first_seen"), field="first_seen", row=row)
    if first_seen is not None and first_seen > last_seen:
        raise SecurityValidationError("first_seen", "must not be after last_seen", row=row)
    cve_id = normalize_cve_id(raw.get("cve_id"), row=row)
    return NormalizedFinding(
        asset_key=asset_key,
        external_id=external_id,
        title=title,
        scanner_severity=severity,
        last_seen=last_seen,
        last_seen_estimated=estimated,
        first_seen=first_seen,
        cve_id=cve_id or None,
        description=_text(raw.get("description"), "description", row=row, max_length=MAX_DESCRIPTION),
        evidence=_text(raw.get("evidence"), "evidence", row=row, max_length=MAX_EVIDENCE),
        port=normalize_port(raw.get("port"), row=row),
        protocol=normalize_protocol(raw.get("protocol"), row=row),
        service=_optional_text(raw.get("service"), "service", row=row, max_length=120),
        path=_optional_text(raw.get("path"), "path", row=row, max_length=500),
        status=normalize_finding_status(raw.get("status"), row=row),
    )


def normalize_scanner_row(
    raw: object, *, row: int | None = None, scan_time: datetime | str | None = None,
) -> NormalizedScannerRow:
    """Normalize the shared asset fields and the finding fields of one scanner row."""
    return NormalizedScannerRow(
        asset=normalize_asset(raw, row=row),
        finding=normalize_finding(raw, row=row, scan_time=scan_time),
    )


def _parse_float(value: object, field: str, *, row: int | None, minimum: float, maximum: float) -> float | None:
    if _missing(value):
        return None
    if isinstance(value, bool):
        raise SecurityValidationError(field, f"must be a number between {minimum:g} and {maximum:g}", row=row)
    try:
        number = float(str(value).strip())
    except ValueError as exc:
        raise SecurityValidationError(field, f"must be a number between {minimum:g} and {maximum:g}", row=row) from exc
    if not minimum <= number <= maximum:
        raise SecurityValidationError(field, f"must be between {minimum:g} and {maximum:g}", row=row)
    return number


def parse_boolean(value: object, *, field: str, row: int | None = None) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    token = " ".join(str(value).strip().lower().replace("_", " ").split())
    if token in _TRUE:
        return True
    if token in _FALSE:
        return False
    raise SecurityValidationError(field, "must be true or false", row=row)


def normalize_vulnerability(raw: object, *, row: int | None = None) -> NormalizedVulnerability:
    """Normalize a CVE/vendor record from the documented CVE snapshot shape."""
    if not isinstance(raw, Mapping):
        raise SecurityValidationError("vulnerability", "must be an object", row=row)
    canonical_id = normalize_vulnerability_id(
        _first_present(raw, "canonical_id", "cve_id", "cve"), row=row, required=True,
    )
    cvss_score = _parse_float(raw.get("cvss_score"), "cvss_score", row=row, minimum=0.0, maximum=10.0)
    cvss_vector = _text(raw.get("cvss_vector"), "cvss_vector", row=row, max_length=MAX_TITLE)
    version = _text(raw.get("cvss_version"), "cvss_version", row=row, max_length=8, one_line=True)
    if not version and cvss_vector:
        match = _VECTOR_VERSION_RE.match(cvss_vector)
        version = match.group(1) if match else ""
    if version and not _VERSION_RE.fullmatch(version):
        raise SecurityValidationError("cvss_version", "must look like 3.1 or 4.0", row=row)
    if _missing(raw.get("severity")):
        severity = normalize_severity(cvss_score)
    else:
        severity = normalize_severity(raw.get("severity"), row=row)
    published_at = _optional_timestamp(raw.get("published_at"), field="published_at", row=row)
    modified_at = _optional_timestamp(raw.get("modified_at"), field="modified_at", row=row)
    if published_at is not None and modified_at is not None and published_at > modified_at:
        raise SecurityValidationError("published_at", "must not be after modified_at", row=row)
    return NormalizedVulnerability(
        canonical_id=canonical_id,
        title=_text(raw.get("title"), "title", row=row, max_length=MAX_TITLE, one_line=True),
        description=_text(raw.get("description"), "description", row=row, max_length=MAX_DESCRIPTION),
        severity=severity,
        cvss_version=version,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        epss_score=_parse_float(raw.get("epss_score"), "epss_score", row=row, minimum=0.0, maximum=1.0),
        kev=parse_boolean(raw.get("kev"), field="kev", row=row),
        published_at=published_at,
        modified_at=modified_at,
        source_url=normalize_url(raw.get("source_url"), field="source_url", row=row),
        status=_enum(
            raw.get("status"), "status", _VULNERABILITY_STATUS_ALIASES,
            row=row, default="unknown", unknown="unknown",
        ),
    )


def _normalize_source_id(value: object, field: str, *, row: int | None, max_length: int) -> str:
    """Canonicalize a vendor advisory/patch id so a re-import does not create a case variant."""
    text = _text(value, field, row=row, required=True, max_length=max_length, one_line=True).upper()
    if not _SOURCE_ID_RE.fullmatch(text):
        raise SecurityValidationError(field, "must be an uppercase source identifier", row=row)
    return text


def _optional_date(value: object, *, field: str, row: int | None = None) -> date | None:
    if _missing(value):
        return None
    return parse_utc_timestamp(value, field=field, row=row).date()


def normalize_advisory(raw: object, *, row: int | None = None) -> NormalizedAdvisory:
    """Normalize the advisory metadata embedded in a CVE snapshot or referenced by id."""
    if not isinstance(raw, Mapping):
        raise SecurityValidationError("advisory", "must be an object", row=row)
    advisory_id = _normalize_source_id(
        raw.get("advisory_id"), "advisory_id", row=row, max_length=MAX_ADVISORY_ID,
    )
    published_at = _optional_timestamp(raw.get("published_at"), field="published_at", row=row)
    updated_at = _optional_timestamp(
        _first_present(raw, "updated_at", "modified_at"), field="updated_at", row=row,
    )
    if published_at is not None and updated_at is not None and published_at > updated_at:
        raise SecurityValidationError("published_at", "must not be after updated_at", row=row)
    return NormalizedAdvisory(
        vendor=_text(raw.get("vendor"), "vendor", row=row, max_length=MAX_VENDOR, one_line=True),
        advisory_id=advisory_id,
        title=_text(raw.get("title"), "title", row=row, max_length=MAX_TITLE, one_line=True),
        url=normalize_url(_first_present(raw, "url", "source_url"), field="url", row=row),
        published_at=published_at,
        updated_at=updated_at,
        severity=normalize_severity(raw.get("severity"), row=row),
    )


def normalize_patch(raw: object, *, row: int | None = None) -> NormalizedPatch:
    """Normalize the patch metadata embedded in a CVE snapshot or referenced by id."""
    if not isinstance(raw, Mapping):
        raise SecurityValidationError("patch", "must be an object", row=row)
    return NormalizedPatch(
        vendor=_text(raw.get("vendor"), "vendor", row=row, max_length=MAX_VENDOR, one_line=True),
        patch_id=_normalize_source_id(raw.get("patch_id"), "patch_id", row=row, max_length=MAX_PATCH_ID),
        title=_text(raw.get("title"), "title", row=row, max_length=MAX_TITLE, one_line=True),
        version=_text(raw.get("version"), "version", row=row, max_length=MAX_VERSION, one_line=True),
        release_date=_optional_date(raw.get("release_date"), field="release_date", row=row),
        url=normalize_url(_first_present(raw, "url", "source_url"), field="url", row=row),
        description=_text(raw.get("description"), "description", row=row, max_length=MAX_DESCRIPTION),
    )


def _normalize_nested(value: object, normalizer, field: str, *, row: int | None) -> tuple:
    if value is None:
        return ()
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Iterable):
        raise SecurityValidationError(field, "must be a list", row=row)
    items = list(value)
    if len(items) > MAX_CVE_NESTED_RECORDS:
        raise SecurityValidationError(field, f"must contain at most {MAX_CVE_NESTED_RECORDS} entries", row=row)
    normalized = []
    for index, item in enumerate(items, start=1):
        try:
            normalized.append(normalizer(item, row=row))
        except SecurityValidationError as exc:
            raise SecurityValidationError(f"{field}[{index}].{exc.field}", exc.message, row=row) from exc
    return tuple(normalized)


def _normalize_source_refs(
    value: object, field: str, *, row: int | None, max_length: int,
) -> tuple[str, ...]:
    if _missing(value):
        return ()
    if isinstance(value, (str, bytes)):
        items = [value]
    elif isinstance(value, Mapping) or not isinstance(value, Iterable):
        raise SecurityValidationError(field, "must be a list of source identifiers", row=row)
    else:
        items = list(value)
    if len(items) > MAX_CVE_NESTED_RECORDS:
        raise SecurityValidationError(field, f"must contain at most {MAX_CVE_NESTED_RECORDS} entries", row=row)
    refs: list[str] = []
    seen: set[str] = set()
    for item in items:
        ref = _normalize_source_id(item, field, row=row, max_length=max_length)
        if ref not in seen:
            seen.add(ref)
            refs.append(ref)
    return tuple(refs)


def normalize_cve_record(raw: object, *, row: int | None = None) -> NormalizedCveRecord:
    """Normalize one CVE row, including nested advisory/patch metadata and id references."""
    if not isinstance(raw, Mapping):
        raise SecurityValidationError("vulnerability", "must be an object", row=row)
    return NormalizedCveRecord(
        vulnerability=normalize_vulnerability(raw, row=row),
        advisories=_normalize_nested(raw.get("advisories"), normalize_advisory, "advisories", row=row),
        patches=_normalize_nested(raw.get("patches"), normalize_patch, "patches", row=row),
        patch_refs=_normalize_source_refs(
            _first_present(raw, "patch_ids", "patch_id"), "patch_id", row=row, max_length=MAX_PATCH_ID,
        ),
        advisory_refs=_normalize_source_refs(
            _first_present(raw, "advisory_ids", "advisory_id"),
            "advisory_id", row=row, max_length=MAX_ADVISORY_ID,
        ),
    )


def canonical_payload_hash(record: object) -> str:
    """SHA-256 of a canonical JSON payload; key order and whitespace do not change the hash."""
    if isinstance(record, bytes):
        return sha256(record).hexdigest()
    if isinstance(record, str):
        return sha256(record.encode("utf-8")).hexdigest()
    if not isinstance(record, (Mapping, list, tuple)):
        raise SecurityValidationError("payload", "must be an object, array, string or bytes")
    try:
        canonical = json.dumps(
            record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise SecurityValidationError("payload", "must be JSON-serializable") from exc
    return sha256(canonical.encode("utf-8")).hexdigest()


# --- SA1-3: scanner import ---------------------------------------------------------------------------------------

SCANNER_CONNECTOR_KINDS = frozenset({"scanner_csv", "scanner_json"})
CANONICAL_SCANNER_FIELDS = (
    "asset_key", "asset_name", "asset_ip", "kind", "business_unit", "criticality", "exposure",
    "data_classification", "environment", "identifiers", "finding_id", "cve_id", "title", "severity",
    "description", "evidence", "port", "protocol", "service", "path", "first_seen", "last_seen", "status",
)
_CANONICAL_SCANNER_FIELD_SET = frozenset(CANONICAL_SCANNER_FIELDS)
_REQUIRED_SCANNER_FIELDS = ("asset_key", "asset_name", "finding_id", "title", "severity")
MAX_SCANNER_ROWS = 50_000
MAX_SCANNER_COLUMNS = 200
MAX_MAPPING_COLUMN = 200
MAX_CONNECTOR_NAME = 160
MAX_IMPORT_ERRORS = 20
MAX_RUN_ERRORS = 5
RUN_ERROR_LIMIT = 500
DEFAULT_IMPORT_BATCH_SIZE = 500
MAX_IMPORT_BATCH_SIZE = 2_000
MAX_HISTORY_LIMIT = 200

# --- SA1-4: CVE/advisory import -----------------------------------------------------------------------------------
CVE_CONNECTOR_KINDS = frozenset({"cve_json"})
MAX_CVE_RECORDS = 50_000
MAX_CVE_NESTED_RECORDS = 200


class SecurityImportError(ValueError):
    """A bounded request/config error raised before an import run can be recorded."""

    def __init__(self, field: str, message: str):
        self.field = field
        self.message = message
        super().__init__(f"{field}: {message}"[:300])


class SecurityImportConfigError(SecurityImportError):
    """The connector, mapping, option or caller identity is invalid."""


class SecurityImportFileError(SecurityImportError):
    """The uploaded file cannot be parsed as a bounded scanner export."""


@dataclass(frozen=True)
class RawImportRecord:
    """One parsed source record, or a bounded row-level parse error instead of a payload."""
    row: int
    data: Mapping[str, object] | None = None
    error: str | None = None


@dataclass(frozen=True)
class ParsedScannerFile:
    file_format: str
    records: tuple[RawImportRecord, ...]


@dataclass(frozen=True)
class RawCveRecord:
    """One CVE, advisory or patch object from a CVE snapshot, or a bounded parse error."""
    row: int
    record_type: str
    data: Mapping[str, object] | None = None
    error: str | None = None


@dataclass(frozen=True)
class ParsedCveFile:
    file_format: str
    vulnerabilities: tuple[RawCveRecord, ...]
    patches: tuple[RawCveRecord, ...] = ()
    advisories: tuple[RawCveRecord, ...] = ()

    @property
    def record_count(self) -> int:
        return len(self.vulnerabilities) + len(self.patches) + len(self.advisories)


@dataclass(frozen=True)
class ImportResult:
    """The immediate outcome of one import attempt, suitable for a dry-run preview."""
    run_id: int
    connector_id: int
    connector_name: str
    file_format: str
    status: str
    dry_run: bool
    complete_snapshot: bool
    records_seen: int
    records_created: int
    records_updated: int
    records_skipped: int
    records_failed: int
    findings_closed: int
    error: str
    errors: tuple[str, ...]
    started_at: datetime
    finished_at: datetime


@dataclass(frozen=True)
class ImportRunSummary:
    """Run-history row with the connector name already joined for an admin view."""
    run_id: int
    connector_id: int
    connector_name: str
    status: str
    dry_run: bool
    complete_snapshot: bool
    started_at: datetime
    finished_at: datetime | None
    records_seen: int
    records_created: int
    records_updated: int
    records_skipped: int
    records_failed: int
    error: str
    cursor_before: str | None
    cursor_after: str | None


@dataclass(frozen=True)
class ImportRunHistory:
    runs: tuple[ImportRunSummary, ...]
    has_more: bool


@dataclass
class _ImportCounters:
    seen: int = 0
    created: int = 0
    updated: int = 0
    skipped: int = 0
    failed: int = 0
    closed: int = 0
    errors: list[str] = field(default_factory=list)
    vulnerability_ids: set[int] = field(default_factory=set)  # CVE rows written by this run; their findings need fresh scores


def _record_error(counters: _ImportCounters, message: str) -> None:
    if len(counters.errors) < MAX_IMPORT_ERRORS:
        counters.errors.append(message[:300])


def _summarize_errors(counters: _ImportCounters) -> str:
    if not counters.errors:
        return ""
    shown = counters.errors[:MAX_RUN_ERRORS]
    summary = "; ".join(shown)
    remaining = counters.failed - len(shown)
    if remaining > 0:
        summary += f"; (+{remaining} more)"
    return summary[:RUN_ERROR_LIMIT]


def _bounded_text(value: object, field_name: str, *, max_length: int, required: bool = False) -> str:
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value.strip()
    else:
        raise SecurityImportConfigError(field_name, "must be text")
    if not text:
        if required:
            raise SecurityImportConfigError(field_name, "is required")
        return ""
    if len(text) > max_length:
        raise SecurityImportConfigError(field_name, f"must be at most {max_length} characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        raise SecurityImportConfigError(field_name, "must not contain control characters")
    return text


def _normalize_mapping(mapping: object) -> dict[str, str]:
    """Return canonical-field -> source-column. Both mapping orientations are accepted."""
    if mapping is None:
        return {}
    if not isinstance(mapping, Mapping):
        raise SecurityImportConfigError("mapping", "must be an object")
    if not mapping:
        return {}
    for key, value in mapping.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise SecurityImportConfigError("mapping", "keys and values must be text")
    if all(key in _CANONICAL_SCANNER_FIELD_SET for key in mapping):
        pairs = list(mapping.items())
    elif all(value in _CANONICAL_SCANNER_FIELD_SET for value in mapping.values()):
        pairs = [(canonical, source) for source, canonical in mapping.items()]
    else:
        raise SecurityImportConfigError("mapping", "must map canonical fields to columns or the reverse")
    normalized: dict[str, str] = {}
    for canonical, source in pairs:
        if canonical not in _CANONICAL_SCANNER_FIELD_SET:
            raise SecurityImportConfigError("mapping", "contains an unknown canonical field")
        source = source.strip()
        if not source:
            raise SecurityImportConfigError("mapping", "contains an empty column name")
        if len(source) > MAX_MAPPING_COLUMN:
            raise SecurityImportConfigError("mapping", f"column names must be at most {MAX_MAPPING_COLUMN} characters")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in source):
            raise SecurityImportConfigError("mapping", "column names must not contain control characters")
        if canonical in normalized and normalized[canonical] != source:
            raise SecurityImportConfigError("mapping", f"maps {canonical} more than once")
        normalized[canonical] = source
    return normalized


def _effective_mapping(mapping: Mapping[str, str]) -> dict[str, str]:
    effective = {field_name: field_name for field_name in CANONICAL_SCANNER_FIELDS}
    effective.update(mapping)
    return effective


def _required_fields(scan_time: datetime | None) -> tuple[str, ...]:
    if scan_time is None:
        return _REQUIRED_SCANNER_FIELDS + ("last_seen",)
    return _REQUIRED_SCANNER_FIELDS


def _kind_from_file_name(file_name: str) -> str | None:
    lower = file_name.lower()
    if lower.endswith(".csv"):
        return "scanner_csv"
    if lower.endswith(".json"):
        return "scanner_json"
    return None


def _connector_config(connector: SecurityConnector) -> dict[str, str]:
    try:
        config = json.loads(connector.config_json or "{}")
    except (TypeError, ValueError) as exc:
        raise SecurityImportConfigError("config_json", "must be valid JSON") from exc
    if not isinstance(config, dict):
        raise SecurityImportConfigError("config_json", "must be a JSON object")
    configured: dict[str, str] = {}
    for key in ("columns", "mapping"):
        if key in config:
            configured.update(_normalize_mapping(config[key]))
    return configured


def _resolve_connector(
    db: Session,
    *,
    connector_name: str,
    file_name: str,
    kind: str | None,
    mapping: Mapping[str, str] | None,
    actor_id: int | None,
) -> tuple[SecurityConnector, dict[str, str], bool]:
    name = _bounded_text(connector_name, "connector_name", max_length=MAX_CONNECTOR_NAME, required=True)
    file_name = _bounded_text(file_name, "file_name", max_length=255)
    if actor_id is not None:
        if isinstance(actor_id, bool) or not isinstance(actor_id, int) or actor_id <= 0:
            raise SecurityImportConfigError("actor_id", "must be a positive integer")
    explicit_mapping = _normalize_mapping(mapping)
    connector = db.query(SecurityConnector).filter(SecurityConnector.name == name).one_or_none()
    if connector is None:
        resolved_kind = kind or _kind_from_file_name(file_name)
        if resolved_kind is None:
            raise SecurityImportConfigError("kind", "is required when the file name is not .csv or .json")
        resolved_kind = _bounded_text(resolved_kind, "kind", max_length=40, required=True)
        if resolved_kind not in SCANNER_CONNECTOR_KINDS:
            raise SecurityImportConfigError("kind", "must be scanner_csv or scanner_json")
        config_json = (
            json.dumps({"columns": explicit_mapping}, sort_keys=True, separators=(",", ":"))
            if explicit_mapping
            else "{}"
        )
        connector = SecurityConnector(
            name=name,
            kind=resolved_kind,
            config_json=config_json,
            enabled=False,
            status="idle",
            created_by=actor_id,
        )
        db.add(connector)
        db.flush()
        return connector, explicit_mapping, True
    if connector.kind not in SCANNER_CONNECTOR_KINDS:
        raise SecurityImportConfigError("kind", "connector is not a scanner CSV/JSON connector")
    if kind is not None and kind != connector.kind:
        raise SecurityImportConfigError("kind", "does not match the connector's configured kind")
    configured = _connector_config(connector)
    if explicit_mapping:
        configured.update(explicit_mapping)
    # File connectors are upload-driven only; they must not become schedulable by accident.
    connector.enabled = False
    return connector, configured, False


def _resolve_cve_connector(
    db: Session,
    *,
    connector_name: str,
    file_name: str,
    kind: str | None,
    actor_id: int | None,
) -> tuple[SecurityConnector, bool]:
    name = _bounded_text(connector_name, "connector_name", max_length=MAX_CONNECTOR_NAME, required=True)
    file_name = _bounded_text(file_name, "file_name", max_length=255)
    if actor_id is not None:
        if isinstance(actor_id, bool) or not isinstance(actor_id, int) or actor_id <= 0:
            raise SecurityImportConfigError("actor_id", "must be a positive integer")
    connector = db.query(SecurityConnector).filter(SecurityConnector.name == name).one_or_none()
    if connector is None:
        resolved_kind = kind
        if resolved_kind is None and file_name.lower().endswith(".json"):
            resolved_kind = "cve_json"
        if resolved_kind is None:
            raise SecurityImportConfigError("kind", "is required when the file name is not .json")
        resolved_kind = _bounded_text(resolved_kind, "kind", max_length=40, required=True)
        if resolved_kind not in CVE_CONNECTOR_KINDS:
            raise SecurityImportConfigError("kind", "must be cve_json")
        connector = SecurityConnector(
            name=name,
            kind=resolved_kind,
            config_json="{}",
            enabled=False,
            status="idle",
            created_by=actor_id,
        )
        db.add(connector)
        db.flush()
        return connector, True
    if connector.kind not in CVE_CONNECTOR_KINDS:
        raise SecurityImportConfigError("kind", "connector is not a CVE JSON connector")
    if kind is not None and kind != connector.kind:
        raise SecurityImportConfigError("kind", "does not match the connector's configured kind")
    connector.enabled = False
    return connector, False


def _decode_upload(data: object, max_bytes: int) -> str:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SecurityImportConfigError("file", "must be uploaded as bytes")
    raw = bytes(data)
    if len(raw) > max_bytes:
        raise SecurityImportFileError("file", f"must be at most {max_bytes} bytes")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SecurityImportFileError("file", "must be UTF-8 encoded") from exc
    if any(ord(char) < 0x20 and char not in "\t\n\r" for char in text):
        raise SecurityImportFileError("file", "must not contain NUL or control characters")
    if not text.strip():
        raise SecurityImportFileError("file", "is empty")
    return text


def _check_required_columns(
    index: Mapping[str, int], effective: Mapping[str, str], scan_time: datetime | None,
) -> None:
    for canonical in _required_fields(scan_time):
        if effective[canonical] not in index:
            raise SecurityImportFileError("columns", f"required column for {canonical} is missing")


def _parse_scanner_csv(
    text: str,
    mapping: Mapping[str, str],
    *,
    scan_time: datetime | None,
    max_rows: int,
) -> tuple[RawImportRecord, ...]:
    effective = _effective_mapping(mapping)
    try:
        reader = csv.reader(io.StringIO(text, newline=""), dialect="excel", strict=True)
        header = next(reader, None)
        if header is None:
            raise SecurityImportFileError("file", "contains no header row")
        header = [str(cell).strip() for cell in header]
        if not header or not any(header):
            raise SecurityImportFileError("file", "contains an empty header")
        if len(header) > MAX_SCANNER_COLUMNS:
            raise SecurityImportFileError("file", f"must have at most {MAX_SCANNER_COLUMNS} columns")
        if any(not cell for cell in header):
            raise SecurityImportFileError("file", "contains an empty column name")
        if len(set(header)) != len(header):
            raise SecurityImportFileError("file", "contains duplicate column names")
        index = {name: position for position, name in enumerate(header)}
        _check_required_columns(index, effective, scan_time)
        records: list[RawImportRecord] = []
        row_number = 0
        for values in reader:
            if not values:
                continue
            row_number += 1
            if row_number > max_rows:
                raise SecurityImportFileError("rows", f"must contain at most {max_rows} records")
            if len(values) != len(header):
                records.append(RawImportRecord(
                    row=row_number,
                    error=(
                        f"row {row_number}: has {len(values)} values but the header has "
                        f"{len(header)} columns"
                    ),
                ))
                continue
            raw: dict[str, object] = {}
            for canonical in CANONICAL_SCANNER_FIELDS:
                source = effective[canonical]
                if source in index:
                    value = values[index[source]]
                    if value != "":
                        raw[canonical] = value
            records.append(RawImportRecord(row=row_number, data=raw))
    except csv.Error as exc:
        raise SecurityImportFileError("file", "is not valid CSV") from exc
    if not records:
        raise SecurityImportFileError("file", "contains no records")
    return tuple(records)


def _parse_scanner_json(
    text: str,
    mapping: Mapping[str, str],
    *,
    scan_time: datetime | None,
    max_rows: int,
) -> tuple[RawImportRecord, ...]:
    effective = _effective_mapping(mapping)
    try:
        document = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise SecurityImportFileError("file", "is not valid JSON") from exc
    if isinstance(document, list):
        items: object = document
    elif isinstance(document, dict):
        items = None
        for key in ("records", "rows", "findings"):
            if key in document:
                items = document[key]
                break
        if items is None:
            raise SecurityImportFileError("file", "must be a JSON array or an object with a records array")
    else:
        raise SecurityImportFileError("file", "must be a JSON array or an object with a records array")
    if not isinstance(items, list):
        raise SecurityImportFileError("file", "records must be a JSON array")
    if len(items) > max_rows:
        raise SecurityImportFileError("rows", f"must contain at most {max_rows} records")
    if not items:
        raise SecurityImportFileError("file", "contains no records")
    records: list[RawImportRecord] = []
    for row_number, item in enumerate(items, start=1):
        if not isinstance(item, Mapping):
            records.append(RawImportRecord(row=row_number, error=f"row {row_number}: must be an object"))
            continue
        raw: dict[str, object] = {}
        for canonical in CANONICAL_SCANNER_FIELDS:
            source = effective[canonical]
            if source in item:
                value = item[source]
                if value is not None and value != "":
                    raw[canonical] = value
        records.append(RawImportRecord(row=row_number, data=raw))
    return tuple(records)


def _parse_scanner_file(
    *,
    data: object,
    kind: str,
    mapping: Mapping[str, str],
    scan_time: datetime | None,
    max_bytes: int,
    max_rows: int,
) -> ParsedScannerFile:
    text = _decode_upload(data, max_bytes)
    if kind == "scanner_csv":
        records = _parse_scanner_csv(text, mapping, scan_time=scan_time, max_rows=max_rows)
    else:
        records = _parse_scanner_json(text, mapping, scan_time=scan_time, max_rows=max_rows)
    return ParsedScannerFile(file_format=kind, records=records)


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate JSON keys; a last-one-wins parser makes provenance hashes ambiguous."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _parse_cve_records(items: list, record_type: str) -> tuple[RawCveRecord, ...]:
    records: list[RawCveRecord] = []
    for row_number, item in enumerate(items, start=1):
        if not isinstance(item, Mapping):
            records.append(RawCveRecord(
                row=row_number,
                record_type=record_type,
                error=f"{record_type} {row_number}: must be an object",
            ))
            continue
        records.append(RawCveRecord(row=row_number, record_type=record_type, data=dict(item)))
    return tuple(records)


def _cve_json_array(document: Mapping, key: str) -> list:
    value = document.get(key, [])
    if value is None:
        return []
    if not isinstance(value, list):
        raise SecurityImportFileError(key, "must be a JSON array")
    return value


def _cve_array_type(items: list) -> str:
    """Distinguish a bare vulnerability array from a patch/advisory metadata snapshot."""
    for item in items:
        if not isinstance(item, Mapping):
            continue
        if any(key in item for key in ("canonical_id", "cve_id", "cve")):
            return "vulnerability"
        if "advisory_id" in item:
            return "advisory"
        if "patch_id" in item:
            return "patch"
        return "vulnerability"
    return "vulnerability"


def _parse_cve_file(*, data: object, max_bytes: int, max_rows: int) -> ParsedCveFile:
    text = _decode_upload(data, max_bytes)
    try:
        document = json.loads(text, object_pairs_hook=_unique_json_object)
    except (ValueError, RecursionError) as exc:
        raise SecurityImportFileError("file", "is not valid JSON") from exc
    if isinstance(document, list):
        array_type = _cve_array_type(document)
        vulnerabilities: list = document if array_type == "vulnerability" else []
        patches: list = document if array_type == "patch" else []
        advisories: list = document if array_type == "advisory" else []
    elif isinstance(document, Mapping):
        vulnerabilities = None
        for key in ("vulnerabilities", "cves", "records"):
            if key in document:
                vulnerabilities = document[key]
                break
        if vulnerabilities is None:
            if "patches" not in document and "advisories" not in document:
                raise SecurityImportFileError(
                    "file", "must be a JSON array or an object with a vulnerabilities array",
                )
            vulnerabilities = []
        if not isinstance(vulnerabilities, list):
            raise SecurityImportFileError("vulnerabilities", "must be a JSON array")
        patches = _cve_json_array(document, "patches")
        advisories = _cve_json_array(document, "advisories")
    else:
        raise SecurityImportFileError(
            "file", "must be a JSON array or an object with a vulnerabilities array",
        )
    if len(vulnerabilities) + len(patches) + len(advisories) > max_rows:
        raise SecurityImportFileError("records", f"must contain at most {max_rows} records")
    if not vulnerabilities and not patches and not advisories:
        raise SecurityImportFileError("file", "contains no records")
    return ParsedCveFile(
        file_format="cve_json",
        vulnerabilities=_parse_cve_records(vulnerabilities, "vulnerability"),
        patches=_parse_cve_records(patches, "patch"),
        advisories=_parse_cve_records(advisories, "advisory"),
    )


def _source_record(
    db: Session,
    connector: SecurityConnector,
    *,
    record_type: str,
    external_id: str | None,
    payload_hash: str,
    raw_payload: Mapping[str, object],
    observed_at: datetime,
    row: int,
) -> SecuritySourceRecord:
    source = (
        db.query(SecuritySourceRecord)
        .filter(
            SecuritySourceRecord.connector_id == connector.id,
            SecuritySourceRecord.record_type == record_type,
            SecuritySourceRecord.payload_hash == payload_hash,
        )
        .one_or_none()
    )
    if source is not None:
        return source
    source = SecuritySourceRecord(
        connector_id=connector.id,
        record_type=record_type,
        external_id=external_id,
        payload_hash=payload_hash,
        fetched_at=observed_at,
        imported_at=observed_at,
        status="imported",
    )
    db.add(source)
    db.flush()
    try:
        raw_text = json.dumps(raw_payload, sort_keys=True, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise SecurityValidationError("payload", "must be JSON-serializable", row=row) from exc
    source.raw_payload = raw_text
    db.flush()
    return source


def _upsert_asset(db: Session, normalized: NormalizedScannerRow) -> SecurityAsset:
    data = normalized.asset
    finding = normalized.finding
    timestamps = [
        value for value in (data.first_seen, data.last_seen, finding.first_seen, finding.last_seen)
        if value is not None
    ]
    first_seen = min(timestamps)
    last_seen = max(timestamps)
    asset = db.query(SecurityAsset).filter(SecurityAsset.asset_key == data.asset_key).one_or_none()
    if asset is None:
        asset = SecurityAsset(
            asset_key=data.asset_key,
            name=data.name,
            kind=data.kind,
            business_unit=data.business_unit,
            criticality=data.criticality,
            exposure=data.exposure,
            data_classification=data.data_classification,
            environment=data.environment,
            status=data.status,
            first_seen=first_seen,
            last_seen=last_seen,
        )
        db.add(asset)
        db.flush()
        return asset
    # Keep the first observation and the newest sighting; an older snapshot must not move either backwards.
    asset.name = data.name
    asset.first_seen = min(asset.first_seen, first_seen)
    asset.last_seen = max(asset.last_seen, last_seen)
    if data.business_unit:
        asset.business_unit = data.business_unit
    for attribute in ("kind", "criticality", "exposure", "data_classification", "environment", "status"):
        value = getattr(data, attribute)
        if value != "unknown":
            setattr(asset, attribute, value)
    db.flush()
    return asset


def _upsert_identifiers(
    db: Session,
    asset: SecurityAsset,
    normalized: NormalizedScannerRow,
    source: SecuritySourceRecord,
    *,
    row: int,
) -> None:
    finding = normalized.finding
    first_seen = finding.first_seen or finding.last_seen
    last_seen = finding.last_seen
    for identifier in normalized.asset.identifiers:
        existing = (
            db.query(SecurityAssetIdentifier)
            .filter(
                SecurityAssetIdentifier.kind == identifier.kind,
                SecurityAssetIdentifier.normalized_value == identifier.normalized_value,
            )
            .one_or_none()
        )
        if existing is None:
            db.add(SecurityAssetIdentifier(
                asset_id=asset.id,
                kind=identifier.kind,
                value=identifier.value,
                normalized_value=identifier.normalized_value,
                source_record_id=source.id,
                first_seen=first_seen,
                last_seen=last_seen,
            ))
            continue
        if existing.asset_id != asset.id:
            raise SecurityValidationError("identifiers", "conflicts with another asset", row=row)
        existing.value = identifier.value
        existing.first_seen = min(existing.first_seen, first_seen)
        existing.last_seen = max(existing.last_seen, last_seen)
        existing.source_record_id = source.id
    db.flush()


def _vulnerability_id(db: Session, cve_id: str | None) -> int | None:
    """Link a finding to a CVE row. A stub is created when the CVE snapshot has not arrived yet (SA1-4 enriches it)."""
    if not cve_id:
        return None
    vulnerability = (
        db.query(SecurityVulnerability)
        .filter(SecurityVulnerability.canonical_id == cve_id)
        .one_or_none()
    )
    if vulnerability is None:
        vulnerability = SecurityVulnerability(canonical_id=cve_id)
        db.add(vulnerability)
        db.flush()
    return vulnerability.id


def _upsert_finding(
    db: Session,
    asset: SecurityAsset,
    connector: SecurityConnector,
    data: NormalizedFinding,
    source: SecuritySourceRecord,
    observed_at: datetime,
) -> tuple[SecurityFinding, bool]:
    finding = (
        db.query(SecurityFinding)
        .filter(
            SecurityFinding.connector_id == connector.id,
            SecurityFinding.external_id == data.external_id,
        )
        .one_or_none()
    )
    vulnerability_id = _vulnerability_id(db, data.cve_id)
    if finding is None:
        finding = SecurityFinding(
            asset_id=asset.id,
            vulnerability_id=vulnerability_id,
            connector_id=connector.id,
            external_id=data.external_id,
            title=data.title,
            scanner_severity=data.scanner_severity,
            status=data.status,
            first_seen=data.first_seen or data.last_seen,
            last_seen=data.last_seen,
            last_seen_estimated=data.last_seen_estimated,
            resolved_at=observed_at if data.status in {"remediated", "closed"} else None,
            port=data.port,
            protocol=data.protocol,
            service=data.service,
            path=data.path,
            source_record_id=source.id,
        )
        db.add(finding)
        db.flush()
        if data.description:
            finding.description = data.description
        if data.evidence:
            finding.evidence = data.evidence
        db.flush()
        return finding, True
    finding.asset_id = asset.id
    if vulnerability_id is not None:
        finding.vulnerability_id = vulnerability_id
    finding.title = data.title
    finding.scanner_severity = data.scanner_severity
    if data.first_seen is not None and data.first_seen < finding.first_seen:
        finding.first_seen = data.first_seen
    if data.last_seen > finding.last_seen:
        finding.last_seen = data.last_seen
        finding.last_seen_estimated = data.last_seen_estimated
    elif data.last_seen == finding.last_seen and finding.last_seen_estimated and not data.last_seen_estimated:
        finding.last_seen_estimated = False
    if data.port is not None:
        finding.port = data.port
    if data.protocol is not None:
        finding.protocol = data.protocol
    if data.service is not None:
        finding.service = data.service
    if data.path is not None:
        finding.path = data.path
    if data.description:
        finding.description = data.description
    if data.evidence:
        finding.evidence = data.evidence
    finding.source_record_id = source.id
    # Status is analyst-owned. A new scanner observation never silently reopens or retriages a finding.
    db.flush()
    return finding, False


def _upsert_observation(
    db: Session,
    finding: SecurityFinding,
    run: SecurityConnectorRun,
    source: SecuritySourceRecord,
    data: NormalizedFinding,
    observed_at: datetime,
) -> None:
    observation = (
        db.query(SecurityFindingObservation)
        .filter(
            SecurityFindingObservation.finding_id == finding.id,
            SecurityFindingObservation.connector_run_id == run.id,
        )
        .one_or_none()
    )
    evidence_hash = sha256(data.evidence.encode("utf-8")).hexdigest() if data.evidence else ""
    if observation is None:
        observation = SecurityFindingObservation(
            finding_id=finding.id,
            connector_run_id=run.id,
            source_record_id=source.id,
            observed_at=observed_at,
            scanner_severity=data.scanner_severity,
            status_at_observation=finding.status,
            evidence_hash=evidence_hash,
        )
        db.add(observation)
    else:
        observation.source_record_id = source.id
        observation.observed_at = observed_at
        observation.scanner_severity = data.scanner_severity
        observation.status_at_observation = finding.status
        observation.evidence_hash = evidence_hash
    db.flush()


def _upsert_scanner_row(
    db: Session,
    *,
    connector: SecurityConnector,
    run: SecurityConnectorRun,
    normalized: NormalizedScannerRow,
    raw_payload: Mapping[str, object],
    payload_hash: str,
    observed_at: datetime,
    row: int,
) -> str:
    source = _source_record(
        db, connector,
        record_type="finding",
        external_id=normalized.finding.external_id,
        payload_hash=payload_hash,
        raw_payload=raw_payload,
        observed_at=observed_at,
        row=row,
    )
    asset = _upsert_asset(db, normalized)
    _upsert_identifiers(db, asset, normalized, source, row=row)
    finding, created = _upsert_finding(db, asset, connector, normalized.finding, source, observed_at)
    _upsert_observation(db, finding, run, source, normalized.finding, observed_at)
    return "created" if created else "updated"


def _close_absent_findings(
    db: Session,
    connector: SecurityConnector,
    run: SecurityConnectorRun,
    now: datetime,
) -> int:
    """Close open/triaged findings this connector owns that the completed snapshot did not observe."""
    observed_ids = (
        db.query(SecurityFindingObservation.finding_id)
        .filter(SecurityFindingObservation.connector_run_id == run.id)
    )
    findings = (
        db.query(SecurityFinding)
        .filter(
            SecurityFinding.connector_id == connector.id,
            SecurityFinding.status.in_(("open", "triaged")),
            ~SecurityFinding.id.in_(observed_ids),
        )
        .all()
    )
    for finding in findings:
        previous = finding.status
        finding.status = "closed"
        finding.resolved_at = now
        db.add(SecurityFindingEvent(
            finding_id=finding.id,
            actor_id=None,
            event="status_changed",
            from_status=previous,
            to_status="closed",
        ))
    db.flush()
    return len(findings)


def _upsert_vulnerability(
    db: Session,
    data: NormalizedVulnerability,
    *,
    kev_provided: bool,
) -> tuple[SecurityVulnerability, bool]:
    """Enrich a scanner-created stub or update a CVE row without moving its metadata backwards."""
    vulnerability = (
        db.query(SecurityVulnerability)
        .filter(SecurityVulnerability.canonical_id == data.canonical_id)
        .one_or_none()
    )
    if vulnerability is None:
        vulnerability = SecurityVulnerability(
            canonical_id=data.canonical_id,
            title=data.title,
            description=data.description,
            severity=data.severity,
            cvss_version=data.cvss_version,
            cvss_score=data.cvss_score,
            cvss_vector=data.cvss_vector,
            epss_score=data.epss_score,
            kev=data.kev,
            published_at=data.published_at,
            modified_at=data.modified_at,
            source_url=data.source_url,
            status=data.status,
        )
        db.add(vulnerability)
        db.flush()
        return vulnerability, True
    if (
        vulnerability.modified_at is not None
        and data.modified_at is not None
        and data.modified_at < vulnerability.modified_at
    ):
        return vulnerability, False
    if data.title:
        vulnerability.title = data.title
    if data.description:
        vulnerability.description = data.description
    if data.severity != "unknown":
        vulnerability.severity = data.severity
    if data.cvss_version:
        vulnerability.cvss_version = data.cvss_version
    if data.cvss_score is not None:
        vulnerability.cvss_score = data.cvss_score
    if data.cvss_vector:
        vulnerability.cvss_vector = data.cvss_vector
    if data.epss_score is not None:
        vulnerability.epss_score = data.epss_score
    if kev_provided:
        vulnerability.kev = data.kev
    if data.published_at is not None:
        vulnerability.published_at = data.published_at
    if data.modified_at is not None:
        vulnerability.modified_at = data.modified_at
    if data.source_url:
        vulnerability.source_url = data.source_url
    if data.status != "unknown":
        vulnerability.status = data.status
    db.flush()
    return vulnerability, False


def _upsert_vulnerability_source(
    db: Session,
    vulnerability: SecurityVulnerability,
    connector: SecurityConnector,
    source: SecuritySourceRecord,
    data: NormalizedVulnerability,
    observed_at: datetime,
) -> None:
    existing = (
        db.query(SecurityVulnerabilitySource)
        .filter(
            SecurityVulnerabilitySource.vulnerability_id == vulnerability.id,
            SecurityVulnerabilitySource.connector_id == connector.id,
            SecurityVulnerabilitySource.payload_hash == source.payload_hash,
        )
        .one_or_none()
    )
    if existing is None:
        db.add(SecurityVulnerabilitySource(
            vulnerability_id=vulnerability.id,
            connector_id=connector.id,
            source_record_id=source.id,
            source_url=data.source_url,
            payload_hash=source.payload_hash,
            fetched_at=observed_at,
        ))
    else:
        existing.source_record_id = source.id
        if data.source_url:
            existing.source_url = data.source_url
        existing.fetched_at = observed_at
    db.flush()


def _patch_has_metadata(data: NormalizedPatch) -> bool:
    return any((data.vendor, data.title, data.url, data.description, data.release_date))


def _patch_effective_version(data: NormalizedPatch, identity_hash: str) -> str:
    """Use the documented stable hash when a patch record has metadata but no version."""
    if data.version:
        return data.version
    if _patch_has_metadata(data):
        return f"h:{identity_hash[:12]}"
    return ""


def _patch_identity_hash(data: NormalizedPatch) -> str:
    return canonical_payload_hash({
        "vendor": data.vendor,
        "patch_id": data.patch_id,
        "title": data.title,
        "version": data.version,
        "release_date": data.release_date.isoformat() if data.release_date else None,
        "url": data.url,
        "description": data.description,
    })


def _find_patch(db: Session, data: NormalizedPatch, effective_version: str) -> SecurityPatch | None:
    patch = (
        db.query(SecurityPatch)
        .filter(
            SecurityPatch.vendor == data.vendor,
            SecurityPatch.patch_id == data.patch_id,
            SecurityPatch.version == effective_version,
        )
        .one_or_none()
    )
    if patch is not None:
        return patch
    if data.vendor or data.version or effective_version:
        stubs = (
            db.query(SecurityPatch)
            .filter(
                SecurityPatch.vendor == "",
                SecurityPatch.patch_id == data.patch_id,
                SecurityPatch.version == "",
            )
            .all()
        )
        if len(stubs) == 1:
            return stubs[0]
    return None


def _upsert_patch(
    db: Session,
    data: NormalizedPatch,
    source: SecuritySourceRecord,
    *,
    identity_hash: str,
) -> tuple[SecurityPatch, bool]:
    effective_version = _patch_effective_version(data, identity_hash)
    patch = _find_patch(db, data, effective_version)
    created = patch is None
    if created:
        patch = SecurityPatch(
            vendor=data.vendor,
            patch_id=data.patch_id,
            version=effective_version,
        )
        db.add(patch)
    else:
        if data.vendor:
            patch.vendor = data.vendor
        if effective_version and not patch.version:
            patch.version = effective_version
        elif data.version:
            patch.version = data.version
    if data.title:
        patch.title = data.title
    if data.url:
        patch.url = data.url
    if data.description:
        patch.description = data.description
    if data.release_date is not None:
        patch.release_date = data.release_date
    patch.source_record_id = source.id
    db.flush()
    return patch, created


def _find_advisory(db: Session, data: NormalizedAdvisory) -> SecurityAdvisory | None:
    advisory = (
        db.query(SecurityAdvisory)
        .filter(
            SecurityAdvisory.vendor == data.vendor,
            SecurityAdvisory.advisory_id == data.advisory_id,
        )
        .one_or_none()
    )
    if advisory is not None:
        return advisory
    if data.vendor:
        stubs = (
            db.query(SecurityAdvisory)
            .filter(
                SecurityAdvisory.vendor == "",
                SecurityAdvisory.advisory_id == data.advisory_id,
            )
            .all()
        )
        if len(stubs) == 1:
            return stubs[0]
    return None


def _upsert_advisory(
    db: Session,
    data: NormalizedAdvisory,
    source: SecuritySourceRecord,
) -> tuple[SecurityAdvisory, bool]:
    advisory = _find_advisory(db, data)
    created = advisory is None
    if created:
        advisory = SecurityAdvisory(vendor=data.vendor, advisory_id=data.advisory_id)
        db.add(advisory)
    elif data.vendor:
        advisory.vendor = data.vendor
    if data.title:
        advisory.title = data.title
    if data.url:
        advisory.url = data.url
    if data.published_at is not None:
        advisory.published_at = data.published_at
    if data.updated_at is not None:
        advisory.updated_at = data.updated_at
    if data.severity != "unknown":
        advisory.severity = data.severity
    advisory.source_record_id = source.id
    db.flush()
    return advisory, created


def _link_vulnerability_advisory(
    db: Session, vulnerability_id: int, advisory_id: int, source_record_id: int,
) -> None:
    link = (
        db.query(SecurityVulnerabilityAdvisory)
        .filter(
            SecurityVulnerabilityAdvisory.vulnerability_id == vulnerability_id,
            SecurityVulnerabilityAdvisory.advisory_id == advisory_id,
        )
        .one_or_none()
    )
    if link is None:
        db.add(SecurityVulnerabilityAdvisory(
            vulnerability_id=vulnerability_id,
            advisory_id=advisory_id,
            source_record_id=source_record_id,
        ))
    else:
        link.source_record_id = source_record_id
    db.flush()


def _link_vulnerability_patch(
    db: Session, vulnerability_id: int, patch_id: int, source_record_id: int,
) -> None:
    link = (
        db.query(SecurityVulnerabilityPatch)
        .filter(
            SecurityVulnerabilityPatch.vulnerability_id == vulnerability_id,
            SecurityVulnerabilityPatch.patch_id == patch_id,
        )
        .one_or_none()
    )
    if link is None:
        db.add(SecurityVulnerabilityPatch(
            vulnerability_id=vulnerability_id,
            patch_id=patch_id,
            source_record_id=source_record_id,
        ))
    else:
        link.source_record_id = source_record_id
    patch = db.get(SecurityPatch, patch_id)
    if patch is not None and patch.vulnerability_id is None:
        patch.vulnerability_id = vulnerability_id
    db.flush()


def _link_advisory_reference(
    db: Session, vulnerability_id: int, advisory_ref: str, source: SecuritySourceRecord,
) -> None:
    advisories = (
        db.query(SecurityAdvisory)
        .filter(SecurityAdvisory.advisory_id == advisory_ref)
        .order_by(SecurityAdvisory.id)
        .all()
    )
    if not advisories:
        advisory = SecurityAdvisory(
            vendor="", advisory_id=advisory_ref, source_record_id=source.id,
        )
        db.add(advisory)
        db.flush()
        advisories = [advisory]
    for advisory in advisories:
        _link_vulnerability_advisory(db, vulnerability_id, advisory.id, source.id)


def _link_patch_reference(
    db: Session, vulnerability_id: int, patch_ref: str, source: SecuritySourceRecord,
) -> None:
    patches = (
        db.query(SecurityPatch)
        .filter(SecurityPatch.patch_id == patch_ref)
        .order_by(SecurityPatch.id)
        .all()
    )
    if not patches:
        patch = SecurityPatch(
            vendor="", patch_id=patch_ref, version="", source_record_id=source.id,
        )
        db.add(patch)
        db.flush()
        patches = [patch]
    for patch in patches:
        _link_vulnerability_patch(db, vulnerability_id, patch.id, source.id)


def _upsert_cve_vulnerability(
    db: Session,
    connector: SecurityConnector,
    normalized: NormalizedCveRecord,
    source: SecuritySourceRecord,
    observed_at: datetime,
    *,
    kev_provided: bool,
) -> tuple[SecurityVulnerability, bool]:
    data = normalized.vulnerability
    vulnerability, created = _upsert_vulnerability(db, data, kev_provided=kev_provided)
    _upsert_vulnerability_source(db, vulnerability, connector, source, data, observed_at)
    for advisory in normalized.advisories:
        advisory_row, _ = _upsert_advisory(db, advisory, source)
        _link_vulnerability_advisory(db, vulnerability.id, advisory_row.id, source.id)
    for patch in normalized.patches:
        patch_row, _ = _upsert_patch(
            db, patch, source, identity_hash=_patch_identity_hash(patch),
        )
        _link_vulnerability_patch(db, vulnerability.id, patch_row.id, source.id)
    for patch_ref in normalized.patch_refs:
        _link_patch_reference(db, vulnerability.id, patch_ref, source)
    for advisory_ref in normalized.advisory_refs:
        _link_advisory_reference(db, vulnerability.id, advisory_ref, source)
    db.flush()
    return vulnerability, created


def _apply_counts(run: SecurityConnectorRun, counters: _ImportCounters) -> None:
    run.records_seen = counters.seen
    run.records_created = counters.created
    run.records_updated = counters.updated + counters.closed
    run.records_skipped = counters.skipped
    run.records_failed = counters.failed


def _status_for(counters: _ImportCounters) -> str:
    successes = counters.created + counters.updated + counters.skipped
    if counters.failed == 0:
        return "completed"
    if successes == 0:
        return "failed"
    return "partial"


def _process_records(
    db: Session,
    *,
    connector: SecurityConnector,
    run: SecurityConnectorRun,
    records: tuple[RawImportRecord, ...],
    scan_time: datetime | None,
    counters: _ImportCounters,
    observed_at: datetime,
    batch_size: int,
    commit_batches: bool,
) -> None:
    seen_hashes: set[str] = set()
    for index, record in enumerate(records, start=1):
        if record.error is not None:
            counters.failed += 1
            _record_error(counters, record.error)
        elif record.data is None:
            counters.failed += 1
            _record_error(counters, f"row {record.row}: is empty")
        else:
            raw = record.data
            try:
                normalized = normalize_scanner_row(raw, row=record.row, scan_time=scan_time)
                payload_hash = canonical_payload_hash(raw)
            except SecurityValidationError as exc:
                counters.failed += 1
                message = str(exc)
                if not message.startswith(f"row {record.row}:"):
                    message = f"row {record.row}: {message}"
                _record_error(counters, message)
            else:
                if payload_hash in seen_hashes:
                    counters.skipped += 1
                else:
                    try:
                        with db.begin_nested():
                            outcome = _upsert_scanner_row(
                                db,
                                connector=connector,
                                run=run,
                                normalized=normalized,
                                raw_payload=raw,
                                payload_hash=payload_hash,
                                observed_at=observed_at,
                                row=record.row,
                            )
                    except SecurityValidationError as exc:
                        counters.failed += 1
                        _record_error(counters, str(exc))
                    except IntegrityError:
                        counters.failed += 1
                        _record_error(counters, f"row {record.row}: conflicts with existing data")
                    except SQLAlchemyError:
                        counters.failed += 1
                        _record_error(counters, f"row {record.row}: database write failed")
                    else:
                        seen_hashes.add(payload_hash)
                        if outcome == "created":
                            counters.created += 1
                        else:
                            counters.updated += 1
        if commit_batches and index % batch_size == 0:
            _apply_counts(run, counters)
            db.commit()
    if commit_batches:
        _apply_counts(run, counters)
        db.commit()


def _cve_record_error(record: RawCveRecord, exc: SecurityValidationError) -> str:
    message = str(exc)
    prefix = f"row {record.row}: "
    if message.startswith(prefix):
        message = message[len(prefix):]
    return f"{record.record_type} {record.row}: {message}"[:300]


def _process_cve_records(
    db: Session,
    *,
    connector: SecurityConnector,
    run: SecurityConnectorRun,
    parsed: ParsedCveFile,
    counters: _ImportCounters,
    observed_at: datetime,
    batch_size: int,
    commit_batches: bool,
) -> None:
    """Write metadata first, then vulnerabilities, each in its own savepoint and provenance record."""
    seen_hashes: dict[str, set[str]] = {"vulnerability": set(), "patch": set(), "advisory": set()}
    processed = 0

    def commit_if_needed() -> None:
        nonlocal processed
        processed += 1
        if commit_batches and processed % batch_size == 0:
            _apply_counts(run, counters)
            db.commit()

    for record in (*parsed.advisories, *parsed.patches):
        if record.error is not None:
            counters.failed += 1
            _record_error(counters, record.error)
        elif record.data is None:
            counters.failed += 1
            _record_error(counters, f"{record.record_type} {record.row}: is empty")
        else:
            raw = record.data
            try:
                if record.record_type == "advisory":
                    normalized = normalize_advisory(raw, row=record.row)
                else:
                    normalized = normalize_patch(raw, row=record.row)
                payload_hash = canonical_payload_hash(raw)
            except SecurityValidationError as exc:
                counters.failed += 1
                _record_error(counters, _cve_record_error(record, exc))
            else:
                if payload_hash in seen_hashes[record.record_type]:
                    counters.skipped += 1
                else:
                    external_id = (
                        normalized.advisory_id
                        if record.record_type == "advisory"
                        else normalized.patch_id
                    )
                    try:
                        with db.begin_nested():
                            source = _source_record(
                                db, connector,
                                record_type=record.record_type,
                                external_id=external_id,
                                payload_hash=payload_hash,
                                raw_payload=raw,
                                observed_at=observed_at,
                                row=record.row,
                            )
                            if record.record_type == "advisory":
                                _, created = _upsert_advisory(db, normalized, source)
                            else:
                                _, created = _upsert_patch(
                                    db, normalized, source, identity_hash=payload_hash,
                                )
                    except SecurityValidationError as exc:
                        counters.failed += 1
                        _record_error(counters, _cve_record_error(record, exc))
                    except IntegrityError:
                        counters.failed += 1
                        _record_error(
                            counters, f"{record.record_type} {record.row}: conflicts with existing data",
                        )
                    except SQLAlchemyError:
                        counters.failed += 1
                        _record_error(
                            counters, f"{record.record_type} {record.row}: database write failed",
                        )
                    else:
                        seen_hashes[record.record_type].add(payload_hash)
                        if created:
                            counters.created += 1
                        else:
                            counters.updated += 1
        commit_if_needed()

    for record in parsed.vulnerabilities:
        if record.error is not None:
            counters.failed += 1
            _record_error(counters, record.error)
        elif record.data is None:
            counters.failed += 1
            _record_error(counters, f"vulnerability {record.row}: is empty")
        else:
            raw = record.data
            try:
                normalized = normalize_cve_record(raw, row=record.row)
                payload_hash = canonical_payload_hash(raw)
            except SecurityValidationError as exc:
                counters.failed += 1
                _record_error(counters, _cve_record_error(record, exc))
            else:
                if payload_hash in seen_hashes["vulnerability"]:
                    counters.skipped += 1
                else:
                    try:
                        with db.begin_nested():
                            source = _source_record(
                                db, connector,
                                record_type="vulnerability",
                                external_id=normalized.vulnerability.canonical_id,
                                payload_hash=payload_hash,
                                raw_payload=raw,
                                observed_at=observed_at,
                                row=record.row,
                            )
                            vulnerability_row, created = _upsert_cve_vulnerability(
                                db, connector, normalized, source, observed_at,
                                kev_provided="kev" in raw,
                            )
                    except SecurityValidationError as exc:
                        counters.failed += 1
                        _record_error(counters, _cve_record_error(record, exc))
                    except IntegrityError:
                        counters.failed += 1
                        _record_error(
                            counters, f"vulnerability {record.row}: conflicts with existing data",
                        )
                    except SQLAlchemyError:
                        counters.failed += 1
                        _record_error(
                            counters, f"vulnerability {record.row}: database write failed",
                        )
                    else:
                        seen_hashes["vulnerability"].add(payload_hash)
                        counters.vulnerability_ids.add(vulnerability_row.id)
                        if created:
                            counters.created += 1
                        else:
                            counters.updated += 1
        commit_if_needed()

    if commit_batches:
        _apply_counts(run, counters)
        db.commit()


def _asset_ids_observed_in_run(db: Session, run: SecurityConnectorRun) -> list[int]:
    """Assets that own at least one finding this run observed (their attributes may have changed in the same rows)."""
    return [
        asset_id for (asset_id,) in db.query(SecurityFinding.asset_id)
        .join(SecurityFindingObservation, SecurityFindingObservation.finding_id == SecurityFinding.id)
        .filter(SecurityFindingObservation.connector_run_id == run.id)
        .distinct()
    ]


def _refresh_risk_scores(
    db: Session, *, asset_ids: Iterable[int] = (), vulnerability_ids: Iterable[int] = (),
) -> str | None:
    """Refresh stored risk scores for findings whose inputs this import may have changed.

    Scores are derived data, so a failure here must not turn an import whose records are already committed into a failed
    run. It is logged and returned as a bounded, value-free message for the run's error list; the administrator
    recompute endpoint repairs any finding left with a stale score. Returns None on success.
    """
    try:
        recompute_for_assets(db, asset_ids)
        recompute_for_vulnerabilities(db, vulnerability_ids)
        db.commit()
    except Exception:  # noqa: BLE001 - derived data must not fail a committed import; the cause is logged
        db.rollback()
        logger.exception("Risk score refresh failed after a security import")
        return "risk scores could not be refreshed; an administrator can run a full recompute"
    return None


def _start_run(
    db: Session,
    connector: SecurityConnector,
    *,
    complete_snapshot: bool,
    dry_run: bool,
    now: datetime,
) -> SecurityConnectorRun:
    connector.status = "running"
    connector.last_run_at = now
    run = SecurityConnectorRun(
        connector_id=connector.id,
        started_at=now,
        status="running",
        complete_snapshot=complete_snapshot,
        dry_run=dry_run,
        cursor_before=connector.cursor,
        cursor_after=connector.cursor,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def _finalize_run(
    db: Session,
    run: SecurityConnectorRun,
    connector: SecurityConnector,
    counters: _ImportCounters,
    *,
    status: str,
    finished_at: datetime,
    error: str | None = None,
) -> None:
    _apply_counts(run, counters)
    run.status = status
    run.finished_at = finished_at
    run.error = (error if error is not None else _summarize_errors(counters))[:RUN_ERROR_LIMIT]
    connector.status = "failed" if status == "failed" else "idle"
    if status == "completed" and not run.dry_run:
        connector.last_success_at = finished_at
    db.commit()


def _result(
    run: SecurityConnectorRun,
    connector: SecurityConnector,
    counters: _ImportCounters,
    *,
    status: str,
    finished_at: datetime,
) -> ImportResult:
    return ImportResult(
        run_id=run.id,
        connector_id=connector.id,
        connector_name=connector.name,
        file_format=connector.kind,
        status=status,
        dry_run=run.dry_run,
        complete_snapshot=run.complete_snapshot,
        records_seen=counters.seen,
        records_created=counters.created,
        records_updated=counters.updated + counters.closed,
        records_skipped=counters.skipped,
        records_failed=counters.failed,
        findings_closed=counters.closed,
        error=run.error,
        errors=tuple(counters.errors),
        started_at=run.started_at,
        finished_at=finished_at,
    )


def _audit_outcome(status: str) -> str:
    if status == "completed":
        return "success"
    if status == "partial":
        return "partial"
    return "failure"


def _audit_action_for(status: str) -> str:
    return "security_import_completed" if status in {"completed", "partial"} else "security_import_failed"


def _audit_target(connector: SecurityConnector, run: SecurityConnectorRun) -> str:
    return f"connector:{connector.name} run:{run.id}" + (" dry-run" if run.dry_run else "")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _finished_at(run: SecurityConnectorRun) -> datetime:
    """Never let a caller-supplied future `now` produce a finish time before the start time."""
    now = _utcnow()
    return max(now, run.started_at)


def _parse_now(value: datetime | str | None) -> datetime:
    if value is None:
        return _utcnow()
    try:
        return parse_utc_timestamp(value, field="now")
    except SecurityValidationError as exc:
        raise SecurityImportConfigError("now", exc.message) from exc


def _parse_scan_time(value: datetime | str | None) -> datetime | None:
    if value is None:
        return None
    try:
        return parse_utc_timestamp(value, field="scan_time")
    except SecurityValidationError as exc:
        raise SecurityImportConfigError("scan_time", exc.message) from exc


def _validate_flag(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise SecurityImportConfigError(field_name, "must be true or false")
    return value


def _validate_int(value: object, field_name: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise SecurityImportConfigError(field_name, f"must be between {minimum} and {maximum}")
    return value


def import_scanner_file(
    db: Session,
    *,
    connector_name: str,
    data: object,
    actor: str,
    file_name: str = "",
    kind: str | None = None,
    mapping: Mapping[str, str] | None = None,
    complete_snapshot: bool = False,
    dry_run: bool = False,
    scan_time: datetime | str | None = None,
    actor_id: int | None = None,
    batch_size: int = DEFAULT_IMPORT_BATCH_SIZE,
    max_bytes: int | None = None,
    max_rows: int | None = None,
    now: datetime | str | None = None,
    request_id: str = "",
) -> ImportResult:
    """Import one bounded scanner CSV/JSON export.

    A real import writes assets, findings, source records and per-run observations; a complete, error-free snapshot
    then closes absent open/triaged findings. A dry run performs the same writes inside a savepoint, reports the
    predicted counts, and rolls the savepoint back, so no domain row survives. File-level failures still leave a
    failed run in history. Only invalid caller configuration raises `SecurityImportConfigError` before a run exists.
    """
    actor_text = _bounded_text(actor, "actor", max_length=80, required=True)
    complete_snapshot = _validate_flag(complete_snapshot, "complete_snapshot")
    dry_run = _validate_flag(dry_run, "dry_run")
    batch_size = _validate_int(batch_size, "batch_size", minimum=1, maximum=MAX_IMPORT_BATCH_SIZE)
    if max_rows is None:
        row_limit = MAX_SCANNER_ROWS
    else:
        row_limit = _validate_int(max_rows, "max_rows", minimum=1, maximum=MAX_SCANNER_ROWS)
    configured_bytes = get_settings().max_upload_bytes
    if configured_bytes <= 0:
        configured_bytes = 10 * 1024 * 1024
    if max_bytes is None:
        byte_limit = configured_bytes
    else:
        byte_limit = min(_validate_int(max_bytes, "max_bytes", minimum=1, maximum=configured_bytes), configured_bytes)
    observed_at = _parse_now(now)
    scan_time_value = _parse_scan_time(scan_time)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SecurityImportConfigError("file", "must be uploaded as bytes")

    connector, configured_mapping, connector_created = _resolve_connector(
        db,
        connector_name=connector_name,
        file_name=file_name,
        kind=kind,
        mapping=mapping,
        actor_id=actor_id,
    )
    if connector_created:
        audit(
            db,
            actor=actor_text,
            action="security_connector_created",
            target=f"connector:{connector.name}",
            outcome="success",
            request_id=request_id,
        )
    run = _start_run(
        db, connector, complete_snapshot=complete_snapshot, dry_run=dry_run, now=observed_at,
    )
    audit(
        db,
        actor=actor_text,
        action="security_import_started",
        target=_audit_target(connector, run),
        outcome="success",
        request_id=request_id,
    )
    counters = _ImportCounters()
    try:
        parsed = _parse_scanner_file(
            data=data,
            kind=connector.kind,
            mapping=configured_mapping,
            scan_time=scan_time_value,
            max_bytes=byte_limit,
            max_rows=row_limit,
        )
    except SecurityImportFileError as exc:
        counters.errors.append(str(exc)[:300])
        finished_at = _finished_at(run)
        _finalize_run(
            db, run, connector, counters, status="failed", finished_at=finished_at, error=str(exc),
        )
        audit(
            db,
            actor=actor_text,
            action="security_import_failed",
            target=_audit_target(connector, run),
            outcome=_audit_outcome("failed"),
            request_id=request_id,
        )
        return _result(run, connector, counters, status="failed", finished_at=finished_at)

    counters.seen = len(parsed.records)
    run.records_seen = counters.seen
    db.commit()
    try:
        if dry_run:
            savepoint = db.begin_nested()
            try:
                _process_records(
                    db,
                    connector=connector,
                    run=run,
                    records=parsed.records,
                    scan_time=scan_time_value,
                    counters=counters,
                    observed_at=observed_at,
                    batch_size=batch_size,
                    commit_batches=False,
                )
                if complete_snapshot and counters.failed == 0:
                    counters.closed = _close_absent_findings(db, connector, run, observed_at)
            except Exception:
                savepoint.rollback()
                raise
            else:
                savepoint.rollback()
            db.expire_all()
        else:
            _process_records(
                db,
                connector=connector,
                run=run,
                records=parsed.records,
                scan_time=scan_time_value,
                counters=counters,
                observed_at=observed_at,
                batch_size=batch_size,
                commit_batches=True,
            )
            if complete_snapshot and counters.failed == 0:
                counters.closed = _close_absent_findings(db, connector, run, observed_at)
                _apply_counts(run, counters)
                db.commit()
            # An asset's criticality, exposure and data classification can change in any row, so every finding on a
            # touched asset is rescored, not only the findings in the file. Unchanged inputs rewrite nothing.
            refresh_error = _refresh_risk_scores(db, asset_ids=_asset_ids_observed_in_run(db, run))
            if refresh_error:
                _record_error(counters, refresh_error)
    except Exception:
        db.rollback()
        finished_at = _finished_at(run)
        _finalize_run(
            db,
            run,
            connector,
            counters,
            status="failed",
            finished_at=finished_at,
            error="import failed while writing records",
        )
        audit(
            db,
            actor=actor_text,
            action="security_import_failed",
            target=_audit_target(connector, run),
            outcome=_audit_outcome("failed"),
            request_id=request_id,
        )
        raise

    status = _status_for(counters)
    finished_at = _finished_at(run)
    _finalize_run(db, run, connector, counters, status=status, finished_at=finished_at)
    audit(
        db,
        actor=actor_text,
        action=_audit_action_for(status),
        target=_audit_target(connector, run),
        outcome=_audit_outcome(status),
        request_id=request_id,
    )
    return _result(run, connector, counters, status=status, finished_at=finished_at)


def import_cve_file(
    db: Session,
    *,
    connector_name: str,
    data: object,
    actor: str,
    file_name: str = "",
    kind: str | None = None,
    complete_snapshot: bool = False,
    dry_run: bool = False,
    actor_id: int | None = None,
    batch_size: int = DEFAULT_IMPORT_BATCH_SIZE,
    max_bytes: int | None = None,
    max_rows: int | None = None,
    now: datetime | str | None = None,
    request_id: str = "",
) -> ImportResult:
    """Import one bounded CVE/advisory JSON snapshot.

    The snapshot is either an array of CVE objects or an object with `vulnerabilities`, optional `patches`, and
    optional `advisories` arrays. A CVE object may also carry nested `patches`/`advisories` and `patch_id`/
    `patch_ids` or `advisory_id`/`advisory_ids` references. A scanner-created CVE stub is enriched in place, and
    every payload gets a source record plus a `security_vulnerability_sources` observation. `complete_snapshot` is
    recorded for provenance but does not close findings; only scanner imports reconcile findings. A dry run performs
    the same writes inside a savepoint, reports the counts, and rolls the savepoint back.
    """
    actor_text = _bounded_text(actor, "actor", max_length=80, required=True)
    complete_snapshot = _validate_flag(complete_snapshot, "complete_snapshot")
    dry_run = _validate_flag(dry_run, "dry_run")
    batch_size = _validate_int(batch_size, "batch_size", minimum=1, maximum=MAX_IMPORT_BATCH_SIZE)
    if max_rows is None:
        row_limit = MAX_CVE_RECORDS
    else:
        row_limit = _validate_int(max_rows, "max_rows", minimum=1, maximum=MAX_CVE_RECORDS)
    configured_bytes = get_settings().max_upload_bytes
    if configured_bytes <= 0:
        configured_bytes = 10 * 1024 * 1024
    if max_bytes is None:
        byte_limit = configured_bytes
    else:
        byte_limit = min(_validate_int(max_bytes, "max_bytes", minimum=1, maximum=configured_bytes), configured_bytes)
    observed_at = _parse_now(now)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SecurityImportConfigError("file", "must be uploaded as bytes")

    connector, connector_created = _resolve_cve_connector(
        db,
        connector_name=connector_name,
        file_name=file_name,
        kind=kind,
        actor_id=actor_id,
    )
    if connector_created:
        audit(
            db,
            actor=actor_text,
            action="security_connector_created",
            target=f"connector:{connector.name}",
            outcome="success",
            request_id=request_id,
        )
    run = _start_run(
        db, connector, complete_snapshot=complete_snapshot, dry_run=dry_run, now=observed_at,
    )
    audit(
        db,
        actor=actor_text,
        action="security_import_started",
        target=_audit_target(connector, run),
        outcome="success",
        request_id=request_id,
    )
    counters = _ImportCounters()
    try:
        parsed = _parse_cve_file(data=data, max_bytes=byte_limit, max_rows=row_limit)
    except SecurityImportFileError as exc:
        counters.errors.append(str(exc)[:300])
        finished_at = _finished_at(run)
        _finalize_run(
            db, run, connector, counters, status="failed", finished_at=finished_at, error=str(exc),
        )
        audit(
            db,
            actor=actor_text,
            action="security_import_failed",
            target=_audit_target(connector, run),
            outcome=_audit_outcome("failed"),
            request_id=request_id,
        )
        return _result(run, connector, counters, status="failed", finished_at=finished_at)

    counters.seen = parsed.record_count
    run.records_seen = counters.seen
    db.commit()
    try:
        if dry_run:
            savepoint = db.begin_nested()
            try:
                _process_cve_records(
                    db,
                    connector=connector,
                    run=run,
                    parsed=parsed,
                    counters=counters,
                    observed_at=observed_at,
                    batch_size=batch_size,
                    commit_batches=False,
                )
            except Exception:
                savepoint.rollback()
                raise
            else:
                savepoint.rollback()
            db.expire_all()
        else:
            _process_cve_records(
                db,
                connector=connector,
                run=run,
                parsed=parsed,
                counters=counters,
                observed_at=observed_at,
                batch_size=batch_size,
                commit_batches=True,
            )
            # CVSS, EPSS, KEV and patch links all feed the score of every finding that references the CVE.
            refresh_error = _refresh_risk_scores(db, vulnerability_ids=counters.vulnerability_ids)
            if refresh_error:
                _record_error(counters, refresh_error)
    except Exception:
        db.rollback()
        finished_at = _finished_at(run)
        _finalize_run(
            db,
            run,
            connector,
            counters,
            status="failed",
            finished_at=finished_at,
            error="import failed while writing records",
        )
        audit(
            db,
            actor=actor_text,
            action="security_import_failed",
            target=_audit_target(connector, run),
            outcome=_audit_outcome("failed"),
            request_id=request_id,
        )
        raise

    status = _status_for(counters)
    finished_at = _finished_at(run)
    _finalize_run(db, run, connector, counters, status=status, finished_at=finished_at)
    audit(
        db,
        actor=actor_text,
        action=_audit_action_for(status),
        target=_audit_target(connector, run),
        outcome=_audit_outcome(status),
        request_id=request_id,
    )
    return _result(run, connector, counters, status=status, finished_at=finished_at)


def _run_summary(run: SecurityConnectorRun, connector_name: str) -> ImportRunSummary:
    return ImportRunSummary(
        run_id=run.id,
        connector_id=run.connector_id,
        connector_name=connector_name,
        status=run.status,
        dry_run=run.dry_run,
        complete_snapshot=run.complete_snapshot,
        started_at=run.started_at,
        finished_at=run.finished_at,
        records_seen=run.records_seen,
        records_created=run.records_created,
        records_updated=run.records_updated,
        records_skipped=run.records_skipped,
        records_failed=run.records_failed,
        error=run.error,
        cursor_before=run.cursor_before,
        cursor_after=run.cursor_after,
    )


def get_import_run(db: Session, run_id: int) -> ImportRunSummary | None:
    row = (
        db.query(SecurityConnectorRun, SecurityConnector.name)
        .join(SecurityConnector, SecurityConnector.id == SecurityConnectorRun.connector_id)
        .filter(SecurityConnectorRun.id == run_id)
        .one_or_none()
    )
    return _run_summary(*row) if row is not None else None


def list_import_runs(
    db: Session,
    *,
    connector_name: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> ImportRunHistory:
    """Newest-first, bounded run history for the admin import screen."""
    limit = _validate_int(limit, "limit", minimum=1, maximum=MAX_HISTORY_LIMIT)
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise SecurityImportConfigError("offset", "must not be negative")
    query = (
        db.query(SecurityConnectorRun, SecurityConnector.name)
        .join(SecurityConnector, SecurityConnector.id == SecurityConnectorRun.connector_id)
    )
    if connector_name is not None:
        name = _bounded_text(connector_name, "connector_name", max_length=MAX_CONNECTOR_NAME, required=True)
        query = query.filter(SecurityConnector.name == name)
    rows = (
        query.order_by(SecurityConnectorRun.started_at.desc(), SecurityConnectorRun.id.desc())
        .offset(offset)
        .limit(limit + 1)
        .all()
    )
    return ImportRunHistory(
        runs=tuple(_run_summary(run, name) for run, name in rows[:limit]),
        has_more=len(rows) > limit,
    )
