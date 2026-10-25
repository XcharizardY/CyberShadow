"""Authorized structured reads for the security assistant (SA1-7, plan section 10).

The query planner and the read-only tools sit on this module. It owns no HTTP or model code and never
returns the caller's whole table: every list is bounded, every finding is reached through the caller's
readable assets, and an unreadable asset is indistinguishable from an absent one.

Authorization is delegated to `security_authorization`, which reuses the folder ACL engine. Public CVE,
patch and advisory metadata may be returned even when no readable asset is affected; asset names,
finding rows, counts and risk entries may not. Aggregates report the readable subset plus a completeness
flag, never a global total.

Free text imported from a scanner, CVE feed or advisory is untrusted: descriptive fields and retrieved
excerpts pass through the same `quarantine_instructions` speed bump used by document retrieval. Raw
finding evidence, descriptions and encrypted payloads are never selected here.
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable, Sequence
from datetime import date, datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import (
    Document,
    SecurityAdvisory,
    SecurityAsset,
    SecurityAssetIdentifier,
    SecurityConnector,
    SecurityConnectorRun,
    SecurityFinding,
    SecurityFindingEvent,
    SecurityFindingObservation,
    SecurityPatch,
    SecurityRemediationTask,
    SecurityRiskScore,
    SecurityVulnerability,
    SecurityVulnerabilityAdvisory,
    SecurityVulnerabilityPatch,
    User,
)
from ..prompt_safety import quarantine_instructions
from .authorization import readable_documents_query
from .security_authorization import readable_assets_query, readable_findings_query
from .security_documents import SECURITY_DOCUMENT_KINDS
from .security_import import (
    ASSET_KINDS,
    CRITICALITIES,
    SEVERITIES,
    SecurityValidationError,
    normalize_vulnerability_id,
)
from .retrieval import retrieve
from .security_risk import WEIGHTS
from .security_triage import get_triage_options

ACTIVE_FINDING_STATUSES = ("open", "triaged")
FINDING_STATUSES = ("open", "triaged", "remediated", "accepted_risk", "false_positive", "closed")
RISK_ALGORITHM = "risk-v1"
RISK_BANDS = ("critical", "high", "medium", "low")
ENVIRONMENTS = ("prod", "staging", "dev", "unknown")
SEVERITY_ORDER = ("critical", "high", "medium", "low", "unknown")
CONNECTOR_RUN_STATUSES = ("completed", "partial")

MAX_PAGE = 100
MAX_EXPORT_ROWS = 5_000
MAX_SCAN_ID = 2_147_483_647
MAX_RELATED = 20
MAX_IDENTIFIER_CANDIDATES = 10
MAX_EXCERPT_CHARS = 600
MAX_DESCRIPTION_CHARS = 1_000
MAX_ASSET_NAME_CHARS = 255
MAX_IDENTIFIER_CHARS = 500

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


class SecurityQueryError(ValueError):
    """A query argument the tool layer should reject; the message is safe to show to a caller."""


def utcnow() -> datetime:
    """Naive UTC, matching the SQLite DateTime convention used by the models."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def freshness_days(value: int | None = None) -> int:
    if value is None:
        return max(1, int(get_settings().security_freshness_days))
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 365:
        raise SecurityQueryError("freshness_days must be a whole number between 1 and 365")
    return value


def stale_cutoff(now: datetime | None = None, *, days: int | None = None) -> datetime:
    return (now or utcnow()) - timedelta(days=freshness_days(days))


def is_stale(last_seen: datetime | None, now: datetime | None = None, *, days: int | None = None) -> bool:
    return last_seen is None or last_seen < stale_cutoff(now, days=days)


def _iso(value: datetime | date | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(microsecond=0).isoformat()
    return value.isoformat()


def _untrusted(value: object, limit: int) -> str:
    cleaned, _removed = quarantine_instructions(str(value or ""))
    return cleaned[:limit]


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _limit(value: int, maximum: int = MAX_PAGE) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise SecurityQueryError("limit must be a whole number of at least 1")
    return min(value, maximum)


def _offset(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise SecurityQueryError("offset must be a whole number of at least 0")
    if value > 10_000:
        raise SecurityQueryError("offset is too large")
    return value


def _status(value: str | None) -> str | None:
    if value is None:
        return None
    if value not in FINDING_STATUSES:
        raise SecurityQueryError("status must be one of: " + ", ".join(FINDING_STATUSES))
    return value


def _environment(value: str | None) -> str | None:
    if value is None:
        return None
    if value not in ENVIRONMENTS:
        raise SecurityQueryError("environment must be one of: " + ", ".join(ENVIRONMENTS))
    return value


def _band(value: str | None) -> str | None:
    if value is None:
        return None
    if value not in RISK_BANDS:
        raise SecurityQueryError("band must be one of: " + ", ".join(RISK_BANDS))
    return value


def _severity(value: str | None) -> str | None:
    if value is None:
        return None
    if value not in SEVERITIES:
        raise SecurityQueryError("severity must be one of: " + ", ".join(SEVERITY_ORDER))
    return value


def _asset_kind(value: str | None) -> str | None:
    if value is None:
        return None
    if value not in ASSET_KINDS:
        raise SecurityQueryError("kind must be one of: " + ", ".join(sorted(ASSET_KINDS)))
    return value


def _criticality(value: str | None) -> str | None:
    if value is None:
        return None
    if value not in CRITICALITIES:
        raise SecurityQueryError("criticality must be one of: " + ", ".join(sorted(CRITICALITIES)))
    return value


def _boolean(value: object, name: str) -> bool | None:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise SecurityQueryError(f"{name} must be true or false")
    return value


def _search_term(value: str | None, name: str = "query", *, maximum: int = 200) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SecurityQueryError(f"{name} must be a string")
    term = value.strip()
    if not term:
        return None
    if len(term) > maximum:
        raise SecurityQueryError(f"{name} is too long (the limit is {maximum} characters)")
    if any(ord(char) < 32 or ord(char) == 127 for char in term):
        raise SecurityQueryError(f"{name} must not contain control characters")
    return term


def _identifier_values(term: str) -> tuple[str, ...]:
    values = {term, term.lower(), term.rstrip(".")}
    try:
        values.add(str(ipaddress.ip_address(term)))
    except ValueError:
        pass
    return tuple(sorted(value for value in values if value))


def _asset_match_query(db: Session, user: User, term: str, *, prefix: bool):
    query = readable_assets_query(db, user)
    lowered = term.lower()
    if prefix:
        pattern = _escape_like(lowered) + "%"
        name_condition = func.lower(SecurityAsset.name).like(pattern, escape="\\")
        key_condition = func.lower(SecurityAsset.asset_key).like(pattern, escape="\\")
        identifier_condition = SecurityAsset.id.in_(
            select(SecurityAssetIdentifier.asset_id).where(
                SecurityAssetIdentifier.normalized_value.like(pattern, escape="\\")
            )
        )
    else:
        name_condition = func.lower(SecurityAsset.name) == lowered
        key_condition = func.lower(SecurityAsset.asset_key) == lowered
        variants = _identifier_values(term)
        identifier_condition = SecurityAsset.id.in_(
            select(SecurityAssetIdentifier.asset_id).where(SecurityAssetIdentifier.normalized_value.in_(variants))
        )
    return query.filter(or_(name_condition, key_condition, identifier_condition)).order_by(SecurityAsset.id)


def resolve_readable_assets(db: Session, user: User, terms: Iterable[str], *, limit: int = 5) -> tuple[SecurityAsset, ...]:
    """Resolve exact, then prefix, asset identifiers against assets the caller may read.

    Terms that match only a restricted asset resolve to nothing, so the planner can never turn a hidden
    name into an id. At most `limit` rows are returned.
    """
    wanted = max(1, min(limit, MAX_IDENTIFIER_CANDIDATES))
    found: dict[int, SecurityAsset] = {}
    for term in terms:
        if not isinstance(term, str):
            continue
        term = term.strip()
        if not term or len(term) > max(MAX_ASSET_NAME_CHARS, MAX_IDENTIFIER_CHARS):
            continue
        exact = _asset_match_query(db, user, term, prefix=False).limit(wanted).all()
        for asset in exact:
            found.setdefault(asset.id, asset)
        if not exact and len(found) < wanted:
            for asset in _asset_match_query(db, user, term, prefix=True).limit(wanted).all():
                found.setdefault(asset.id, asset)
        if len(found) >= wanted:
            break
    return tuple(list(found.values())[:wanted])


def _readable_asset(db: Session, user: User, asset_id: int) -> SecurityAsset | None:
    return readable_assets_query(db, user).filter(SecurityAsset.id == asset_id).one_or_none()


def _vulnerability(db: Session, value: object) -> SecurityVulnerability | None:
    try:
        canonical = normalize_vulnerability_id(value, required=True)
    except SecurityValidationError as exc:
        raise SecurityQueryError(str(exc)) from exc
    return db.query(SecurityVulnerability).filter(SecurityVulnerability.canonical_id == canonical).one_or_none()


def _affected_asset_summary(db: Session, user: User, vulnerability_id: int, cutoff: datetime) -> tuple[int, bool]:
    candidate_ids = (
        select(SecurityFinding.asset_id)
        .where(
            SecurityFinding.vulnerability_id == vulnerability_id,
            SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES),
            SecurityFinding.last_seen >= cutoff,
        )
        .distinct()
    )
    candidate_count = db.scalar(select(func.count()).select_from(candidate_ids.subquery())) or 0
    readable_count = (
        readable_assets_query(db, user)
        .filter(SecurityAsset.id.in_(candidate_ids))
        .count()
    )
    return readable_count, readable_count == candidate_count


# A stored band is ordered without trusting its text; the score and band always come from the same risk row.
_BAND_RANK = case(
    (SecurityRiskScore.band == "critical", 4),
    (SecurityRiskScore.band == "high", 3),
    (SecurityRiskScore.band == "medium", 2),
    (SecurityRiskScore.band == "low", 1),
    else_=0,
)
_BAND_BY_RANK = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "unscored"}


def _affected_assets(
    db: Session, user: User, vulnerability_id: int, cutoff: datetime,
) -> list[dict[str, Any]]:
    """Readable assets with a fresh active finding for this CVE, strongest stored score first."""
    grouped = (
        db.query(
            SecurityFinding.asset_id.label("asset_id"),
            func.count(SecurityFinding.id).label("active_findings"),
            func.max(SecurityRiskScore.score).label("highest_score"),
            func.max(_BAND_RANK).label("highest_rank"),
        )
        .outerjoin(
            SecurityRiskScore,
            and_(
                SecurityRiskScore.finding_id == SecurityFinding.id,
                SecurityRiskScore.algorithm_version == RISK_ALGORITHM,
            ),
        )
        .filter(
            SecurityFinding.vulnerability_id == vulnerability_id,
            SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES),
            SecurityFinding.last_seen >= cutoff,
        )
        .group_by(SecurityFinding.asset_id)
        .subquery()
    )
    rows = (
        readable_assets_query(db, user)
        .join(grouped, grouped.c.asset_id == SecurityAsset.id)
        .with_entities(
            SecurityAsset,
            grouped.c.active_findings,
            grouped.c.highest_score,
            grouped.c.highest_rank,
        )
        .order_by(func.coalesce(grouped.c.highest_score, -1).desc(), SecurityAsset.name, SecurityAsset.id)
        .limit(MAX_RELATED)
        .all()
    )
    payload = []
    for asset, active_findings, highest_score, highest_rank in rows:
        payload.append(
            {
                "id": asset.id,
                "name": _untrusted(asset.name, MAX_ASSET_NAME_CHARS),
                "asset_key": asset.asset_key,
                "criticality": asset.criticality,
                "exposure": asset.exposure,
                "environment": asset.environment,
                "active_findings": int(active_findings or 0),
                "highest_risk": (
                    {"score": float(highest_score), "band": _BAND_BY_RANK[int(highest_rank or 0)]}
                    if highest_score is not None
                    else None
                ),
            }
        )
    return payload


def _asset_risk_summary(
    db: Session, asset_id: int,
) -> tuple[int, dict[str, int], dict[str, Any] | None]:
    """Active findings on one readable asset: count per stored band plus the strongest score."""
    rows = (
        db.query(SecurityRiskScore.band, func.count(SecurityFinding.id))
        .select_from(SecurityFinding)
        .outerjoin(
            SecurityRiskScore,
            and_(
                SecurityRiskScore.finding_id == SecurityFinding.id,
                SecurityRiskScore.algorithm_version == RISK_ALGORITHM,
            ),
        )
        .filter(
            SecurityFinding.asset_id == asset_id,
            SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES),
        )
        .group_by(SecurityRiskScore.band)
        .all()
    )
    counts = {band: 0 for band in RISK_BANDS}
    counts["unscored"] = 0
    active = 0
    for band, count in rows:
        counts[band if band in counts else "unscored"] += count
        active += count
    top = (
        db.query(SecurityRiskScore.score, SecurityRiskScore.band)
        .join(SecurityFinding, SecurityFinding.id == SecurityRiskScore.finding_id)
        .filter(
            SecurityFinding.asset_id == asset_id,
            SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES),
            SecurityRiskScore.algorithm_version == RISK_ALGORITHM,
        )
        .order_by(SecurityRiskScore.score.desc(), SecurityRiskScore.id)
        .first()
    )
    highest = {"score": float(top[0]), "band": top[1]} if top else None
    return active, counts, highest


def _risk_factors(raw: str | None) -> dict[str, Any]:
    try:
        factors = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    if not isinstance(factors, dict):
        return {}
    # Only short scalars leave this function. A future scoring version must not be able to turn a factor blob into a
    # large or nested tool payload, and strings are bounded like every other untrusted field.
    cleaned: dict[str, Any] = {}
    for key, value in list(factors.items())[:30]:
        if isinstance(value, bool) or isinstance(value, (int, float)):
            cleaned[str(key)[:80]] = value
        elif isinstance(value, str):
            cleaned[str(key)[:80]] = _untrusted(value, 200)
    return cleaned


def _risk_payload(row: SecurityRiskScore | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {"score": row.score, "band": row.band, "factors": _risk_factors(row.factors_json)}


def _vulnerability_payload(row: SecurityVulnerability) -> dict[str, Any]:
    return {
        "id": row.id,
        "canonical_id": row.canonical_id,
        "title": _untrusted(row.title, 255),
        "description": _untrusted(row.description, MAX_DESCRIPTION_CHARS),
        "severity": row.severity,
        "cvss_version": row.cvss_version,
        "cvss_score": row.cvss_score,
        "cvss_vector": row.cvss_vector,
        "epss_score": row.epss_score,
        "kev": bool(row.kev),
        "published_at": _iso(row.published_at),
        "modified_at": _iso(row.modified_at),
        "source_url": row.source_url,
        "status": row.status,
    }


def _patch_payload(row: SecurityPatch) -> dict[str, Any]:
    return {
        "id": row.id,
        "patch_id": row.patch_id,
        "vendor": row.vendor,
        "title": _untrusted(row.title, 255),
        "version": row.version,
        "release_date": _iso(row.release_date),
        "url": row.url,
    }


def _advisory_payload(row: SecurityAdvisory) -> dict[str, Any]:
    return {
        "id": row.id,
        "vendor": row.vendor,
        "advisory_id": row.advisory_id,
        "title": _untrusted(row.title, 255),
        "url": row.url,
        "published_at": _iso(row.published_at),
        "updated_at": _iso(row.updated_at),
        "severity": row.severity,
        "document_id": row.document_id,
    }


def _asset_metadata(row: SecurityAsset) -> dict[str, Any]:
    return {
        "id": row.id,
        "asset_key": row.asset_key,
        "name": _untrusted(row.name, MAX_ASSET_NAME_CHARS),
        "kind": row.kind,
        "business_unit": row.business_unit,
        "criticality": row.criticality,
        "exposure": row.exposure,
        "data_classification": row.data_classification,
        "environment": row.environment,
        "status": row.status,
        "first_seen": _iso(row.first_seen),
        "last_seen": _iso(row.last_seen),
        "owner_user_id": row.owner_user_id,
        "owner_group_id": row.owner_group_id,
    }


def _asset_candidate(row: SecurityAsset) -> dict[str, Any]:
    return {"id": row.id, "asset_key": row.asset_key, "name": _untrusted(row.name, MAX_ASSET_NAME_CHARS)}


def lookup_cve(
    db: Session,
    user: User,
    cve_id: object,
    *,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """Canonical vulnerability metadata plus linked patches/advisories and the readable affected count."""
    vulnerability = _vulnerability(db, cve_id)
    if vulnerability is None:
        return {
            "found": False,
            "cve": None,
            "patches": [],
            "advisories": [],
            "affected_asset_count": 0,
            "affected_assets_complete": True,
            "affected_assets": [],
            "affected_assets_truncated": False,
        }
    cutoff = stale_cutoff(now, days=days)
    patches = (
        db.query(SecurityPatch)
        .filter(
            or_(
                SecurityPatch.vulnerability_id == vulnerability.id,
                SecurityPatch.id.in_(
                    select(SecurityVulnerabilityPatch.patch_id).where(
                        SecurityVulnerabilityPatch.vulnerability_id == vulnerability.id
                    )
                ),
            )
        )
        .order_by(SecurityPatch.id)
        .limit(MAX_RELATED)
        .all()
    )
    advisories = (
        db.query(SecurityAdvisory)
        .join(
            SecurityVulnerabilityAdvisory,
            SecurityVulnerabilityAdvisory.advisory_id == SecurityAdvisory.id,
        )
        .filter(SecurityVulnerabilityAdvisory.vulnerability_id == vulnerability.id)
        .order_by(SecurityAdvisory.id)
        .limit(MAX_RELATED)
        .all()
    )
    readable_count, complete = _affected_asset_summary(db, user, vulnerability.id, cutoff)
    affected_assets = _affected_assets(db, user, vulnerability.id, cutoff)
    return {
        "found": True,
        "cve": _vulnerability_payload(vulnerability),
        "patches": [_patch_payload(row) for row in patches],
        "advisories": [_advisory_payload(row) for row in advisories],
        "affected_asset_count": readable_count,
        "affected_assets_complete": complete,
        "affected_assets": affected_assets,
        "affected_assets_truncated": readable_count > len(affected_assets),
    }


def _asset_finding_counts(
    db: Session, asset_ids: Sequence[int], cutoff: datetime,
) -> tuple[dict[int, dict[str, int]], dict[int, int]]:
    """Per-asset status counts and stale active counts for one page, in two grouped queries."""
    if not asset_ids:
        return {}, {}
    by_status: dict[int, dict[str, int]] = {}
    for asset_id, status, count in (
        db.query(SecurityFinding.asset_id, SecurityFinding.status, func.count())
        .filter(SecurityFinding.asset_id.in_(asset_ids))
        .group_by(SecurityFinding.asset_id, SecurityFinding.status)
        .all()
    ):
        by_status.setdefault(asset_id, {})[status] = count
    stale = dict(
        db.query(SecurityFinding.asset_id, func.count())
        .filter(
            SecurityFinding.asset_id.in_(asset_ids),
            SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES),
            SecurityFinding.last_seen < cutoff,
        )
        .group_by(SecurityFinding.asset_id)
        .all()
    )
    return by_status, stale


def list_assets(
    db: Session,
    user: User,
    *,
    query: str | None = None,
    kind: str | None = None,
    criticality: str | None = None,
    environment: str | None = None,
    limit: int = 25,
    offset: int = 0,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """Paged assets from the caller's readable set, with per-asset readable finding counts."""
    limit, offset = _limit(limit), _offset(offset)
    kind, criticality, environment = _asset_kind(kind), _criticality(criticality), _environment(environment)
    term = _search_term(query)
    assets = readable_assets_query(db, user)
    if kind is not None:
        assets = assets.filter(SecurityAsset.kind == kind)
    if criticality is not None:
        assets = assets.filter(SecurityAsset.criticality == criticality)
    if environment is not None:
        assets = assets.filter(SecurityAsset.environment == environment)
    if term is not None:
        pattern = "%" + _escape_like(term.lower()) + "%"
        assets = assets.filter(
            or_(
                func.lower(SecurityAsset.name).like(pattern, escape="\\"),
                func.lower(SecurityAsset.asset_key).like(pattern, escape="\\"),
                SecurityAsset.id.in_(
                    select(SecurityAssetIdentifier.asset_id).where(
                        func.lower(SecurityAssetIdentifier.normalized_value).like(pattern, escape="\\")
                    )
                ),
            )
        )
    total = assets.count()
    page = (
        assets.order_by(func.lower(SecurityAsset.name), SecurityAsset.id)
        .offset(offset)
        .limit(limit)
        .all()
    )
    by_status, stale = _asset_finding_counts(
        db, [asset.id for asset in page], stale_cutoff(now, days=days),
    )
    payloads = []
    for asset in page:
        item = _asset_metadata(asset)
        counts = by_status.get(asset.id, {})
        item["findings_by_status"] = counts
        item["readable_findings_count"] = sum(counts.values())
        item["stale_active_findings"] = stale.get(asset.id, 0)
        payloads.append(item)
    next_offset = offset + len(page) if offset + len(page) < total else None
    return {
        "assets": payloads,
        "total_visible": total,
        "next_offset": next_offset,
        "scope": "readable",
    }


def list_vulnerabilities(
    db: Session,
    user: User,
    *,
    query: str | None = None,
    severity: str | None = None,
    kev: bool | None = None,
    limit: int = 25,
    offset: int = 0,
) -> dict[str, Any]:
    """Paged public vulnerability metadata; affected counts and asset rows are never included here."""
    limit, offset = _limit(limit), _offset(offset)
    severity, kev = _severity(severity), _boolean(kev, "kev")
    term = _search_term(query)
    vulnerabilities = db.query(SecurityVulnerability)
    if severity is not None:
        vulnerabilities = vulnerabilities.filter(SecurityVulnerability.severity == severity)
    if kev is not None:
        vulnerabilities = vulnerabilities.filter(SecurityVulnerability.kev.is_(kev))
    if term is not None:
        pattern = "%" + _escape_like(term.lower()) + "%"
        vulnerabilities = vulnerabilities.filter(
            or_(
                func.lower(SecurityVulnerability.canonical_id).like(pattern, escape="\\"),
                func.lower(SecurityVulnerability.title).like(pattern, escape="\\"),
            )
        )
    total = vulnerabilities.count()
    severity_rank = case(
        (SecurityVulnerability.severity == "critical", 4),
        (SecurityVulnerability.severity == "high", 3),
        (SecurityVulnerability.severity == "medium", 2),
        (SecurityVulnerability.severity == "low", 1),
        else_=0,
    )
    page = (
        vulnerabilities.order_by(
            SecurityVulnerability.kev.desc(),
            severity_rank.desc(),
            SecurityVulnerability.canonical_id,
        )
        .offset(offset)
        .limit(limit)
        .all()
    )
    next_offset = offset + len(page) if offset + len(page) < total else None
    return {
        "vulnerabilities": [_vulnerability_payload(row) for row in page],
        "total_visible": total,
        "next_offset": next_offset,
    }


def get_asset(
    db: Session,
    user: User,
    *,
    asset_id: int | None = None,
    identifier: str | None = None,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """Readable asset metadata and finding counts, never a hidden asset or its existence."""
    if (asset_id is None) == (identifier is None):
        raise SecurityQueryError("provide exactly one of asset_id or identifier")
    if asset_id is not None and (not isinstance(asset_id, int) or isinstance(asset_id, bool) or asset_id < 1):
        raise SecurityQueryError("asset_id must be a whole number of at least 1")
    asset: SecurityAsset | None
    candidates: list[SecurityAsset] = []
    if asset_id is not None:
        asset = _readable_asset(db, user, asset_id)
    else:
        term = (identifier or "").strip()
        if not term or len(term) > max(MAX_ASSET_NAME_CHARS, MAX_IDENTIFIER_CHARS):
            raise SecurityQueryError("identifier must be a short asset name or identifier")
        candidates = list(resolve_readable_assets(db, user, (term,), limit=MAX_IDENTIFIER_CANDIDATES))
        asset = candidates[0] if len(candidates) == 1 else None
    if asset is None:
        if len(candidates) > 1:
            return {
                "found": False,
                "ambiguous": True,
                "candidates": [_asset_candidate(row) for row in candidates],
            }
        return {"found": False, "ambiguous": False}
    counts = {
        status: count
        for status, count in db.query(SecurityFinding.status, func.count())
        .filter(SecurityFinding.asset_id == asset.id)
        .group_by(SecurityFinding.status)
        .all()
    }
    cutoff = stale_cutoff(now, days=days)
    stale_count = (
        db.query(func.count(SecurityFinding.id))
        .filter(
            SecurityFinding.asset_id == asset.id,
            SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES),
            SecurityFinding.last_seen < cutoff,
        )
        .scalar()
        or 0
    )
    identifiers = (
        db.query(SecurityAssetIdentifier.kind, SecurityAssetIdentifier.value)
        .filter(SecurityAssetIdentifier.asset_id == asset.id)
        .order_by(SecurityAssetIdentifier.kind, SecurityAssetIdentifier.value)
        .limit(MAX_RELATED)
        .all()
    )
    recent = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.asset_id == asset.id)
        .order_by(SecurityFinding.last_seen.desc(), SecurityFinding.id.desc())
        .limit(MAX_RELATED)
        .all()
    )
    active_count, active_bands, highest_active = _asset_risk_summary(db, asset.id)
    return {
        "found": True,
        "ambiguous": False,
        "asset": _asset_metadata(asset),
        "identifiers": [{"kind": kind, "value": value[:MAX_IDENTIFIER_CHARS]} for kind, value in identifiers],
        "findings_by_status": counts,
        "readable_findings_count": sum(counts.values()),
        "active_findings_count": active_count,
        "active_risk_bands": active_bands,
        "highest_active_risk": highest_active,
        "stale_active_findings": stale_count,
        "recent_findings": _finding_payloads(db, recent, now=now, days=days),
    }


def _finding_payloads(
    db: Session,
    findings: Sequence[SecurityFinding],
    *,
    now: datetime | None,
    days: int | None,
) -> list[dict[str, Any]]:
    if not findings:
        return []
    asset_ids = {finding.asset_id for finding in findings}
    vulnerability_ids = {finding.vulnerability_id for finding in findings if finding.vulnerability_id}
    names = dict(db.query(SecurityAsset.id, SecurityAsset.name).filter(SecurityAsset.id.in_(asset_ids)).all())
    cves = (
        dict(
            db.query(SecurityVulnerability.id, SecurityVulnerability.canonical_id)
            .filter(SecurityVulnerability.id.in_(vulnerability_ids))
            .all()
        )
        if vulnerability_ids
        else {}
    )
    risks = {
        row.finding_id: row
        for row in db.query(SecurityRiskScore)
        .filter(
            SecurityRiskScore.finding_id.in_([finding.id for finding in findings]),
            SecurityRiskScore.algorithm_version == RISK_ALGORITHM,
        )
        .all()
    }
    cutoff = stale_cutoff(now, days=days)
    payloads = []
    for finding in findings:
        payloads.append(
            {
                "id": finding.id,
                "external_id": finding.external_id,
                "asset_id": finding.asset_id,
                "asset_name": _untrusted(names.get(finding.asset_id, ""), MAX_ASSET_NAME_CHARS),
                "cve_id": cves.get(finding.vulnerability_id),
                "title": _untrusted(finding.title, 255),
                "status": finding.status,
                "scanner_severity": finding.scanner_severity,
                "first_seen": _iso(finding.first_seen),
                "last_seen": _iso(finding.last_seen),
                "last_seen_estimated": bool(finding.last_seen_estimated),
                "stale": finding.last_seen is None or finding.last_seen < cutoff,
                "resolved_at": _iso(finding.resolved_at),
                "risk": _risk_payload(risks.get(finding.id)),
            }
        )
    return payloads


def _ambiguous_findings(candidates: Sequence[SecurityAsset]) -> dict[str, Any]:
    return {
        "findings": [],
        "total_visible": 0,
        "next_offset": None,
        "ambiguous": True,
        "candidates": [_asset_candidate(row) for row in candidates],
    }


def list_findings(
    db: Session,
    user: User,
    *,
    asset_id: int | None = None,
    asset_identifier: str | None = None,
    cve_id: object | None = None,
    finding_id: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    limit: int = 25,
    offset: int = 0,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """Readable findings, filtered and paginated; hidden assets and absent assets look the same."""
    limit, offset = _limit(limit), _offset(offset)
    status, severity = _status(status), _severity(severity)
    if asset_id is not None and asset_identifier is not None:
        raise SecurityQueryError("provide at most one of asset_id or asset_identifier")
    query = readable_findings_query(db, user)
    if asset_id is not None:
        if not isinstance(asset_id, int) or isinstance(asset_id, bool) or asset_id < 1:
            raise SecurityQueryError("asset_id must be a whole number of at least 1")
        query = query.filter(SecurityFinding.asset_id == asset_id)
    if asset_identifier is not None:
        term = asset_identifier.strip()
        if not term or len(term) > MAX_IDENTIFIER_CHARS:
            raise SecurityQueryError("asset_identifier must be a non-empty string of at most 500 characters")
        matches = resolve_readable_assets(db, user, (term,), limit=2)
        if not matches:
            return {"findings": [], "total_visible": 0, "next_offset": None, "ambiguous": False}
        if len(matches) > 1:
            return _ambiguous_findings(matches)
        query = query.filter(SecurityFinding.asset_id == matches[0].id)
    if cve_id is not None:
        vulnerability = _vulnerability(db, cve_id)
        if vulnerability is None:
            return {"findings": [], "total_visible": 0, "next_offset": None, "ambiguous": False}
        query = query.filter(SecurityFinding.vulnerability_id == vulnerability.id)
    if finding_id is not None:
        identifier = finding_id.strip()
        if not identifier or len(identifier) > 160:
            raise SecurityQueryError("finding_id must be a non-empty string of at most 160 characters")
        query = query.filter(func.upper(SecurityFinding.external_id) == identifier.upper())
    if status is not None:
        query = query.filter(SecurityFinding.status == status)
    if severity is not None:
        query = query.filter(SecurityFinding.scanner_severity == severity)
    total = query.count()
    findings = (
        query.order_by(SecurityFinding.last_seen.desc(), SecurityFinding.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    next_offset = offset + len(findings) if offset + len(findings) < total else None
    return {
        "findings": _finding_payloads(db, findings, now=now, days=days),
        "total_visible": total,
        "next_offset": next_offset,
        "ambiguous": False,
    }


def get_finding_detail(
    db: Session,
    user: User,
    reference: str | int,
    *,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """One readable finding with risk factors, remediation task metadata and non-comment history.

    A numeric reference is the internal row id; any other reference is the scanner's external id. Encrypted evidence,
    description, remediation recommendation and event comments are never selected. A hidden finding and an absent one
    return the same `found=false` payload.
    """
    if isinstance(reference, bool):
        raise SecurityQueryError("finding id must be a positive whole number or a scanner finding id")
    if isinstance(reference, int) or (isinstance(reference, str) and reference.strip().isdigit()):
        try:
            finding_pk = int(reference)
        except (TypeError, ValueError):
            raise SecurityQueryError("finding id must be a positive whole number or a scanner finding id") from None
        if finding_pk < 1:
            raise SecurityQueryError("finding id must be a positive whole number or a scanner finding id")
        finding = readable_findings_query(db, user).filter(SecurityFinding.id == finding_pk).one_or_none()
    else:
        if not isinstance(reference, str):
            raise SecurityQueryError("finding id must be a positive whole number or a scanner finding id")
        finding = _readable_finding_by_external_id(db, user, reference)
    if finding is None:
        return {"found": False}

    payload = _finding_payloads(db, [finding], now=now, days=days)[0]
    payload["found"] = True
    asset = db.get(SecurityAsset, finding.asset_id)
    payload["asset"] = _asset_metadata(asset) if asset is not None else None
    vulnerability = db.get(SecurityVulnerability, finding.vulnerability_id) if finding.vulnerability_id else None
    payload["vulnerability"] = _vulnerability_payload(vulnerability) if vulnerability is not None else None
    advisory = db.get(SecurityAdvisory, finding.advisory_id) if finding.advisory_id else None
    payload["advisory"] = _advisory_payload(advisory) if advisory is not None else None

    tasks = (
        db.query(SecurityRemediationTask)
        .filter(SecurityRemediationTask.finding_id == finding.id)
        .order_by(SecurityRemediationTask.id)
        .limit(MAX_RELATED)
        .all()
    )
    payload["remediation_tasks"] = [
        {
            "id": task.id,
            "status": task.status,
            "approved_by": task.approved_by,
            "approved_at": _iso(task.approved_at),
            "external_ticket_id": task.external_ticket_id,
            "created_at": _iso(task.created_at),
            "updated_at": _iso(task.updated_at),
        }
        for task in tasks
    ]
    events = (
        db.query(SecurityFindingEvent)
        .filter(SecurityFindingEvent.finding_id == finding.id)
        .order_by(SecurityFindingEvent.created_at.desc(), SecurityFindingEvent.id.desc())
        .limit(MAX_RELATED)
        .all()
    )
    payload["history"] = [
        {
            "id": event.id,
            "event": event.event,
            "from_status": event.from_status,
            "to_status": event.to_status,
            "actor_id": event.actor_id,
            "created_at": _iso(event.created_at),
        }
        for event in events
    ]
    return payload


def list_affected_assets(
    db: Session,
    user: User,
    cve_id: object,
    *,
    environment: str | None = None,
    limit: int = 25,
    offset: int = 0,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """Readable assets with active, non-stale findings for a CVE; counts never include hidden assets."""
    limit, offset = _limit(limit), _offset(offset)
    environment = _environment(environment)
    vulnerability = _vulnerability(db, cve_id)
    if vulnerability is None:
        return {
            "found": False,
            "cve_id": None,
            "assets": [],
            "readable_count": 0,
            "affected_assets_complete": True,
            "next_offset": None,
        }
    cutoff = stale_cutoff(now, days=days)
    candidate_ids = (
        select(SecurityFinding.asset_id)
        .join(SecurityAsset, SecurityAsset.id == SecurityFinding.asset_id)
        .where(
            SecurityFinding.vulnerability_id == vulnerability.id,
            SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES),
            SecurityFinding.last_seen >= cutoff,
        )
        .distinct()
    )
    if environment is not None:
        candidate_ids = candidate_ids.where(SecurityAsset.environment == environment)
    candidate_count = db.scalar(select(func.count()).select_from(candidate_ids.subquery())) or 0
    readable_query = readable_assets_query(db, user).filter(SecurityAsset.id.in_(candidate_ids))
    if environment is not None:
        readable_query = readable_query.filter(SecurityAsset.environment == environment)
    readable_count = readable_query.count()
    assets = (
        readable_query.order_by(func.lower(SecurityAsset.name), SecurityAsset.id)
        .offset(offset)
        .limit(limit)
        .all()
    )
    counts = {}
    if assets:
        counts = dict(
            db.query(SecurityFinding.asset_id, func.count())
            .filter(
                SecurityFinding.asset_id.in_([asset.id for asset in assets]),
                SecurityFinding.vulnerability_id == vulnerability.id,
                SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES),
                SecurityFinding.last_seen >= cutoff,
            )
            .group_by(SecurityFinding.asset_id)
            .all()
        )
    payloads = []
    for asset in assets:
        item = _asset_metadata(asset)
        item["finding_count"] = counts.get(asset.id, 0)
        payloads.append(item)
    next_offset = offset + len(assets) if offset + len(assets) < readable_count else None
    return {
        "found": True,
        "cve_id": vulnerability.canonical_id,
        "assets": payloads,
        "readable_count": readable_count,
        "affected_assets_complete": readable_count == candidate_count,
        "next_offset": next_offset,
    }


def _linked_patches(db: Session, vulnerability_id: int, *, limit: int = MAX_RELATED) -> list[SecurityPatch]:
    return (
        db.query(SecurityPatch)
        .filter(
            or_(
                SecurityPatch.vulnerability_id == vulnerability_id,
                SecurityPatch.id.in_(
                    select(SecurityVulnerabilityPatch.patch_id).where(
                        SecurityVulnerabilityPatch.vulnerability_id == vulnerability_id
                    )
                ),
            )
        )
        .order_by(SecurityPatch.id)
        .limit(limit)
        .all()
    )


def _linked_advisories(db: Session, vulnerability_id: int, *, limit: int = MAX_RELATED) -> list[SecurityAdvisory]:
    return (
        db.query(SecurityAdvisory)
        .join(
            SecurityVulnerabilityAdvisory,
            SecurityVulnerabilityAdvisory.advisory_id == SecurityAdvisory.id,
        )
        .filter(SecurityVulnerabilityAdvisory.vulnerability_id == vulnerability_id)
        .order_by(SecurityAdvisory.id)
        .limit(limit)
        .all()
    )


def _readable_finding_by_external_id(db: Session, user: User, finding_id: str) -> SecurityFinding | None:
    identifier = finding_id.strip()
    if not identifier or len(identifier) > 160:
        raise SecurityQueryError("finding_id must be a non-empty string of at most 160 characters")
    return (
        readable_findings_query(db, user)
        .filter(func.upper(SecurityFinding.external_id) == identifier.upper())
        .order_by(SecurityFinding.id.desc())
        .first()
    )


def find_patch(
    db: Session,
    user: User,
    *,
    cve_id: object | None = None,
    finding_id: str | None = None,
    patch_id: str | None = None,
    limit: int = 25,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """Patches/advisories linked to a CVE or readable finding, or the CVEs fixed by a patch.

    Related records come from the join tables, not only the nullable primary link. A finding on an
    unreadable asset returns the same `found=false` shape as an absent finding.
    """
    provided = [value for value in (cve_id, finding_id, patch_id) if value is not None]
    if len(provided) != 1:
        raise SecurityQueryError("provide exactly one of cve_id, finding_id or patch_id")
    related_limit = _limit(limit, MAX_RELATED)
    cutoff = stale_cutoff(now, days=days)
    if patch_id is not None:
        value = patch_id.strip()
        if not value or len(value) > 160:
            raise SecurityQueryError("patch_id must be a non-empty string of at most 160 characters")
        patches = (
            db.query(SecurityPatch)
            .filter(func.upper(SecurityPatch.patch_id) == value.upper())
            .order_by(SecurityPatch.id)
            .limit(related_limit)
            .all()
        )
        if not patches:
            return {"found": False, "source": {"kind": "patch", "patch_id": value}, "patches": [], "advisories": [], "vulnerabilities": []}
        direct_ids = {row.vulnerability_id for row in patches if row.vulnerability_id}
        joined_ids = {
            row[0]
            for row in db.query(SecurityVulnerabilityPatch.vulnerability_id)
            .filter(SecurityVulnerabilityPatch.patch_id.in_([row.id for row in patches]))
            .distinct()
            .all()
        }
        vulnerability_ids = direct_ids | joined_ids
        vulnerabilities = (
            db.query(SecurityVulnerability)
            .filter(SecurityVulnerability.id.in_(vulnerability_ids))
            .order_by(SecurityVulnerability.canonical_id)
            .limit(related_limit)
            .all()
            if vulnerability_ids
            else []
        )
        return {
            "found": True,
            "source": {"kind": "patch", "patch_id": value},
            "patches": [_patch_payload(row) for row in patches],
            "advisories": [],
            "vulnerabilities": [_vulnerability_payload(row) for row in vulnerabilities],
        }
    finding = None
    if finding_id is not None:
        finding = _readable_finding_by_external_id(db, user, finding_id)
        if finding is None:
            return {"found": False, "source": {"kind": "finding", "finding_id": finding_id}, "patches": [], "advisories": [], "vulnerabilities": []}
        vulnerability = db.get(SecurityVulnerability, finding.vulnerability_id) if finding.vulnerability_id else None
    else:
        vulnerability = _vulnerability(db, cve_id)
        if vulnerability is None:
            echo = str(cve_id)[:80]
            return {"found": False, "source": {"kind": "cve", "cve_id": echo}, "patches": [], "advisories": [], "vulnerabilities": []}
    if vulnerability is None:
        return {
            "found": True,
            "source": {"kind": "finding", "finding_id": finding.external_id},
            "finding": {
                "id": finding.id,
                "external_id": finding.external_id,
                "asset_id": finding.asset_id,
                "status": finding.status,
                "stale": is_stale(finding.last_seen, now, days=days),
            },
            "patches": [],
            "advisories": [],
            "vulnerabilities": [],
        }
    patches = _linked_patches(db, vulnerability.id, limit=related_limit)
    advisories = _linked_advisories(db, vulnerability.id, limit=related_limit)
    payload: dict[str, Any] = {
        "found": True,
        "source": (
            {"kind": "finding", "finding_id": finding.external_id}
            if finding is not None
            else {"kind": "cve", "cve_id": vulnerability.canonical_id}
        ),
        "patches": [_patch_payload(row) for row in patches],
        "advisories": [_advisory_payload(row) for row in advisories],
        "vulnerabilities": [_vulnerability_payload(vulnerability)],
    }
    if finding is not None:
        payload["finding"] = {
            "id": finding.id,
            "external_id": finding.external_id,
            "asset_id": finding.asset_id,
            "status": finding.status,
            "stale": is_stale(finding.last_seen, now, days=days),
        }
    return payload


def get_risk_queue(
    db: Session,
    user: User,
    *,
    finding_id: str | None = None,
    asset_id: int | None = None,
    asset_identifier: str | None = None,
    cve_id: object | None = None,
    status: str | None = None,
    band: str | None = None,
    limit: int = 25,
    offset: int = 0,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """Readable findings ordered by `risk-v1`, with the factors that produced each score."""
    return _risk_queue(
        db,
        user,
        maximum=MAX_PAGE,
        finding_id=finding_id,
        asset_id=asset_id,
        asset_identifier=asset_identifier,
        cve_id=cve_id,
        status=status,
        band=band,
        limit=limit,
        offset=offset,
        now=now,
        days=days,
    )


def get_risk_queue_export(
    db: Session,
    user: User,
    *,
    finding_id: str | None = None,
    asset_id: int | None = None,
    asset_identifier: str | None = None,
    cve_id: object | None = None,
    status: str | None = None,
    band: str | None = None,
    limit: int = MAX_EXPORT_ROWS,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """Bounded rows for the CSV export: the same readability, filters and order as the queue.

    An ambiguous asset identifier is refused instead of exporting an arbitrary candidate. `truncated` is true when the
    readable set is larger than the row cap, so an interface can warn instead of implying a complete export.
    """
    payload = _risk_queue(
        db,
        user,
        maximum=MAX_EXPORT_ROWS,
        finding_id=finding_id,
        asset_id=asset_id,
        asset_identifier=asset_identifier,
        cve_id=cve_id,
        status=status,
        band=band,
        limit=limit,
        offset=0,
        now=now,
        days=days,
    )
    if payload.get("ambiguous"):
        raise SecurityQueryError("asset_identifier matches more than one readable asset; narrow the export filters")
    _add_risk_flags(payload)
    payload["truncated"] = payload["total_visible"] > len(payload["findings"])
    payload["row_limit"] = MAX_EXPORT_ROWS
    return payload


def _risk_queue(
    db: Session,
    user: User,
    *,
    maximum: int,
    finding_id: str | None = None,
    asset_id: int | None = None,
    asset_identifier: str | None = None,
    cve_id: object | None = None,
    status: str | None = None,
    band: str | None = None,
    limit: int = 25,
    offset: int = 0,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """The shared risk-queue query; `maximum` is the caller's page or export row cap."""
    limit, offset = _limit(limit, maximum), _offset(offset)
    status, band = _status(status), _band(band)
    if asset_id is not None and asset_identifier is not None:
        raise SecurityQueryError("provide at most one of asset_id or asset_identifier")
    query = readable_findings_query(db, user)
    if finding_id is not None:
        identifier = finding_id.strip()
        if not identifier or len(identifier) > 160:
            raise SecurityQueryError("finding_id must be a non-empty string of at most 160 characters")
        query = query.filter(func.upper(SecurityFinding.external_id) == identifier.upper())
    if asset_id is not None:
        if not isinstance(asset_id, int) or isinstance(asset_id, bool) or asset_id < 1:
            raise SecurityQueryError("asset_id must be a whole number of at least 1")
        query = query.filter(SecurityFinding.asset_id == asset_id)
    if asset_identifier is not None:
        term = asset_identifier.strip()
        if not term or len(term) > MAX_IDENTIFIER_CHARS:
            raise SecurityQueryError("asset_identifier must be a non-empty string of at most 500 characters")
        matches = resolve_readable_assets(db, user, (term,), limit=2)
        if not matches:
            return {"findings": [], "total_visible": 0, "next_offset": None, "ambiguous": False}
        if len(matches) > 1:
            return _ambiguous_findings(matches)
        query = query.filter(SecurityFinding.asset_id == matches[0].id)
    if cve_id is not None:
        vulnerability = _vulnerability(db, cve_id)
        if vulnerability is None:
            return {"findings": [], "total_visible": 0, "next_offset": None, "ambiguous": False}
        query = query.filter(SecurityFinding.vulnerability_id == vulnerability.id)
    if status is not None:
        query = query.filter(SecurityFinding.status == status)
    else:
        query = query.filter(SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES))
    query = query.outerjoin(
        SecurityRiskScore,
        and_(
            SecurityRiskScore.finding_id == SecurityFinding.id,
            SecurityRiskScore.algorithm_version == RISK_ALGORITHM,
        ),
    )
    if band is not None:
        query = query.filter(SecurityRiskScore.band == band)
    total = query.count()
    severity_rank = case(
        (SecurityFinding.scanner_severity == "critical", 4),
        (SecurityFinding.scanner_severity == "high", 3),
        (SecurityFinding.scanner_severity == "medium", 2),
        (SecurityFinding.scanner_severity == "low", 1),
        else_=0,
    )
    missing_score = case((SecurityRiskScore.score.is_(None), 1), else_=0)
    findings = (
        query.order_by(
            missing_score,
            SecurityRiskScore.score.desc(),
            severity_rank.desc(),
            SecurityFinding.last_seen.desc(),
            SecurityFinding.id.desc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )
    next_offset = offset + len(findings) if offset + len(findings) < total else None
    return {
        "findings": _finding_payloads(db, findings, now=now, days=days),
        "total_visible": total,
        "next_offset": next_offset,
        "ambiguous": False,
        "risk_algorithm": RISK_ALGORITHM,
    }


# --- risk explanation for the queue and the finding detail view (US-4) -------------------------------------------------

# (key, label, stored input factor, stored contribution factor), in the order the formula states them.
_RISK_ROWS = (
    ("cvss", "CVSS base score", "cvss_input", "cvss_contribution"),
    ("exploit", "Exploit evidence (KEV / EPSS)", "exploit_input", "exploit_contribution"),
    ("criticality", "Asset criticality", "criticality_input", "criticality_contribution"),
    ("exposure", "Exposure", "exposure_input", "exposure_contribution"),
    ("data", "Data classification", "data_input", "data_contribution"),
    ("remediation_gap", "Remediation gap", "remediation_gap_patch_available", "remediation_gap_contribution"),
)
_RISK_LABELS = {key: label for key, label, _input, _points in _RISK_ROWS}
# The only names a stored `missing_inputs` value may contain, each mapped to the factor row it explains.
_MISSING_INPUT_ROWS = {"criticality": "criticality", "exposure": "exposure", "data_classification": "data"}


def _number(value: object) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _missing_inputs(factors: dict[str, Any]) -> list[str]:
    raw = factors.get("missing_inputs")
    if not isinstance(raw, str):
        return []
    return [name for name in (part.strip() for part in raw.split(",")) if name in _MISSING_INPUT_ROWS]


def _risk_note(key: str, factors: dict[str, Any], missing_rows: set[str]) -> str:
    """A fixed-template sentence about one factor; no stored text is interpolated except numbers and booleans."""
    if key == "cvss":
        if factors.get("cvss_estimated") is True:
            return "Estimated from the scanner severity: no CVSS score was imported"
        return "From the imported CVSS base score"
    if key == "exploit":
        known = "yes" if factors.get("exploit_kev") is True else "no"
        epss = _number(factors.get("exploit_epss"))
        return f"Known exploited: {known}; EPSS counted as {epss:.2f}" if epss is not None else f"Known exploited: {known}"
    if key in missing_rows:
        return "Not provided for this asset; the unknown default was used"
    if key == "remediation_gap":
        return "A patch is linked, so there is no gap" if factors.get("remediation_gap_patch_available") is True else "No patch is linked"
    return "From the asset record"


def risk_breakdown(row: SecurityRiskScore | None) -> dict[str, Any] | None:
    """Every factor of a stored score with its input, points and ceiling, plus the inputs that were missing or estimated.

    Built only from the stored factors, so it explains exactly the score that is displayed and never recomputes one.
    """
    if row is None:
        return None
    factors = _risk_factors(row.factors_json)
    missing = _missing_inputs(factors)
    missing_rows = {_MISSING_INPUT_ROWS[name] for name in missing}
    estimated = factors.get("cvss_estimated") is True
    contributions = []
    for key, label, input_key, points_key in _RISK_ROWS:
        value = factors.get(input_key)
        contributions.append(
            {
                "key": key,
                "label": label,
                "input": value if isinstance(value, (bool, int, float, str)) else None,
                "points": _number(factors.get(points_key)),
                "max_points": float(WEIGHTS[key]),
                "missing": key in missing_rows,
                "estimated": key == "cvss" and estimated,
                "note": _risk_note(key, factors, missing_rows),
            }
        )
    return {
        "algorithm": row.algorithm_version,
        "score": row.score,
        "band": row.band,
        "computed_at": _iso(row.computed_at),
        "contributions": contributions,
        "missing_inputs": missing,
        "cvss_estimated": estimated,
        "complete": not missing and not estimated,
    }


def _risk_flags(factors: dict[str, Any]) -> dict[str, Any]:
    """What a queue row needs to be read at a glance: gaps in the inputs and the factor that moved the score most."""
    points = {key: _number(factors.get(points_key)) for key, _label, _input, points_key in _RISK_ROWS}
    scored = {key: value for key, value in points.items() if value is not None}
    top = max(scored, key=lambda name: scored[name]) if scored else None
    return {
        "missing_inputs": _missing_inputs(factors),
        "cvss_estimated": factors.get("cvss_estimated") is True,
        "top_driver": _RISK_LABELS.get(top) if top else None,
    }


def risk_band_counts(db: Session, user: User) -> dict[str, int]:
    """Readable active findings per risk band, plus `unscored` for findings with no stored score."""
    rows = (
        readable_findings_query(db, user)
        .filter(SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES))
        .outerjoin(
            SecurityRiskScore,
            and_(
                SecurityRiskScore.finding_id == SecurityFinding.id,
                SecurityRiskScore.algorithm_version == RISK_ALGORITHM,
            ),
        )
        .with_entities(SecurityRiskScore.band, func.count(SecurityFinding.id))
        .group_by(SecurityRiskScore.band)
        .all()
    )
    counts = {band: 0 for band in RISK_BANDS}
    counts["unscored"] = 0
    for band, count in rows:
        counts[band if band in counts else "unscored"] += count
    return counts


def _add_risk_flags(payload: dict[str, Any]) -> dict[str, Any]:
    for item in payload.get("findings", []):
        risk = item.get("risk")
        item["risk_flags"] = _risk_flags(risk.get("factors", {})) if risk else None
    return payload


def get_risk_queue_view(db: Session, user: User, **filters: Any) -> dict[str, Any]:
    """`get_risk_queue` plus, per finding, the input gaps and top driver, and the readable band counts for the page header."""
    payload = get_risk_queue(db, user, **filters)
    _add_risk_flags(payload)
    payload["band_counts"] = risk_band_counts(db, user)
    return payload


def _scan_findings_query(db: Session, user: User, scan_id: int):
    """Readable findings this run observed, regardless of their current asset or status."""
    observed = select(SecurityFindingObservation.finding_id).where(
        SecurityFindingObservation.connector_run_id == scan_id
    )
    return readable_findings_query(db, user).filter(SecurityFinding.id.in_(observed))


def _scan_run(db: Session, scan_id: int):
    return (
        db.query(SecurityConnectorRun, SecurityConnector.name)
        .outerjoin(SecurityConnector, SecurityConnector.id == SecurityConnectorRun.connector_id)
        .filter(
            SecurityConnectorRun.id == scan_id,
            SecurityConnectorRun.status.in_(CONNECTOR_RUN_STATUSES),
            SecurityConnectorRun.dry_run.is_(False),
        )
        .first()
    )


def _scan_observation_counts(
    db: Session, user: User, run_ids: Sequence[int],
) -> dict[int, dict[str, int]]:
    """Readable finding and asset counts for one page of runs, plus the total observed findings.

    The total is used only to set a boolean completeness flag; restricted findings are never counted in the payload.
    """
    if not run_ids:
        return {}
    readable_ids = readable_findings_query(db, user).with_entities(SecurityFinding.id).subquery()
    readable_findings = dict(
        db.query(SecurityFindingObservation.connector_run_id, func.count(SecurityFindingObservation.finding_id))
        .join(readable_ids, readable_ids.c.id == SecurityFindingObservation.finding_id)
        .filter(SecurityFindingObservation.connector_run_id.in_(run_ids))
        .group_by(SecurityFindingObservation.connector_run_id)
        .all()
    )
    readable_assets = dict(
        db.query(
            SecurityFindingObservation.connector_run_id,
            func.count(func.distinct(SecurityFinding.asset_id)),
        )
        .join(SecurityFinding, SecurityFinding.id == SecurityFindingObservation.finding_id)
        .join(readable_ids, readable_ids.c.id == SecurityFinding.id)
        .filter(SecurityFindingObservation.connector_run_id.in_(run_ids))
        .group_by(SecurityFindingObservation.connector_run_id)
        .all()
    )
    total_findings = dict(
        db.query(SecurityFindingObservation.connector_run_id, func.count(SecurityFindingObservation.finding_id))
        .filter(SecurityFindingObservation.connector_run_id.in_(run_ids))
        .group_by(SecurityFindingObservation.connector_run_id)
        .all()
    )
    return {
        run_id: {
            "findings": int(readable_findings.get(run_id, 0)),
            "assets": int(readable_assets.get(run_id, 0)),
            "total": int(total_findings.get(run_id, 0)),
        }
        for run_id in run_ids
    }


def _scan_payload(run: SecurityConnectorRun, connector_name: str | None, counts: dict[str, int]) -> dict[str, Any]:
    readable = counts["findings"]
    return {
        "id": run.id,
        "connector_id": run.connector_id,
        "connector": _untrusted(connector_name, 160) or None,
        "status": run.status,
        "scan_complete": run.status == "completed",
        "complete_snapshot": bool(run.complete_snapshot),
        "started_at": _iso(run.started_at),
        "finished_at": _iso(run.finished_at),
        "observed_findings": readable,
        "observed_assets": counts["assets"],
        "observations_available": counts["total"] > 0,
        "restricted_findings_excluded": counts["total"] > readable,
    }


def list_scans(db: Session, user: User, *, limit: int = 25, offset: int = 0) -> dict[str, Any]:
    """Finished, non-dry import runs with readable observation counts; no raw run counters or error text."""
    limit, offset = _limit(limit), _offset(offset)
    runs = db.query(SecurityConnectorRun).filter(
        SecurityConnectorRun.status.in_(CONNECTOR_RUN_STATUSES),
        SecurityConnectorRun.dry_run.is_(False),
    )
    total = runs.count()
    page = (
        runs.order_by(SecurityConnectorRun.started_at.desc(), SecurityConnectorRun.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    connector_ids = {run.connector_id for run in page}
    names = (
        dict(db.query(SecurityConnector.id, SecurityConnector.name).filter(SecurityConnector.id.in_(connector_ids)).all())
        if connector_ids
        else {}
    )
    counts = _scan_observation_counts(db, user, [run.id for run in page])
    next_offset = offset + len(page) if offset + len(page) < total else None
    return {
        "scans": [_scan_payload(run, names.get(run.connector_id), counts[run.id]) for run in page],
        "total_visible": total,
        "next_offset": next_offset,
        "scope": "readable",
    }


def _scan_next_steps(
    counts: dict[str, Any], risk: dict[str, Any], *, complete: bool,
) -> list[str]:
    if counts["observations_available"] is False:
        return [
            "This run has no stored observations, so there is nothing to summarize. The import may have been a dry run "
            "or failed before records were committed."
        ]
    if counts["findings"] == 0:
        if not complete:
            return ["No finding observed by this run is inside your readable scope."]
        return ["This run did not observe any findings."]
    steps: list[str] = []
    critical = risk["band_counts"].get("critical", 0)
    if critical:
        steps.append(f"Review the {critical} readable active finding(s) in the critical band first.")
    elif counts["active_findings"]:
        steps.append(
            f"Review the {counts['active_findings']} readable active finding(s), strongest stored score first."
        )
    else:
        steps.append("No readable active finding remains from this run; review closed findings if the history matters.")
    if counts["stale_active_findings"]:
        steps.append(
            f"Revalidate {counts['stale_active_findings']} stale active finding(s) before acting on their scores."
        )
    if not complete:
        steps.append("Some observed findings are outside your readable scope and are not counted.")
    if counts["cves"]:
        steps.append("Confirm the linked patch records before starting remediation.")
    return steps[:4]


def get_scan_summary(
    db: Session,
    user: User,
    scan_id: int,
    *,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """One finished run's readable observations, current risk bands and bounded next steps.

    The run link is exact, but asset, CVE, severity and status are read from each finding's current row: observations
    do not store a historical snapshot, and a re-import may have reassigned the asset. Risk is likewise the stored
    score as of now, not a scan-time score.
    """
    if (
        not isinstance(scan_id, int)
        or isinstance(scan_id, bool)
        or not 1 <= scan_id <= MAX_SCAN_ID
    ):
        raise SecurityQueryError(f"scan_id must be a whole number between 1 and {MAX_SCAN_ID}")
    found = _scan_run(db, scan_id)
    if found is None:
        return {"found": False}
    run, connector_name = found
    observed = _scan_observation_counts(db, user, [run.id])[run.id]
    scan = _scan_payload(run, connector_name, observed)
    query = _scan_findings_query(db, user, run.id)
    cutoff = stale_cutoff(now, days=days)
    active = query.filter(SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES))
    findings_count = int(query.count())
    active_count = int(active.count())
    active_assets = int(active.with_entities(func.count(func.distinct(SecurityFinding.asset_id))).scalar() or 0)
    cve_count = int(
        query.filter(SecurityFinding.vulnerability_id.isnot(None))
        .with_entities(func.count(func.distinct(SecurityFinding.vulnerability_id)))
        .scalar()
        or 0
    )
    stale_count = int(query.filter(SecurityFinding.last_seen < cutoff).count())
    stale_active = int(active.filter(SecurityFinding.last_seen < cutoff).count())
    by_severity = dict(
        query.with_entities(SecurityFinding.scanner_severity, func.count(SecurityFinding.id))
        .group_by(SecurityFinding.scanner_severity)
        .all()
    )
    by_status = dict(
        query.with_entities(SecurityFinding.status, func.count(SecurityFinding.id))
        .group_by(SecurityFinding.status)
        .all()
    )
    bands = {band: 0 for band in RISK_BANDS}
    bands["unscored"] = 0
    for band, count in (
        active.outerjoin(
            SecurityRiskScore,
            and_(
                SecurityRiskScore.finding_id == SecurityFinding.id,
                SecurityRiskScore.algorithm_version == RISK_ALGORITHM,
            ),
        )
        .with_entities(SecurityRiskScore.band, func.count(SecurityFinding.id))
        .group_by(SecurityRiskScore.band)
        .all()
    ):
        bands[band if band in bands else "unscored"] += count
    top_findings = (
        active.outerjoin(
            SecurityRiskScore,
            and_(
                SecurityRiskScore.finding_id == SecurityFinding.id,
                SecurityRiskScore.algorithm_version == RISK_ALGORITHM,
            ),
        )
        .order_by(
            SecurityRiskScore.score.is_(None),
            SecurityRiskScore.score.desc(),
            SecurityFinding.id,
        )
        .limit(MAX_RELATED)
        .all()
    )
    grouped = (
        active.outerjoin(
            SecurityRiskScore,
            and_(
                SecurityRiskScore.finding_id == SecurityFinding.id,
                SecurityRiskScore.algorithm_version == RISK_ALGORITHM,
            ),
        )
        .with_entities(
            SecurityFinding.asset_id.label("asset_id"),
            func.count(SecurityFinding.id).label("active_findings"),
            func.max(SecurityRiskScore.score).label("highest_score"),
            func.max(_BAND_RANK).label("highest_rank"),
        )
        .group_by(SecurityFinding.asset_id)
        .subquery()
    )
    asset_rows = (
        db.query(
            SecurityAsset,
            grouped.c.active_findings,
            grouped.c.highest_score,
            grouped.c.highest_rank,
        )
        .join(grouped, grouped.c.asset_id == SecurityAsset.id)
        .order_by(
            func.coalesce(grouped.c.highest_score, -1).desc(),
            grouped.c.active_findings.desc(),
            SecurityAsset.name,
            SecurityAsset.id,
        )
        .limit(MAX_RELATED)
        .all()
    )
    counts = {
        "findings": findings_count,
        "assets": observed["assets"],
        "cves": cve_count,
        "active_findings": active_count,
        "active_assets": active_assets,
        "stale_findings": stale_count,
        "stale_active_findings": stale_active,
        "by_severity": by_severity,
        "by_status": by_status,
        "observations_available": scan["observations_available"],
    }
    risk = {
        "band_counts": bands,
        "scored": active_count - bands["unscored"],
        "unscored": bands["unscored"],
        "risk_as_of": _iso(now or utcnow()),
    }
    complete = not scan["restricted_findings_excluded"]
    return {
        "found": True,
        "scan": scan,
        "counts": counts,
        "risk": risk,
        "top_findings": _finding_payloads(db, top_findings, now=now, days=days),
        "top_assets": [
            {
                "id": asset.id,
                "name": _untrusted(asset.name, MAX_ASSET_NAME_CHARS),
                "asset_key": asset.asset_key,
                "criticality": asset.criticality,
                "environment": asset.environment,
                "active_findings": int(active_findings or 0),
                "highest_risk": (
                    {"score": float(highest_score), "band": _BAND_BY_RANK[int(highest_rank or 0)]}
                    if highest_score is not None
                    else None
                ),
            }
            for asset, active_findings, highest_score, highest_rank in asset_rows
        ],
        "next_steps": _scan_next_steps(counts, risk, complete=complete),
        "completeness": {
            "complete": complete,
            "scope": "readable",
            "scan_complete": scan["scan_complete"],
            "observations_available": scan["observations_available"],
            "restricted_findings_excluded": scan["restricted_findings_excluded"],
            "findings_truncated": active_count > len(top_findings),
            "assets_truncated": active_assets > len(asset_rows),
        },
    }


def get_finding_workup(
    db: Session,
    user: User,
    reference: str | int,
    *,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """One readable finding with its score explained and the structured evidence behind it.

    Evidence here means records, not raw scanner output: the CVE metadata the score used, linked patches and advisories,
    how often the scanner has seen the finding, and the scanner-reported port/protocol/service. Encrypted evidence text,
    descriptions and file paths stay out, for the same reason `get_finding_detail` leaves them out. A hidden finding and an
    absent one return the same `found=false` payload.
    """
    detail = get_finding_detail(db, user, reference, now=now, days=days)
    if not detail.get("found"):
        return {"found": False}
    finding = db.get(SecurityFinding, detail["id"])
    if finding is None:  # deleted between the two reads
        return {"found": False}
    score = (
        db.query(SecurityRiskScore)
        .filter(SecurityRiskScore.finding_id == finding.id, SecurityRiskScore.algorithm_version == RISK_ALGORITHM)
        .one_or_none()
    )
    patches = _linked_patches(db, finding.vulnerability_id) if finding.vulnerability_id else []
    advisories = _linked_advisories(db, finding.vulnerability_id) if finding.vulnerability_id else []
    seen_count, first_observed, last_observed = (
        db.query(
            func.count(SecurityFindingObservation.id),
            func.min(SecurityFindingObservation.observed_at),
            func.max(SecurityFindingObservation.observed_at),
        )
        .filter(SecurityFindingObservation.finding_id == finding.id)
        .one()
    )
    connector = db.get(SecurityConnector, finding.connector_id)
    return {
        "found": True,
        "finding": detail,
        "risk": risk_breakdown(score),
        "triage": get_triage_options(db, user, finding.id),
        "evidence": {
            "vulnerability": detail.get("vulnerability"),
            "patches": [_patch_payload(row) for row in patches],
            "advisories": [_advisory_payload(row) for row in advisories],
            "patch_available": bool(patches),
            "observations": {
                "count": int(seen_count or 0),
                "first_observed_at": _iso(first_observed),
                "last_observed_at": _iso(last_observed),
            },
            "scanner": {
                "connector": _untrusted(connector.name, 160) if connector is not None else None,
                "severity": finding.scanner_severity,
                "port": finding.port,
                "protocol": finding.protocol,
                "service": _untrusted(finding.service, 120) or None,
                "last_seen_estimated": bool(finding.last_seen_estimated),
            },
        },
    }


def _latest_import_at(db: Session) -> datetime | None:
    return db.query(func.max(SecurityConnectorRun.finished_at)).filter(
        SecurityConnectorRun.status.in_(CONNECTOR_RUN_STATUSES),
        SecurityConnectorRun.dry_run.is_(False),
    ).scalar()


def security_status(
    db: Session,
    user: User,
    *,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """Caller-visible freshness and readable counts; no global totals and no connector secrets."""
    checked_at = now or utcnow()
    cutoff = stale_cutoff(checked_at, days=days)
    assets = readable_assets_query(db, user)
    findings = readable_findings_query(db, user)
    by_status = dict(
        findings.with_entities(SecurityFinding.status, func.count())
        .group_by(SecurityFinding.status)
        .all()
    )
    latest_asset_seen = assets.with_entities(func.max(SecurityAsset.last_seen)).scalar()
    documents = (
        readable_documents_query(db, user)
        .filter(Document.security_kind.in_(SECURITY_DOCUMENT_KINDS))
        .count()
    )
    stale_active = (
        findings.filter(
            SecurityFinding.status.in_(ACTIVE_FINDING_STATUSES),
            SecurityFinding.last_seen < cutoff,
        ).count()
    )
    return {
        "scope": "readable",
        "assets": assets.count(),
        "documents": documents,
        "findings": by_status,
        "findings_total": sum(by_status.values()),
        "stale_active_findings": stale_active,
        "latest_asset_seen": _iso(latest_asset_seen),
        "latest_import_at": _iso(_latest_import_at(db)),
        "freshness_days": freshness_days(days),
        "stale_cutoff": _iso(cutoff),
        "checked_at": _iso(checked_at),
    }


def security_admin_status(
    db: Session,
    user: User,
    *,
    now: datetime | None = None,
    days: int | None = None,
) -> dict[str, Any]:
    """Administrator-only connector health and global counts, with no secrets or connector config."""
    if user.role != "admin":
        raise PermissionError("administrator role required")
    checked_at = now or utcnow()
    by_status = dict(
        db.query(SecurityFinding.status, func.count())
        .group_by(SecurityFinding.status)
        .all()
    )
    connectors = db.query(SecurityConnector).order_by(SecurityConnector.name, SecurityConnector.id).limit(MAX_PAGE).all()
    runs = (
        db.query(SecurityConnectorRun)
        .order_by(SecurityConnectorRun.started_at.desc(), SecurityConnectorRun.id.desc())
        .limit(10)
        .all()
    )
    return {
        "scope": "global",
        "assets": db.query(func.count(SecurityAsset.id)).scalar() or 0,
        "findings": by_status,
        "findings_total": sum(by_status.values()),
        "vulnerabilities": db.query(func.count(SecurityVulnerability.id)).scalar() or 0,
        "advisories": db.query(func.count(SecurityAdvisory.id)).scalar() or 0,
        "patches": db.query(func.count(SecurityPatch.id)).scalar() or 0,
        "connectors": [
            {
                "id": row.id,
                "name": _untrusted(row.name, 160),
                "kind": row.kind,
                "enabled": bool(row.enabled),
                "status": row.status,
                "schedule": row.schedule,
                "last_run_at": _iso(row.last_run_at),
                "last_success_at": _iso(row.last_success_at),
            }
            for row in connectors
        ],
        "recent_runs": [
            {
                "id": run.id,
                "connector_id": run.connector_id,
                "status": run.status,
                "complete_snapshot": bool(run.complete_snapshot),
                "dry_run": bool(run.dry_run),
                "started_at": _iso(run.started_at),
                "finished_at": _iso(run.finished_at),
                "records_seen": run.records_seen,
                "records_created": run.records_created,
                "records_updated": run.records_updated,
                "records_skipped": run.records_skipped,
                "records_failed": run.records_failed,
            }
            for run in runs
        ],
        "latest_import_at": _iso(_latest_import_at(db)),
        "freshness_days": freshness_days(days),
        "checked_at": _iso(checked_at),
    }


def search_security_documents(
    db: Session,
    user: User,
    query: str,
    *,
    limit: int = 3,
) -> dict[str, Any]:
    """Authorized advisory/playbook/runbook passages, with instruction-like text quarantined.

    Chunks that contain an exact CVE, patch or finding identifier from the query are returned before chunks that
    only match the surrounding words, so a short authoritative advisory is not crowded out by generic matches.
    """
    text = (query or "").strip()
    if not text:
        raise SecurityQueryError("query must be a non-empty string")
    if len(text) > 500:
        raise SecurityQueryError("query is too long (the limit is 500 characters)")
    requested = _limit(limit, maximum=6)
    results = retrieve(db, user, text, requested, security_only=True)
    passages = []
    for item in results:
        cleaned, removed = quarantine_instructions(item.text)
        passages.append(
            {
                "document_id": item.document_id,
                "chunk_id": item.chunk_id,
                "filename": item.filename,
                "source": item.source,
                "security_kind": item.security_kind,
                "lifecycle": item.lifecycle,
                "score": item.score,
                "excerpt": cleaned[:MAX_EXCERPT_CHARS],
                "quarantined": bool(removed),
            }
        )
    return {"results": passages, "count": len(passages)}


__all__ = [
    "ACTIVE_FINDING_STATUSES",
    "ENVIRONMENTS",
    "FINDING_STATUSES",
    "MAX_EXPORT_ROWS",
    "MAX_PAGE",
    "RISK_ALGORITHM",
    "RISK_BANDS",
    "SEVERITIES",
    "SecurityQueryError",
    "find_patch",
    "freshness_days",
    "get_asset",
    "get_finding_detail",
    "get_finding_workup",
    "get_risk_queue",
    "get_risk_queue_export",
    "get_risk_queue_view",
    "is_stale",
    "list_affected_assets",
    "list_assets",
    "list_findings",
    "list_vulnerabilities",
    "lookup_cve",
    "resolve_readable_assets",
    "risk_band_counts",
    "risk_breakdown",
    "search_security_documents",
    "security_admin_status",
    "security_status",
    "stale_cutoff",
    "utcnow",
]
