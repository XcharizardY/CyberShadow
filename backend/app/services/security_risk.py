"""Deterministic, explainable finding risk: `risk-v1` (ADR-025, plan section 11).

The score is computed in code from stored fields; a model may narrate the factors but never changes a score or a band.

    score = 100 * (0.40*cvss/10 + 0.20*exploit + 0.15*criticality + 0.10*exposure + 0.10*data + 0.05*remediation_gap)

All arithmetic is `Decimal`, so the plan's Appendix C fixture (contributions summing to 73.05) rounds to exactly 73.1
instead of depending on binary-float noise. The stored score is rounded half-up to one decimal, and the band is a pure
function of that stored score, so a displayed 65.0 is never labelled "medium".

Stored factors are a FLAT dict of short scalars (`cvss_input`, `cvss_contribution`, `exploit_kev`, ...). The read layer
(`security_queries._risk_factors`) deliberately drops nested values, so a nested breakdown would never reach the UI.

Rules:
  * Missing CVSS uses the scanner severity mapped to the lower bound of its CVSS v3 band (never inflated) and records
    `cvss_estimated`. A finding with no linked vulnerability is scored the same way.
  * Missing, unknown or unrecognised asset context uses the `unknown` default and is named in `missing_inputs`.
  * `input_hash` covers every input the score depends on, so an unchanged input never rewrites a row and a changed one
    always does.
  * Changing the formula, weights, maps or estimates is a version bump (`risk-v2`), a migration and a benchmark rerun.

This module never commits; callers own the transaction.
"""
import hashlib
import json
import math
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal

from sqlalchemy.orm import Session

from ..models import (
    SecurityAsset,
    SecurityFinding,
    SecurityPatch,
    SecurityRiskScore,
    SecurityVulnerability,
    SecurityVulnerabilityPatch,
)

RISK_ALGORITHM = "risk-v1"

_D = Decimal
WEIGHTS = {
    "cvss": _D("40"), "exploit": _D("20"), "criticality": _D("15"),
    "exposure": _D("10"), "data": _D("10"), "remediation_gap": _D("5"),
}
CRITICALITY = {"low": _D("0.25"), "medium": _D("0.5"), "high": _D("0.75"), "critical": _D("1.0"), "unknown": _D("0.5")}
EXPOSURE = {"internal": _D("0.25"), "partner": _D("0.6"), "public": _D("1.0"), "unknown": _D("0.5")}
DATA_CLASSIFICATION = {
    "public": _D("0.25"), "internal": _D("0.5"), "confidential": _D("0.75"), "restricted": _D("1.0"), "unknown": _D("0.5"),
}
# Lower bound of each CVSS v3 severity band: an estimate must not make a finding look worse than the scanner said.
ESTIMATED_CVSS = {"critical": _D("9.0"), "high": _D("7.0"), "medium": _D("4.0"), "low": _D("0.1"), "unknown": _D("0")}
BAND_FLOORS = ((_D("85"), "critical"), (_D("65"), "high"), (_D("40"), "medium"))

_ONE_DECIMAL = _D("0.1")
_TWO_DECIMALS = _D("0.01")
_BATCH = 500


@dataclass(frozen=True)
class RiskInputs:
    """Everything a score depends on. Numeric fields are None when the source did not provide them."""
    scanner_severity: str
    cvss_score: float | None
    epss_score: float | None
    kev: bool
    criticality: str
    exposure: str
    data_classification: str
    patch_available: bool


@dataclass(frozen=True)
class RiskResult:
    score: float
    band: str
    factors: dict[str, bool | float | str]
    missing_inputs: tuple[str, ...]
    input_hash: str


@dataclass(frozen=True)
class RiskRecomputeSummary:
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    skipped: int = 0

    @property
    def scored(self) -> int:
        return self.created + self.updated + self.unchanged


def risk_band(score: float | Decimal) -> str:
    value = _D(str(score))
    for floor, band in BAND_FLOORS:
        if value >= floor:
            return band
    return "low"


def _number(value: float | int | None, low: Decimal, high: Decimal) -> Decimal | None:
    """A finite number clamped into [low, high], or None when absent or not a real number."""
    if value is None or isinstance(value, bool):
        return None
    try:
        if not math.isfinite(float(value)):
            return None
        return min(max(_D(str(value)), low), high)
    except (TypeError, ValueError, ArithmeticError):
        return None


def _category(value: str | None, mapping: dict[str, Decimal]) -> tuple[str, bool]:
    """The recognised category (or 'unknown') and whether the real value was missing or unrecognised."""
    normalized = (value or "").strip().lower()
    if normalized in mapping and normalized != "unknown":
        return normalized, False
    return "unknown", True


def _canonical(value: Decimal) -> str:
    """Equal numbers always hash alike: Decimal('7') and Decimal('7.0') both become '7'."""
    return format(value.normalize(), "f")


def _points(weight_key: str, normalized: Decimal) -> Decimal:
    return WEIGHTS[weight_key] * normalized


def _plain(value: Decimal, places: Decimal = _TWO_DECIMALS) -> float:
    return float(value.quantize(places, rounding=ROUND_HALF_UP))


def score_inputs(inputs: RiskInputs) -> RiskResult:
    """Pure `risk-v1` scoring: the same inputs always give the same score, band, factors and hash."""
    cvss = _number(inputs.cvss_score, _D("0"), _D("10"))
    cvss_estimated = cvss is None
    if cvss is None:
        cvss = ESTIMATED_CVSS.get((inputs.scanner_severity or "").strip().lower(), ESTIMATED_CVSS["unknown"])
    epss = _number(inputs.epss_score, _D("0"), _D("1")) or _D("0")
    exploit = max(_D("1") if inputs.kev else _D("0"), epss)
    criticality, criticality_missing = _category(inputs.criticality, CRITICALITY)
    exposure, exposure_missing = _category(inputs.exposure, EXPOSURE)
    data, data_missing = _category(inputs.data_classification, DATA_CLASSIFICATION)
    gap = _D("0") if inputs.patch_available else _D("1")

    contributions = {
        "cvss": _points("cvss", cvss / _D("10")),
        "exploit": _points("exploit", exploit),
        "criticality": _points("criticality", CRITICALITY[criticality]),
        "exposure": _points("exposure", EXPOSURE[exposure]),
        "data": _points("data", DATA_CLASSIFICATION[data]),
        "remediation_gap": _points("remediation_gap", gap),
    }
    score = sum(contributions.values(), _D("0")).quantize(_ONE_DECIMAL, rounding=ROUND_HALF_UP)
    missing = tuple(
        name for name, is_missing in (
            ("criticality", criticality_missing), ("exposure", exposure_missing), ("data_classification", data_missing),
        ) if is_missing
    )
    factors: dict[str, bool | float | str] = {
        "cvss_input": _plain(cvss),
        "cvss_estimated": cvss_estimated,
        "cvss_contribution": _plain(contributions["cvss"]),
        "exploit_kev": bool(inputs.kev),
        "exploit_epss": _plain(epss),
        "exploit_input": _plain(exploit),
        "exploit_contribution": _plain(contributions["exploit"]),
        "criticality_input": criticality,
        "criticality_contribution": _plain(contributions["criticality"]),
        "exposure_input": exposure,
        "exposure_contribution": _plain(contributions["exposure"]),
        "data_input": data,
        "data_contribution": _plain(contributions["data"]),
        "remediation_gap_patch_available": bool(inputs.patch_available),
        "remediation_gap_contribution": _plain(contributions["remediation_gap"]),
        "missing_inputs": ",".join(missing),
    }
    fingerprint = {
        "algorithm": RISK_ALGORITHM,
        "cvss": _canonical(cvss), "cvss_estimated": cvss_estimated,
        "epss": _canonical(epss), "kev": bool(inputs.kev),
        "criticality": criticality, "exposure": exposure, "data": data,
        "patch_available": bool(inputs.patch_available),
    }
    input_hash = hashlib.sha256(json.dumps(fingerprint, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return RiskResult(score=float(score), band=risk_band(score), factors=factors, missing_inputs=missing, input_hash=input_hash)


def _chunks(values: list[int], size: int = _BATCH) -> Iterator[list[int]]:
    for start in range(0, len(values), size):
        yield values[start:start + size]


def _patch_available_ids(db: Session, vulnerability_ids: set[int]) -> set[int]:
    """Vulnerabilities with at least one linked patch, through the primary link or the join table."""
    available: set[int] = set()
    for chunk in _chunks(sorted(vulnerability_ids)):
        available.update(
            vulnerability_id for (vulnerability_id,) in db.query(SecurityPatch.vulnerability_id)
            .filter(SecurityPatch.vulnerability_id.in_(chunk)).distinct()
        )
        available.update(
            vulnerability_id for (vulnerability_id,) in db.query(SecurityVulnerabilityPatch.vulnerability_id)
            .filter(SecurityVulnerabilityPatch.vulnerability_id.in_(chunk)).distinct()
        )
    return available


def _finding_batches(db: Session, finding_ids: Iterable[int] | None, batch_size: int) -> Iterator[list[SecurityFinding]]:
    if finding_ids is not None:
        for chunk in _chunks(sorted(set(finding_ids)), batch_size):
            yield db.query(SecurityFinding).filter(SecurityFinding.id.in_(chunk)).order_by(SecurityFinding.id).all()
        return
    last_id = 0
    while True:
        batch = (
            db.query(SecurityFinding).filter(SecurityFinding.id > last_id)
            .order_by(SecurityFinding.id).limit(batch_size).all()
        )
        if not batch:
            return
        yield batch
        last_id = batch[-1].id


def recompute_risk_scores(
    db: Session,
    finding_ids: Iterable[int] | None = None,
    *,
    now: datetime | None = None,
    batch_size: int = _BATCH,
) -> RiskRecomputeSummary:
    """Create or refresh `risk-v1` rows for the given findings (every finding when None).

    A row whose `input_hash` already matches is left untouched, including `computed_at`. Each batch loads its assets,
    vulnerabilities, patch availability and existing scores in a fixed number of queries. Flushes per batch; the caller
    commits.
    """
    size = max(1, min(int(batch_size), _BATCH))
    stamp = now or datetime.now(timezone.utc).replace(tzinfo=None)
    created = updated = unchanged = skipped = 0
    for findings in _finding_batches(db, finding_ids, size):
        assets = {
            row.id: row for row in db.query(SecurityAsset)
            .filter(SecurityAsset.id.in_({finding.asset_id for finding in findings}))
        }
        vulnerability_ids = {finding.vulnerability_id for finding in findings if finding.vulnerability_id}
        vulnerabilities = (
            {row.id: row for row in db.query(SecurityVulnerability).filter(SecurityVulnerability.id.in_(vulnerability_ids))}
            if vulnerability_ids else {}
        )
        patched = _patch_available_ids(db, vulnerability_ids) if vulnerability_ids else set()
        existing = {
            row.finding_id: row for row in db.query(SecurityRiskScore).filter(
                SecurityRiskScore.finding_id.in_([finding.id for finding in findings]),
                SecurityRiskScore.algorithm_version == RISK_ALGORITHM,
            )
        }
        for finding in findings:
            asset = assets.get(finding.asset_id)
            if asset is None:
                skipped += 1
                continue
            vulnerability = vulnerabilities.get(finding.vulnerability_id) if finding.vulnerability_id else None
            result = score_inputs(RiskInputs(
                scanner_severity=finding.scanner_severity,
                cvss_score=vulnerability.cvss_score if vulnerability else None,
                epss_score=vulnerability.epss_score if vulnerability else None,
                kev=bool(vulnerability.kev) if vulnerability else False,
                criticality=asset.criticality,
                exposure=asset.exposure,
                data_classification=asset.data_classification,
                patch_available=vulnerability is not None and vulnerability.id in patched,
            ))
            row = existing.get(finding.id)
            if row is not None and row.input_hash == result.input_hash:
                unchanged += 1
                continue
            factors_json = json.dumps(result.factors, sort_keys=True, separators=(",", ":"))
            if row is None:
                db.add(SecurityRiskScore(
                    finding_id=finding.id, score=result.score, band=result.band, factors_json=factors_json,
                    algorithm_version=RISK_ALGORITHM, computed_at=stamp, input_hash=result.input_hash,
                ))
                created += 1
            else:
                row.score, row.band, row.factors_json = result.score, result.band, factors_json
                row.computed_at, row.input_hash = stamp, result.input_hash
                updated += 1
        db.flush()
    return RiskRecomputeSummary(created=created, updated=updated, unchanged=unchanged, skipped=skipped)


def _finding_ids_where(db: Session, column, ids: Iterable[int]) -> list[int]:
    wanted = sorted({int(value) for value in ids if value is not None})
    found: list[int] = []
    for chunk in _chunks(wanted):
        found.extend(finding_id for (finding_id,) in db.query(SecurityFinding.id).filter(column.in_(chunk)))
    return found


def recompute_for_assets(db: Session, asset_ids: Iterable[int], *, now: datetime | None = None) -> RiskRecomputeSummary:
    """Refresh the scores of every finding on the given assets.

    An asset's criticality, exposure and data classification feed every one of its findings, so a change to the asset
    (not only to a finding) can move scores. Rows whose inputs did not change are left untouched. The caller commits.
    """
    return recompute_risk_scores(db, _finding_ids_where(db, SecurityFinding.asset_id, asset_ids), now=now)


def recompute_for_vulnerabilities(
    db: Session, vulnerability_ids: Iterable[int], *, now: datetime | None = None,
) -> RiskRecomputeSummary:
    """Refresh the scores of every finding linked to the given vulnerabilities (CVSS, EPSS, KEV or patch links changed).

    The caller commits.
    """
    return recompute_risk_scores(db, _finding_ids_where(db, SecurityFinding.vulnerability_id, vulnerability_ids), now=now)


__all__ = [
    "RISK_ALGORITHM", "RiskInputs", "RiskRecomputeSummary", "RiskResult",
    "recompute_for_assets", "recompute_for_vulnerabilities", "recompute_risk_scores", "risk_band", "score_inputs",
]
