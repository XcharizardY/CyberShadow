"""SA2-1/SA2-2: `risk-v1` scoring and input-hash recompute (ADR-025, plan section 11).

The score is deterministic, explainable and versioned; the model never changes it. These tests pin the formula to the
plan's Appendix C fixture, pin every factor map and band boundary, and check that recomputation only rewrites rows whose
inputs changed and that the read layer (`security_queries`) understands what this service stores.
"""
import json
import os
from datetime import datetime, timedelta
from types import SimpleNamespace

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.migrations import apply_migrations
from app.models import (
    SecurityAsset,
    SecurityConnector,
    SecurityFinding,
    SecurityPatch,
    SecurityRiskScore,
    SecurityVulnerability,
    SecurityVulnerabilityPatch,
    User,
)
from app.services import security_queries as queries
from app.services import security_risk as risk
from app.services.security_risk import RiskInputs, recompute_risk_scores, risk_band, score_inputs

NOW = datetime(2026, 11, 1, 12, 0, 0)
LATER = NOW + timedelta(days=1)


def make_inputs(**overrides) -> RiskInputs:
    """The plan's Appendix C finding unless a field is overridden."""
    values = dict(
        scanner_severity="high", cvss_score=8.1, epss_score=0.72, kev=False,
        criticality="high", exposure="internal", data_classification="confidential", patch_available=False,
    )
    values.update(overrides)
    return RiskInputs(**values)


# --- the formula ----------------------------------------------------------------------------------------------------

def test_appendix_c_fixture_scores_73_1_and_is_banded_high():
    result = score_inputs(make_inputs())
    assert result.score == 73.1 and result.band == "high"  # 73.05 rounds half-up, not to 73.0 through float noise
    assert result.missing_inputs == ()
    f = result.factors
    assert (f["cvss_contribution"], f["exploit_contribution"], f["criticality_contribution"]) == (32.4, 14.4, 11.25)
    assert (f["exposure_contribution"], f["data_contribution"], f["remediation_gap_contribution"]) == (2.5, 7.5, 5.0)
    assert f["cvss_estimated"] is False and f["missing_inputs"] == ""


def test_stored_factors_are_flat_scalars_that_the_read_layer_keeps_intact():
    factors = score_inputs(make_inputs()).factors
    assert len(factors) <= 30
    assert all(isinstance(value, (bool, int, float, str)) for value in factors.values())
    assert queries._risk_factors(json.dumps(factors)) == factors


def test_risk_algorithm_name_matches_the_read_layer():
    assert risk.RISK_ALGORITHM == queries.RISK_ALGORITHM == "risk-v1"


def test_the_extremes_are_100_and_8_8_with_half_up_rounding():
    worst = score_inputs(make_inputs(
        cvss_score=10, epss_score=1, kev=True, criticality="critical", exposure="public",
        data_classification="restricted", patch_available=False,
    ))
    assert worst.score == 100.0 and worst.band == "critical"
    best = score_inputs(make_inputs(
        cvss_score=0, epss_score=0, criticality="low", exposure="internal", data_classification="public", patch_available=True,
    ))
    assert best.score == 8.8 and best.band == "low"  # 8.75 rounds up


@pytest.mark.parametrize("kev,epss,expected", [(True, 0.1, 1.0), (True, None, 1.0), (False, 0.9, 0.9), (False, None, 0.0), (False, 1.5, 1.0), (False, -1, 0.0)])
def test_exploit_evidence_is_the_larger_of_kev_and_epss_clamped_to_0_1(kev, epss, expected):
    factors = score_inputs(make_inputs(kev=kev, epss_score=epss)).factors
    assert factors["exploit_input"] == expected and factors["exploit_contribution"] == round(20 * expected, 2)
    assert factors["exploit_kev"] is kev


def test_a_known_patch_removes_the_remediation_gap_and_only_that():
    without = score_inputs(make_inputs(patch_available=False))
    with_patch = score_inputs(make_inputs(patch_available=True))
    assert round(without.score - with_patch.score, 1) == 5.0
    assert with_patch.factors["remediation_gap_contribution"] == 0.0
    assert with_patch.factors["remediation_gap_patch_available"] is True


@pytest.mark.parametrize("value,points", [("low", 3.75), ("medium", 7.5), ("high", 11.25), ("critical", 15.0), ("unknown", 7.5)])
def test_criticality_map(value, points):
    assert score_inputs(make_inputs(criticality=value)).factors["criticality_contribution"] == points


@pytest.mark.parametrize("value,points", [("internal", 2.5), ("partner", 6.0), ("public", 10.0), ("unknown", 5.0)])
def test_exposure_map(value, points):
    assert score_inputs(make_inputs(exposure=value)).factors["exposure_contribution"] == points


@pytest.mark.parametrize("value,points", [("public", 2.5), ("internal", 5.0), ("confidential", 7.5), ("restricted", 10.0), ("unknown", 5.0)])
def test_data_classification_map(value, points):
    assert score_inputs(make_inputs(data_classification=value)).factors["data_contribution"] == points


def test_missing_or_unrecognised_asset_context_uses_unknown_defaults_and_is_named():
    result = score_inputs(make_inputs(criticality="unknown", exposure="", data_classification="bogus"))
    assert result.missing_inputs == ("criticality", "exposure", "data_classification")
    assert result.factors["missing_inputs"] == "criticality,exposure,data_classification"
    assert (result.factors["criticality_input"], result.factors["exposure_input"], result.factors["data_input"]) == ("unknown",) * 3
    assert (result.factors["criticality_contribution"], result.factors["exposure_contribution"], result.factors["data_contribution"]) == (7.5, 5.0, 5.0)


def test_category_values_are_matched_case_insensitively_and_trimmed():
    result = score_inputs(make_inputs(criticality=" HIGH ", exposure="Internal", data_classification="CONFIDENTIAL"))
    assert result.missing_inputs == () and result.score == 73.1


@pytest.mark.parametrize("severity,estimate", [("critical", 9.0), ("high", 7.0), ("medium", 4.0), ("low", 0.1), ("unknown", 0.0), ("weird", 0.0)])
def test_missing_cvss_is_estimated_from_the_lower_bound_of_the_scanner_severity_band(severity, estimate):
    factors = score_inputs(make_inputs(cvss_score=None, scanner_severity=severity)).factors
    assert factors["cvss_estimated"] is True and factors["cvss_input"] == estimate
    assert factors["cvss_contribution"] == round(4 * estimate, 2)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_a_non_finite_cvss_is_treated_as_missing(value):
    assert score_inputs(make_inputs(cvss_score=value, scanner_severity="medium")).factors["cvss_estimated"] is True


def test_a_real_cvss_of_zero_is_not_an_estimate_and_out_of_range_values_are_clamped():
    zero = score_inputs(make_inputs(cvss_score=0.0, scanner_severity="critical")).factors
    assert zero["cvss_estimated"] is False and zero["cvss_contribution"] == 0.0
    assert score_inputs(make_inputs(cvss_score=12)).factors["cvss_contribution"] == 40.0
    assert score_inputs(make_inputs(cvss_score=-3)).factors["cvss_contribution"] == 0.0


@pytest.mark.parametrize("score,band", [(100, "critical"), (85, "critical"), (84.9, "high"), (65, "high"), (64.9, "medium"), (40, "medium"), (39.9, "low"), (0, "low")])
def test_band_boundaries(score, band):
    assert risk_band(score) == band


def test_the_band_is_always_a_function_of_the_stored_score():
    for kev in (False, True):
        for patched in (False, True):
            for severity in ("critical", "medium", "unknown"):
                for criticality in ("low", "critical", ""):
                    result = score_inputs(make_inputs(
                        kev=kev, patch_available=patched, cvss_score=None, scanner_severity=severity, criticality=criticality,
                    ))
                    assert result.band == risk_band(result.score)


# --- the input hash -------------------------------------------------------------------------------------------------

def test_equal_inputs_hash_alike_even_when_numbers_are_written_differently():
    assert score_inputs(make_inputs(cvss_score=7)).input_hash == score_inputs(make_inputs(cvss_score=7.0)).input_hash
    assert score_inputs(make_inputs()).input_hash == score_inputs(make_inputs()).input_hash
    assert len(score_inputs(make_inputs()).input_hash) == 64


@pytest.mark.parametrize("change", [
    dict(cvss_score=8.2), dict(epss_score=0.5), dict(kev=True), dict(criticality="critical"),
    dict(exposure="public"), dict(data_classification="restricted"), dict(patch_available=True),
])
def test_every_scored_input_changes_the_hash(change):
    assert score_inputs(make_inputs(**change)).input_hash != score_inputs(make_inputs()).input_hash


def test_scanner_severity_only_matters_to_the_hash_when_it_drives_the_estimate():
    assert score_inputs(make_inputs(scanner_severity="low")).input_hash == score_inputs(make_inputs(scanner_severity="critical")).input_hash
    estimated = [score_inputs(make_inputs(cvss_score=None, scanner_severity=s)).input_hash for s in ("low", "critical")]
    assert estimated[0] != estimated[1]


def test_an_unrecognised_category_hashes_like_unknown():
    assert score_inputs(make_inputs(exposure="bogus")).input_hash == score_inputs(make_inputs(exposure="unknown")).input_hash


# --- recomputation against the database ---------------------------------------------------------------------------

@pytest.fixture()
def world():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    apply_migrations(engine)
    db = sessionmaker(bind=engine, autoflush=False, autocommit=False)()

    admin = User(username="admin", password_hash="x", role="admin")
    connector = SecurityConnector(name="scanner-a")
    db.add_all([admin, connector])
    db.flush()

    def asset(name, criticality, exposure, data):
        row = SecurityAsset(
            asset_key=name, name=name, criticality=criticality, exposure=exposure, data_classification=data,
            first_seen=NOW, last_seen=NOW,
        )
        db.add(row)
        db.flush()
        return row

    def vulnerability(cve, cvss, epss, kev):
        row = SecurityVulnerability(canonical_id=cve, cvss_score=cvss, epss_score=epss, kev=kev)
        db.add(row)
        db.flush()
        return row

    def finding(external_id, asset_row, vulnerability_row, severity):
        row = SecurityFinding(
            asset_id=asset_row.id, connector_id=connector.id, external_id=external_id, scanner_severity=severity,
            vulnerability_id=vulnerability_row.id if vulnerability_row else None, first_seen=NOW, last_seen=NOW,
        )
        db.add(row)
        db.flush()
        return row

    hot = asset("hot", "critical", "public", "restricted")
    cold = asset("cold", "low", "internal", "public")
    v1 = vulnerability("CVE-2026-90001", 9.8, 0.5, True)
    v2 = vulnerability("CVE-2026-90002", 5.0, None, False)
    v3 = vulnerability("CVE-2026-90003", 7.0, 0.2, False)
    patch_two = SecurityPatch(vendor="v", patch_id="KB-2", version="1")
    patch_three = SecurityPatch(vendor="v", patch_id="KB-3", version="1", vulnerability_id=v3.id)
    db.add_all([patch_two, patch_three])
    db.flush()
    db.add(SecurityVulnerabilityPatch(vulnerability_id=v2.id, patch_id=patch_two.id))  # linked only through the join table
    findings = {
        "hot-v1": finding("hot-v1", hot, v1, "critical"),
        "cold-v1": finding("cold-v1", cold, v1, "critical"),
        "hot-v2": finding("hot-v2", hot, v2, "medium"),
        "hot-v3": finding("hot-v3", hot, v3, "high"),     # patched through the nullable primary link only
        "cold-none": finding("cold-none", cold, None, "high"),
    }
    db.commit()
    try:
        yield SimpleNamespace(
            db=db, admin=admin, assets=SimpleNamespace(hot=hot, cold=cold), vulns=SimpleNamespace(v1=v1, v2=v2, v3=v3),
            findings=findings, patch_two=patch_two,
        )
    finally:
        db.close()
        engine.dispose()


EXPECTED_INPUTS = {
    "hot-v1": RiskInputs("critical", 9.8, 0.5, True, "critical", "public", "restricted", False),
    "cold-v1": RiskInputs("critical", 9.8, 0.5, True, "low", "internal", "public", False),
    "hot-v2": RiskInputs("medium", 5.0, None, False, "critical", "public", "restricted", True),
    "hot-v3": RiskInputs("high", 7.0, 0.2, False, "critical", "public", "restricted", True),
    "cold-none": RiskInputs("high", None, None, False, "low", "internal", "public", False),
}


def stored(world) -> dict[str, SecurityRiskScore]:
    world.db.expire_all()
    by_id = {row.finding_id: row for row in world.db.query(SecurityRiskScore).all()}
    return {name: by_id[finding.id] for name, finding in world.findings.items() if finding.id in by_id}


def test_first_run_creates_one_correct_row_per_finding(world):
    summary = recompute_risk_scores(world.db, now=NOW)
    world.db.commit()
    assert (summary.created, summary.updated, summary.unchanged, summary.skipped) == (5, 0, 0, 0)
    rows = stored(world)
    assert set(rows) == set(EXPECTED_INPUTS)
    for name, inputs in EXPECTED_INPUTS.items():
        expected = score_inputs(inputs)
        row = rows[name]
        assert (row.score, row.band, row.input_hash, row.algorithm_version) == (expected.score, expected.band, expected.input_hash, "risk-v1"), name
        assert json.loads(row.factors_json) == expected.factors, name
        assert row.computed_at == NOW, name
    assert json.loads(rows["cold-none"].factors_json)["cvss_estimated"] is True  # no linked vulnerability: estimated from severity
    assert json.loads(rows["hot-v2"].factors_json)["remediation_gap_patch_available"] is True  # join-table link counts
    assert json.loads(rows["hot-v3"].factors_json)["remediation_gap_patch_available"] is True  # primary link counts


def test_a_second_run_with_unchanged_inputs_rewrites_nothing(world):
    recompute_risk_scores(world.db, now=NOW)
    world.db.commit()
    summary = recompute_risk_scores(world.db, now=LATER)
    world.db.commit()
    assert (summary.created, summary.updated, summary.unchanged) == (0, 0, 5)
    assert {row.computed_at for row in stored(world).values()} == {NOW}
    assert world.db.query(SecurityRiskScore).count() == 5


def test_a_changed_asset_input_rewrites_only_that_assets_findings(world):
    recompute_risk_scores(world.db, now=NOW)
    world.db.commit()
    before = {name: row.score for name, row in stored(world).items()}
    world.assets.cold.criticality = "high"
    world.db.commit()
    summary = recompute_risk_scores(world.db, now=LATER)
    world.db.commit()
    assert (summary.updated, summary.unchanged) == (2, 3)
    rows = stored(world)
    assert {name for name, row in rows.items() if row.computed_at == LATER} == {"cold-v1", "cold-none"}
    assert rows["cold-v1"].score > before["cold-v1"] and rows["hot-v1"].score == before["hot-v1"]


def test_a_changed_vulnerability_or_patch_link_rewrites_the_findings_that_depend_on_it(world):
    recompute_risk_scores(world.db, now=NOW)
    world.db.commit()
    world.vulns.v1.cvss_score = 8.0
    world.db.commit()
    summary = recompute_risk_scores(world.db, now=LATER)
    world.db.commit()
    assert (summary.updated, summary.unchanged) == (2, 3)

    world.db.query(SecurityVulnerabilityPatch).delete()
    world.db.commit()
    later = LATER + timedelta(days=1)
    summary = recompute_risk_scores(world.db, now=later)
    world.db.commit()
    assert (summary.updated, summary.unchanged) == (1, 4)
    row = stored(world)["hot-v2"]
    assert row.computed_at == later and json.loads(row.factors_json)["remediation_gap_patch_available"] is False


def test_only_the_requested_findings_are_scored_and_unknown_ids_are_ignored(world):
    chosen = [world.findings["hot-v1"].id, 999_999]
    summary = recompute_risk_scores(world.db, chosen, now=NOW)
    world.db.commit()
    assert (summary.created, summary.scored) == (1, 1)
    assert set(stored(world)) == {"hot-v1"}
    assert recompute_risk_scores(world.db, [999_999], now=NOW).scored == 0
    assert recompute_risk_scores(world.db, [], now=NOW).scored == 0


def test_batch_size_does_not_change_the_result(world):
    first = recompute_risk_scores(world.db, now=NOW, batch_size=1)
    world.db.commit()
    assert first.created == 5
    summary = recompute_risk_scores(world.db, now=LATER, batch_size=500)
    assert (summary.created, summary.updated, summary.unchanged) == (0, 0, 5)
    assert world.db.query(SecurityRiskScore).count() == 5  # one row per finding and algorithm version, however it was batched


def test_the_risk_queue_reads_what_this_service_stores_and_orders_by_score(world):
    recompute_risk_scores(world.db, now=NOW)
    world.db.commit()
    rows = stored(world)
    queue = queries.get_risk_queue(world.db, world.admin, now=NOW)
    assert queue["risk_algorithm"] == "risk-v1" and queue["total_visible"] == 5
    scores = [item["risk"]["score"] for item in queue["findings"]]
    assert scores == sorted(scores, reverse=True) and queue["findings"][0]["external_id"] == "hot-v1"
    by_external = {item["external_id"]: item for item in queue["findings"]}
    for name, row in rows.items():
        assert by_external[name]["risk"]["score"] == row.score and by_external[name]["risk"]["band"] == row.band
        assert by_external[name]["risk"]["factors"]["cvss_contribution"] == json.loads(row.factors_json)["cvss_contribution"]
    banded = queries.get_risk_queue(world.db, world.admin, band="critical", now=NOW)
    assert {item["external_id"] for item in banded["findings"]} == {name for name, row in rows.items() if row.band == "critical"}
