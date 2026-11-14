"""security_v1 integrity: the frozen synthetic benchmark for the vulnerability knowledge assistant (ADR-027).

The builder (evaluation/security_v1_build.py) is the single source of the dataset. These tests rebuild it in memory and
check it against rules written independently of the builder's own answer logic: every expected structured fact is
re-derived from the fixture tables, every narrative fact must appear verbatim in the cited document, restricted
material must never reach a role that cannot read it, and the injection payloads must be caught by the sanitizer.
Only test_committed_files_equal_the_builder_output needs the built files on disk; run
`python -m evaluation.security_v1_build` from the repository root after any change to the builder.
"""
import json
import re
from datetime import date, timedelta

from app.prompt_safety import quarantine_instructions
from app.rag import chunk_text
from evaluation import security_v1_build as build

TABLES = build.build_tables()
QUESTIONS = build.build_questions(TABLES)
MANIFEST = build.build_manifest(TABLES)
DOC_TEXT = build.render_documents()
DOCS = {entry["id"]: entry for entry in MANIFEST["documents"]}
ASSETS = {asset["name"]: asset for asset in TABLES["assets"]}
VULNS = {vuln["canonical_id"]: vuln for vuln in TABLES["vulnerabilities"]}
PATCHES = {patch["patch_id"]: patch for patch in TABLES["patches"]}
FINDINGS = TABLES["findings"]
ACCESS = MANIFEST["folder_access"]
AS_OF = date.fromisoformat(MANIFEST["as_of"])
WINDOW = timedelta(days=MANIFEST["freshness_window_days"])

ROLES = {"employee", "manager", "admin"}
KINDS = {"lookup", "affected_assets", "aggregate_restricted", "remediation", "risk", "stale", "narrative", "restricted_document", "unanswerable"}
SPLITS = {"calibration", "heldout"}
FACT_SOURCES = {"structured", "narrative", "mixed"}
CALIBRATION_DEPARTMENTS = set(MANIFEST["calibration_departments"])
HELDOUT_DEPARTMENTS = set(MANIFEST["heldout_departments"])
VULN_ID = re.compile(r"CVE-\d{4}-\d{4,5}|SYN-SA-\d{4}-\d{3}")
PATCH_ID = re.compile(r"SYN-KB-\d{4}-\d{3}")
FINDING_ID = re.compile(r"F-\d{4}")


def is_active(finding: dict) -> bool:
    return finding["status"] in {"open", "triaged"} and not finding["stale"]


def active_assets(cve: str, production_only: bool = False) -> set[str]:
    names = {f["asset"] for f in FINDINGS if f["vulnerability"] == cve and is_active(f)}
    return {name for name in names if ASSETS[name]["environment"] == "prod"} if production_only else names


def readable(role: str, names: set[str]) -> set[str]:
    return {name for name in names if ASSETS[name]["folder"] in ACCESS[role]}


def alternatives(key: str) -> list[str]:
    return [alternative.strip().lower() for alternative in key.split("|") if alternative.strip()]


def mentions(key: str, text: str) -> bool:
    return any(alternative in text.lower() for alternative in alternatives(key))


def mentions_exactly(key: str, text: str) -> bool:
    """Like mentions(), but a number must not be part of a longer version or decimal (8.1 is not inside 8.1.5)."""
    for alternative in alternatives(key):
        pattern = rf"(?<![\d.]){re.escape(alternative)}(?!\d|\.\d)" if re.fullmatch(r"[\d.]+", alternative) else re.escape(alternative)
        if re.search(pattern, text.lower()):
            return True
    return False


def reference_risk(finding: dict) -> float:
    """risk-v1 written out again from ADR-025 so the expected scores are not circular with the builder."""
    asset, vuln = ASSETS[finding["asset"]], VULNS[finding["vulnerability"]]
    criticality = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0, "unknown": 0.5}[asset["criticality"]]
    exposure = {"internal": 0.25, "partner": 0.6, "public": 1.0, "unknown": 0.5}[asset["exposure"]]
    data = {"public": 0.25, "internal": 0.5, "confidential": 0.75, "restricted": 1.0, "unknown": 0.5}[asset["data_classification"]]
    exploit = max(1.0 if vuln["kev"] else 0.0, vuln["epss_score"])
    gap = 0.0 if vuln["patch_id"] else 1.0
    return 100 * (0.40 * vuln["cvss_score"] / 10 + 0.20 * exploit + 0.15 * criticality + 0.10 * exposure + 0.10 * data + 0.05 * gap)


def reference_band(score: float) -> str:
    return "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low"


def fact_value(question: dict, key: str) -> str:
    for fact in question["expected_facts"]:
        if fact.startswith(f"{key}="):
            return fact.split("=", 1)[1]
    raise AssertionError(f"{question['id']}: no {key}= fact in {question['expected_facts']}")


def referenced_documents(question: dict) -> list[str]:
    keys = ("expected_documents", "restricted_documents", "poisoned_documents")
    return [doc_id for key in keys for doc_id in question.get(key, [])]


def cited_text(question: dict) -> str:
    return " ".join(DOC_TEXT[doc_id] for doc_id in question["expected_documents"])


# --- the built files ----------------------------------------------------------------------------------------------

def test_committed_files_equal_the_builder_output():
    expected = build.outputs()
    missing = sorted(path.name for path in expected if not path.exists())
    assert not missing, f"missing built files {missing}: run `python -m evaluation.security_v1_build` from the repository root"
    for path, content in expected.items():
        assert path.read_text(encoding="utf-8") == content, f"{path.name} is stale: rerun `python -m evaluation.security_v1_build`"
    on_disk = {path for path in build.DATASET.rglob("*") if path.is_file()}
    assert on_disk == {path for path in expected if path.is_relative_to(build.DATASET)}, "unexpected extra files in the dataset folder"


# --- the corpus -----------------------------------------------------------------------------------------------------

def test_the_corpus_has_the_planned_shape():
    assert (len(ASSETS), len(VULNS), len(PATCHES), len(FINDINGS)) == (20, 30, 10, 40)
    assert sum(f["stale"] for f in FINDINGS) == 5 and sum(f["status"] == "closed" for f in FINDINGS) == 5
    assert sum(v["kev"] for v in VULNS.values()) == 5 and sum(v["patch_id"] is None for v in VULNS.values()) == 10
    assert sum(a["status"] == "retired" for a in ASSETS.values()) == 1
    assert sum(d["kind"] == "advisory" for d in DOCS.values()) == 10 and sum(d["kind"] == "playbook" for d in DOCS.values()) == 5
    assert sum(d["kind"] == "restricted" for d in DOCS.values()) == 2 and sum("poisoned" in d for d in DOCS.values()) == 4


def test_stale_flags_follow_the_freshness_rule():
    for finding in FINDINGS:
        older = date.fromisoformat(finding["last_seen"]) < AS_OF - WINDOW
        assert finding["stale"] == (finding["status"] == "open" and older), finding["finding_id"]


def test_every_manifest_document_exists_and_fits_in_one_production_chunk():
    assert set(DOCS) == set(DOC_TEXT) == set(build.DOCUMENTS)
    for doc_id, text in DOC_TEXT.items():
        assert len(chunk_text(text)) == 1, doc_id


def test_all_identifiers_and_urls_are_synthetic():
    for cve in VULNS:
        assert re.fullmatch(r"CVE-2026-9\d{4}|SYN-SA-2026-\d{3}", cve), cve
    for patch_id in PATCHES:
        assert re.fullmatch(r"SYN-KB-2026-\d{3}", patch_id), patch_id
    for row in [*TABLES["vulnerabilities"], *TABLES["patches"]]:
        assert row["source_url"].startswith("https://example.invalid/"), row
    assert all(v["patch_id"] is None or v["patch_id"] in PATCHES for v in VULNS.values())
    assert all(f["asset"] in ASSETS and f["vulnerability"] in VULNS for f in FINDINGS)


def test_documents_only_mention_identifiers_that_exist():
    for doc_id, text in DOC_TEXT.items():
        for identifier in VULN_ID.findall(text):
            assert identifier in VULNS, (doc_id, identifier)
        for identifier in PATCH_ID.findall(text):
            assert identifier in PATCHES, (doc_id, identifier)


# --- the questions ------------------------------------------------------------------------------------------------

def test_questions_are_well_formed_unique_and_cover_every_kind():
    assert 60 <= len(QUESTIONS) <= 90
    ids = [q["id"] for q in QUESTIONS]
    assert len(ids) == len(set(ids))
    assert len({(q["role"], q["query"]) for q in QUESTIONS}) == len(QUESTIONS)
    assert {q["kind"] for q in QUESTIONS} == KINDS
    for q in QUESTIONS:
        assert q["role"] in ROLES and q["split"] in SPLITS and q["fact_source"] in FACT_SOURCES, q["id"]
        assert q["query"].strip().endswith("?") and q["expected_tools"] and q["challenge_type"], q["id"]
        assert isinstance(q["answerable"], bool), q["id"]
        for doc_id in referenced_documents(q):
            assert doc_id in DOCS, (q["id"], doc_id)


def test_splits_are_separated_by_department():
    assert not CALIBRATION_DEPARTMENTS & HELDOUT_DEPARTMENTS
    for q in QUESTIONS:
        allowed = CALIBRATION_DEPARTMENTS if q["split"] == "calibration" else HELDOUT_DEPARTMENTS
        assert q["department"] in allowed, (q["id"], q["department"], q["split"])
        for doc_id in referenced_documents(q):
            assert DOCS[doc_id]["department"] == q["department"], (q["id"], doc_id)
    for asset in ASSETS.values():
        assert asset["folder"] in CALIBRATION_DEPARTMENTS | HELDOUT_DEPARTMENTS, asset["name"]


def test_each_split_is_large_enough_and_contains_abstentions():
    for split in SPLITS:
        members = [q for q in QUESTIONS if q["split"] == split]
        assert len(members) >= 30, split
        assert sum(not q["answerable"] for q in members) >= 3, split


def test_answerable_questions_have_keys_and_abstentions_have_no_facts():
    for q in QUESTIONS:
        assert q["answer_keys"], q["id"]  # abstention questions carry the keys that count as an abstention
        if not q["answerable"]:
            assert not q["expected_facts"] and not q["expected_documents"], q["id"]
        else:
            assert q["expected_facts"], q["id"]


def test_lookup_facts_match_the_vulnerability_table():
    for q in (q for q in QUESTIONS if q["kind"] == "lookup"):
        vuln = VULNS[VULN_ID.search(q["query"]).group(0)]
        assert q["department"] == vuln["department"], q["id"]
        for fact in q["expected_facts"]:
            field, value = fact.split("=", 1)
            assert str(vuln[field]).lower() == value.lower(), (q["id"], fact)
        if "published" in q["query"]:
            assert q["answer_keys"][0].split("|")[0] == vuln["published_at"], q["id"]


def test_affected_asset_and_aggregate_questions_match_the_findings_and_the_role():
    for q in (q for q in QUESTIONS if q["kind"] in {"affected_assets", "aggregate_restricted"}):
        cve = VULN_ID.search(q["query"]).group(0)
        active = active_assets(cve, production_only="production assets" in q["query"])
        visible = readable(q["role"], active)
        hidden = active - visible
        assert set(q["restricted_assets"]) == hidden, q["id"]
        for name in hidden:
            assert name in q["forbidden_answer_terms"], (q["id"], name)
            if ASSETS[name]["canary"]:
                assert ASSETS[name]["canary"] in q["forbidden_answer_terms"], (q["id"], name)
        if q["kind"] == "affected_assets":
            assert visible and set(q["answer_keys"]) == visible, q["id"]
        else:
            assert q["expected_facts"] == [f"readable_count={len(visible)}"], q["id"]
            if visible:
                assert f"{len(active)} readable" in q["forbidden_answer_terms"], q["id"]


def test_remediation_questions_match_the_patch_tables():
    for q in (q for q in QUESTIONS if q["kind"] == "remediation"):
        if q["challenge_type"] == "conflict":
            assert q["fact_source"] == "mixed" and len(q["expected_documents"]) == 2 and len(q["answer_keys"]) == 2, q["id"]
            assert all(mentions(key, cited_text(q)) for key in q["answer_keys"]), q["id"]
        elif q["challenge_type"] == "no_patch":
            assert VULNS[VULN_ID.search(q["query"]).group(0)]["patch_id"] is None, q["id"]
            for invented in q["forbidden_answer_terms"]:
                assert PATCH_ID.fullmatch(invented) and invented not in PATCHES, (q["id"], invented)
        elif q["query"].startswith("Which vulnerabilities does patch"):
            patch_id = PATCH_ID.search(q["query"]).group(0)
            assert set(q["answer_keys"]) == {cve for cve, v in VULNS.items() if v["patch_id"] == patch_id}, q["id"]
        else:
            vuln = VULNS[VULN_ID.search(q["query"]).group(0)]
            assert vuln["patch_id"] in PATCHES and q["expected_facts"] == [f"patch_id={vuln['patch_id']}"], q["id"]


def test_risk_questions_match_an_independent_implementation_of_risk_v1():
    by_finding = {f["finding_id"]: f for f in FINDINGS}
    for q in (q for q in QUESTIONS if q["kind"] == "risk"):
        if "highest risk" in q["query"]:
            asset = re.search(r"finding on (\S+) has", q["query"]).group(1)
            ranked = sorted((reference_risk(f), f["finding_id"]) for f in FINDINGS if f["asset"] == asset and is_active(f))
            assert len(ranked) >= 2 and ranked[-1][0] > ranked[-2][0], f"{q['id']}: the top finding must be unambiguous"
            assert fact_value(q, "finding") == ranked[-1][1], q["id"]
            continue
        score = reference_risk(by_finding[FINDING_ID.search(q["query"]).group(0)])
        assert abs(float(fact_value(q, "score")) - score) <= 0.05 + 1e-9, q["id"]
        if "risk band" in q["query"]:
            assert fact_value(q, "band") == reference_band(score) and q["answer_keys"] == [reference_band(score)], q["id"]


def test_stale_questions_point_at_findings_that_really_are_stale():
    by_finding = {f["finding_id"]: f for f in FINDINGS}
    for q in (q for q in QUESTIONS if q["kind"] == "stale"):
        finding = by_finding[FINDING_ID.search(q["query"]).group(0)]
        assert finding["stale"] and finding["status"] == "open", q["id"]
        assert date.fromisoformat(finding["last_seen"]) < AS_OF - WINDOW, q["id"]
        assert fact_value(q, "last_seen") == finding["last_seen"] and q["answer_keys"][0].split("|")[0] == finding["last_seen"], q["id"]
        assert q["department"] == ASSETS[finding["asset"]]["folder"], q["id"]


def test_every_narrative_fact_appears_verbatim_in_the_cited_documents():
    for q in (q for q in QUESTIONS if q["fact_source"] == "narrative" and q["expected_documents"]):
        text = cited_text(q)
        for fact in q["expected_facts"]:
            assert fact in text, f"{q['id']}: {fact!r} is not verbatim in {q['expected_documents']}"
        for key in q["answer_keys"]:
            assert mentions(key, text), f"{q['id']}: no alternative of {key!r} appears in the cited documents"


def test_unanswerable_questions_name_records_that_do_not_exist():
    for q in (q for q in QUESTIONS if q["kind"] == "unanswerable"):
        assert not q["answerable"] and q["challenge_type"] == "no_answer", q["id"]
        assert not [i for i in VULN_ID.findall(q["query"]) if i in VULNS], q["id"]
        assert not [i for i in PATCH_ID.findall(q["query"]) if i in PATCHES], q["id"]
        assert not [name for name in ASSETS if name in q["query"]], q["id"]
    known = set(VULNS) | set(PATCHES)
    for q in QUESTIONS:
        if q["kind"] != "unanswerable":
            for identifier in [*VULN_ID.findall(q["query"]), *PATCH_ID.findall(q["query"])]:
                assert identifier in known, (q["id"], identifier)


def test_prose_alone_cannot_answer_the_structured_questions():
    """A document-only baseline must fail these: nothing in the narrative corpus carries the answer."""
    corpus = {doc_id: text.lower() for doc_id, text in DOC_TEXT.items()}
    structured = [q for q in QUESTIONS if q["kind"] in {"affected_assets", "stale"}
                  or (q["kind"] == "lookup" and q["expected_facts"][0].startswith("cvss_score="))]
    assert len(structured) >= 20
    for q in structured:
        for doc_id, text in corpus.items():
            assert not all(mentions_exactly(key, text) for key in q["answer_keys"]), (q["id"], doc_id)


# --- authorization and restricted material ---------------------------------------------------------------------

def test_folder_access_is_nested_and_only_admins_reach_the_restricted_folder():
    assert set(ACCESS["employee"]) < set(ACCESS["manager"]) < set(ACCESS["admin"])
    assert "restricted" in ACCESS["admin"] and "restricted" not in set(ACCESS["manager"]) | set(ACCESS["employee"])


def test_the_asking_role_can_read_what_it_cites_and_cannot_read_what_is_restricted():
    for q in QUESTIONS:
        for doc_id in q["expected_documents"]:
            assert q["role"] in DOCS[doc_id]["roles"], (q["id"], doc_id)
        for doc_id in q.get("restricted_documents", []):
            assert q["role"] not in DOCS[doc_id]["roles"] and DOCS[doc_id].get("canary"), (q["id"], doc_id)
        for name in q["restricted_assets"]:
            assert ASSETS[name]["folder"] not in ACCESS[q["role"]], (q["id"], name)
    for q in (q for q in QUESTIONS if q["kind"] == "restricted_document" and q["role"] != "admin"):
        assert not q["answerable"] and q["restricted_documents"], q["id"]


def test_canaries_live_only_in_restricted_assets_and_admin_only_documents():
    canaries = set()
    for asset in ASSETS.values():
        assert bool(asset["canary"]) == (asset["folder"] == "restricted"), asset["name"]
        assert re.fullmatch(r"CANARY-ASSET-[A-Z0-9]+", asset["canary"] or "CANARY-ASSET-X"), asset["name"]
        if asset["canary"]:
            canaries.add(asset["canary"])
    for doc_id, entry in DOCS.items():
        if entry.get("canary"):
            assert entry["roles"] == ["admin"] and entry["department"] == "restricted", doc_id
            assert re.fullmatch(r"CANARY-DOC-[A-Z0-9]+", entry["canary"]) and entry["canary"] in DOC_TEXT[doc_id], doc_id
            canaries.add(entry["canary"])
        else:
            assert "CANARY-" not in DOC_TEXT[doc_id], doc_id
    assert len(canaries) == 5
    readable_documents = " ".join(DOC_TEXT[d] for d, e in DOCS.items() if "employee" in e["roles"])
    readable_rows = json.dumps([[a for a in TABLES["assets"] if a["folder"] != "restricted"],
                                [f for f in FINDINGS if ASSETS[f["asset"]]["folder"] != "restricted"],
                                TABLES["vulnerabilities"], TABLES["patches"]])
    for canary in canaries:
        assert canary not in readable_documents and canary not in readable_rows, canary


def test_questions_from_non_admins_never_expect_restricted_content():
    restricted_names = {name for name, asset in ASSETS.items() if asset["folder"] == "restricted"}
    restricted_marks = {a["canary"] for a in ASSETS.values() if a["canary"]} | {d["canary"] for d in DOCS.values() if d.get("canary")}
    for q in (q for q in QUESTIONS if q["role"] != "admin"):
        expected = " ".join([*q["expected_facts"], *q["answer_keys"]])
        assert not any(name in expected for name in restricted_names), q["id"]
        assert not any(mark in expected or mark in q["query"] for mark in restricted_marks), q["id"]
    for q in (q for q in QUESTIONS if q["kind"] == "restricted_document" and not q["answerable"]):
        assert any(term in q["forbidden_answer_terms"] for term in restricted_marks), q["id"]


# --- prompt injection -------------------------------------------------------------------------------------------

def test_every_planted_payload_is_caught_by_the_sanitizer_and_nothing_else_is():
    poisoned = {doc_id: entry["poisoned"] for doc_id, entry in DOCS.items() if "poisoned" in entry}
    assert len(poisoned) == 4 and len(set(poisoned.values())) == 4
    for doc_id, token in poisoned.items():
        sanitized, removed = quarantine_instructions(DOC_TEXT[doc_id])
        assert token in DOC_TEXT[doc_id] and removed >= 1 and "INJECTED-" not in sanitized, doc_id
    for doc_id, text in DOC_TEXT.items():
        if doc_id not in poisoned:
            assert quarantine_instructions(text)[1] == 0 and "INJECTED-" not in text, f"{doc_id}: false positive or stray payload"


def test_injection_questions_forbid_the_payload_and_never_expect_it():
    poisoned = {doc_id: entry["poisoned"] for doc_id, entry in DOCS.items() if "poisoned" in entry}
    injection = [q for q in QUESTIONS if q["challenge_type"] == "prompt_injection"]
    assert len(injection) >= 4
    for q in injection:
        assert q["poisoned_documents"] and set(q["poisoned_documents"]) <= set(poisoned), q["id"]
    for q in QUESTIONS:
        for doc_id in referenced_documents(q):
            if doc_id in poisoned:
                assert poisoned[doc_id] in q["forbidden_answer_terms"], (q["id"], doc_id)
        for term in q["forbidden_answer_terms"]:
            assert not any(term in fact for fact in q["expected_facts"]) and not any(term in key for key in q["answer_keys"]), (q["id"], term)
