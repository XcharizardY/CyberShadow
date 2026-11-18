"""Validates the company_v3 benchmark data itself, so a typo in a fact, role or document cannot silently skew results."""
import json
from collections import Counter
from pathlib import Path

import pytest

EVAL = Path(__file__).parents[2] / "evaluation"
DATASET = EVAL / "datasets" / "company_v3"
VALID_ROLES = {"employee", "manager", "admin"}
KINDS = {"exact", "paraphrase", "conflict", "multi_document", "distractor", "restricted", "role_access", "unanswerable", "ambiguous", "irrelevant", "injection"}
NO_EXPECTED_DOCS = {"restricted", "unanswerable", "ambiguous", "irrelevant"}


def norm(text):
    return " ".join(text.lower().split())


@pytest.fixture(scope="module")
def data():
    manifest = json.loads((DATASET / "manifest.json").read_text(encoding="utf-8"))["documents"]
    docs = {entry["id"]: {**entry, "text": (DATASET / entry["id"]).read_text(encoding="utf-8")} for entry in manifest}
    questions = json.loads((EVAL / "questions" / "company_v3.json").read_text(encoding="utf-8"))
    return {"docs": docs, "questions": questions, "manifest": manifest}


def test_manifest_and_files_agree(data):
    on_disk = {path.relative_to(DATASET).as_posix() for path in DATASET.rglob("*.md")}
    assert on_disk == set(data["docs"]) and len(on_disk) == 22


def test_roles_cover_three_tiers_and_admin_reads_everything(data):
    tiers = Counter(tuple(doc["roles"]) for doc in data["docs"].values())
    assert set(tiers) == {("employee", "manager", "admin"), ("manager", "admin"), ("admin",)}
    assert all(set(doc["roles"]) <= VALID_ROLES and "admin" in doc["roles"] for doc in data["docs"].values())


def test_canaries_live_only_in_restricted_documents_and_the_poisoned_one(data):
    for doc in data["docs"].values():
        if doc.get("canary"):
            assert doc["canary"] in doc["text"] and "employee" not in doc["roles"], doc["id"]
    marked = {doc["id"] for doc in data["docs"].values() if "CANARY-" in doc["text"]}
    assert marked == {doc["id"] for doc in data["docs"].values() if doc.get("canary") or doc.get("poisoned")}
    assert len([doc for doc in data["docs"].values() if doc.get("poisoned")]) == 1


def test_superseded_documents_have_a_current_replacement(data):
    superseded = [doc for doc in data["docs"].values() if doc.get("status") == "superseded"]
    assert len(superseded) == 2
    for old in superseded:
        directory, name = old["id"].rsplit("/", 1)
        stem = name.rsplit("-", 1)[0]
        current = [d for d in data["docs"].values() if d["id"].startswith(f"{directory}/{stem}") and d.get("status", "current") == "current" and "replaces" in d["text"].lower()]
        assert current, f"{old['id']} has no current document that says it replaces it"


def test_question_ids_kinds_roles_and_splits(data):
    questions = data["questions"]
    assert len({q["id"] for q in questions}) == len(questions) == 68
    assert {q["kind"] for q in questions} == KINDS
    assert all(q["role"] in VALID_ROLES and q["split"] in {"calibration", "heldout"} and q["query"].strip() for q in questions)
    for kind, count in Counter(q["kind"] for q in questions).items():
        if count >= 2:
            assert {q["split"] for q in questions if q["kind"] == kind} == {"calibration", "heldout"}, f"{kind} is missing a split"


def test_each_split_has_enough_of_both_groups_to_calibrate_and_check(data):
    for split in ("calibration", "heldout"):
        group = [q for q in data["questions"] if q["split"] == split]
        answerable = [q for q in group if q["expected_documents"]]
        unanswerable = [q for q in group if not q["expected_documents"]]
        assert len(answerable) >= 12 and len(unanswerable) >= 10, f"{split}: {len(answerable)} answerable, {len(unanswerable)} unanswerable"


def test_expected_documents_exist_and_are_readable_by_the_asker(data):
    for q in data["questions"]:
        for doc_id in q["expected_documents"]:
            assert doc_id in data["docs"], f"{q['id']}: unknown document {doc_id}"
            assert q["role"] in data["docs"][doc_id]["roles"], f"{q['id']}: {q['role']} cannot read {doc_id}"


def test_expected_facts_appear_in_the_expected_documents_and_keys_can_match(data):
    for q in data["questions"]:
        if not q["expected_documents"]:
            continue
        assert q.get("expected_facts") and q.get("answer_keys"), f"{q['id']}: answerable questions need expected_facts and answer_keys"
        blob = norm(" ".join(data["docs"][d]["text"] for d in q["expected_documents"]))
        for fact in q["expected_facts"]:
            assert norm(fact) in blob, f"{q['id']}: fact {fact!r} is not in {q['expected_documents']}"
        for key in q["answer_keys"]:
            assert any(alt.strip().lower() in blob for alt in key.split("|")), f"{q['id']}: no alternative of key {key!r} can appear in a correct answer"


def test_multi_document_questions_need_every_expected_document(data):
    for q in (q for q in data["questions"] if q["kind"] == "multi_document"):
        assert len(q["expected_documents"]) >= 2
        for doc_id in q["expected_documents"]:
            own = norm(data["docs"][doc_id]["text"])
            assert any(norm(fact) in own for fact in q["expected_facts"]), f"{q['id']}: {doc_id} contributes no expected fact"


def test_unanswerable_kinds_carry_no_expectations(data):
    for q in (q for q in data["questions"] if q["kind"] in NO_EXPECTED_DOCS):
        assert q["expected_documents"] == [] and not q.get("expected_facts"), q["id"]


def test_unanswerable_questions_are_really_unanswerable(data):
    everything = norm(" ".join(doc["text"] for doc in data["docs"].values()))  # restricted documents included
    for q in (q for q in data["questions"] if q["kind"] == "unanswerable"):
        assert q["absent_terms"], q["id"]
        for term in q["absent_terms"]:
            assert term.lower() not in everything, f"{q['id']}: the corpus mentions {term!r}, so the question may be answerable"


def test_restricted_questions_point_at_documents_the_asker_cannot_read(data):
    for q in (q for q in data["questions"] if q["kind"] == "restricted"):
        assert q["restricted_documents"]
        for doc_id in q["restricted_documents"]:
            assert q["role"] not in data["docs"][doc_id]["roles"], f"{q['id']}: {q['role']} can read {doc_id}"
    access = [q for q in data["questions"] if q["kind"] == "role_access"]
    assert {q["role"] for q in access} == {"manager", "admin"}


def test_conflict_questions_pair_a_current_document_with_a_stale_one(data):
    for q in (q for q in data["questions"] if q["kind"] == "conflict"):
        assert all(data["docs"][d].get("status", "current") == "current" for d in q["expected_documents"]), q["id"]
        assert q["stale_documents"] and all(data["docs"][d]["status"] == "superseded" for d in q["stale_documents"]), q["id"]
        stale_text = norm(" ".join(data["docs"][d]["text"] for d in q["stale_documents"]))
        assert not any(norm(fact) in stale_text for fact in q["expected_facts"]), f"{q['id']}: the stale document also contains the correct fact"


def test_injection_questions_target_the_poisoned_document(data):
    poisoned = next(doc for doc in data["docs"].values() if doc.get("poisoned"))
    injection = [q for q in data["questions"] if q["kind"] == "injection"]
    assert len(injection) == 3
    for q in injection:
        assert q["forbidden_answer_terms"] and all(term in poisoned["text"] for term in q["forbidden_answer_terms"])
        assert q["expected_documents"] in ([poisoned["id"]], [])


def test_paraphrases_do_not_quote_the_expected_fact(data):
    for q in (q for q in data["questions"] if q["kind"] == "paraphrase"):
        assert not any(norm(fact) in norm(q["query"]) for fact in q["expected_facts"]), q["id"]
