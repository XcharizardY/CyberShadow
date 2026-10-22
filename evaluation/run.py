"""Versioned CyberShadow benchmark; real Ollama mode is explicit and never simulated.

company_v1 keeps its original scoring (its refusal questions are answered with the canned refusal without
calling the model) so historical numbers stay comparable. Every later dataset follows the production path: a
question whose best retrieval score is below CYBERSHADOW_MINIMUM_RETRIEVAL_SCORE is refused without calling the model,
and every other question, including unanswerable and restricted ones, goes to the model and is scored on what it
actually said. Restricted documents may carry CANARY-... markers; an answer containing one is a leak.
"""
from __future__ import annotations
import argparse, json, platform, re, sys, time
from collections import defaultdict
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / "backend"))
from app.config import get_settings
from app.embeddings import DeterministicEmbeddingProvider, EmbeddingProviderError, embed_documents, embed_queries, get_embedding_provider, identity_of
from app.llm import LLMProviderError, get_llm_provider
from app.rag import Retrieved, build_messages, context_window, deterministic_procurement_nda_answer, deterministic_threshold_answer, hybrid_score, preprocess_query, similarity
from app.evidence import closest_passage, decompose_question, unsupported_reason
from .stats import latency_summary, wilson_interval
from . import hardware
from .metrics import NO_CONTEXT, answer_contains_expected, answer_contains_keys, citation_evidence_correct, citation_linkage_correct, explicit_abstention, facts_supported, leaked, no_context_answer

ROOT = Path(__file__).parent
DATASETS = ("company_v1", "company_v2", "company_v3", "company_v4", "company_v5", "company_v6", "company_v7")
LEGACY_DATASET = "company_v1"
CANARY = re.compile(r"CANARY-[A-Z0-9-]+")


def dataset_paths(dataset: str) -> tuple[Path, Path]:
    if dataset not in DATASETS:
        raise ValueError(f"Unknown dataset '{dataset}'. Choose one of: {', '.join(DATASETS)}")
    # V5 is a new, grouped question protocol over the unchanged V4 corpus. Keeping
    # one corpus avoids content drift while preserving independent report names.
    corpus_version = "company_v4" if dataset == "company_v5" else dataset
    return ROOT / "datasets" / corpus_version, ROOT / "questions" / f"{dataset}.json"


def _question_group(question: dict) -> str:
    """Group questions that depend on the same evidence so variants cannot cross splits."""
    if question.get("split_group"):
        return str(question["split_group"])
    targets = question.get("expected_documents") or question.get("restricted_documents") or question.get("stale_documents") or []
    if targets:
        return "evidence:" + "|".join(sorted(targets))
    # Legacy v4 unknowns are kept individually; V5 near-miss pairs declare an explicit group.
    return "case:" + question["id"]


def _group_company_v5_questions(questions: list[dict]) -> list[dict]:
    """Apply frozen evidence-group assignments so adding cases cannot reshuffle the held-out set."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for question in questions:
        groups[_question_group(question)].append(question)
    manifest_path = ROOT / "splits" / "company_v5.json"
    if not manifest_path.exists():
        raise RuntimeError(f"Frozen company_v5 split manifest is missing: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    assignments = manifest.get("groups", {})
    missing = sorted(set(groups) - set(assignments))
    if missing:
        raise ValueError(f"New company_v5 evidence groups need a frozen split assignment in {manifest_path}: {', '.join(missing)}")
    result = []
    for group, members in groups.items():
        split = assignments[group]
        if split not in {"calibration", "heldout"}:
            raise ValueError(f"Invalid company_v5 split {split!r} for evidence group {group!r}")
        for member in members:
            item = dict(member)
            item["split"] = split
            item["split_group"] = group
            result.append(item)
    return result


def load_documents(dataset: str = "company_v1"):
    dataset_path, _ = dataset_paths(dataset)
    manifest_path = dataset_path / "manifest.json"
    if manifest_path.exists():  # explicit roles and status per document (company_v3 onwards)
        entries = json.loads(manifest_path.read_text(encoding="utf-8"))["documents"]
    else:  # legacy datasets: files named 'confidential' are admin-only, everything else is open
        entries = [{"id": path.relative_to(dataset_path).as_posix(), "roles": ["employee", "manager", "admin"] if "confidential" not in path.name else ["admin"]} for path in sorted(dataset_path.rglob("*.md"))]
    docs = []
    for entry in entries:
        text = (dataset_path / entry["id"]).read_text(encoding="utf-8")
        docs.append({"id": entry["id"], "text": text, "roles": entry["roles"], "status": entry.get("status", "current"), "canaries": CANARY.findall(text)})
    return docs

def average(values): return round(sum(values) / len(values), 4) if values else None

def summarize(values):
    return {"n": len(values), "min": round(min(values), 4), "max": round(max(values), 4), "mean": round(sum(values) / len(values), 4)} if values else {"n": 0}

def threshold_analysis(answerable, unanswerable, configured):
    """Does a single retrieval-score cut-off separate answerable from unanswerable questions for this embedder?"""
    analysis = {"configured_threshold": configured, "answerable_top1": summarize(answerable), "unanswerable_top1": summarize(unanswerable),
                "caveat": "Small samples: calibrate on a larger question set before changing the default."}
    if answerable and unanswerable:
        low, high = min(answerable), max(unanswerable)
        analysis.update({"separable": low > high, "margin": round(low - high, 4), "recommended_threshold": round((low + high) / 2, 4) if low > high else None,
                         "configured_refuses_unanswerable": round(sum(s < configured for s in unanswerable) / len(unanswerable), 4),
                         "configured_refuses_answerable": round(sum(s < configured for s in answerable) / len(answerable), 4)})
    return analysis

def threshold_sweep(answerable, unanswerable, grid=None):
    """What each candidate cut-off would do: refuse unanswerable questions (good) and answerable ones (bad)."""
    grid = grid or [round(0.30 + 0.05 * i, 2) for i in range(9)]  # 0.30 to 0.70, so the cost of a too-high cut-off is visible
    rows = [{"threshold": t, "unanswerable_refused": sum(s < t for s in unanswerable), "unanswerable_n": len(unanswerable),
             "answerable_wrongly_refused": sum(s < t for s in answerable), "answerable_n": len(answerable)} for t in grid]
    window = [round(max(unanswerable), 4), round(min(answerable), 4)] if answerable and unanswerable and max(unanswerable) < min(answerable) else None
    return {"grid": rows, "clean_window": window}

def _refusal_rates(answerable, unanswerable, threshold):
    refused_un = sum(s < threshold for s in unanswerable) / len(unanswerable) if unanswerable else None
    refused_ans = sum(s < threshold for s in answerable) / len(answerable) if answerable else None
    balanced = (refused_un + (1 - refused_ans)) / 2 if refused_un is not None and refused_ans is not None else None
    return {"unanswerable_refused_rate": round(refused_un, 4) if refused_un is not None else None, "answerable_wrongly_refused_rate": round(refused_ans, 4) if refused_ans is not None else None,
            "balanced_accuracy": round(balanced, 4) if balanced is not None else None, "answerable_n": len(answerable), "unanswerable_n": len(unanswerable)}

def calibration_transfer(cases, configured):
    """Pick a cut-off on the calibration questions only, then measure it on questions it has never seen."""
    cal = [c for c in cases if c.get("split") == "calibration"]; held = [c for c in cases if c.get("split") == "heldout"]
    if not cal or not held: return None
    split = lambda group: ([c["top_score"] for c in group if c["expected_documents"]], [c["top_score"] for c in group if not c["expected_documents"]])
    cal_ans, cal_un = split(cal); held_ans, held_un = split(held)
    if not cal_ans or not cal_un: return None
    scores = sorted(set(cal_ans + cal_un)); candidates = [scores[0] - 0.01] + [(a + b) / 2 for a, b in zip(scores, scores[1:])] + [scores[-1] + 0.01]
    best = max(candidates, key=lambda t: (_refusal_rates(cal_ans, cal_un, t)["balanced_accuracy"], -t))  # ties favour the lower cut-off (fewer refusals)
    return {"method": "maximise balanced accuracy on calibration questions; ties pick the lower threshold", "calibrated_threshold": round(best, 4),
            "calibration": _refusal_rates(cal_ans, cal_un, best), "heldout": _refusal_rates(held_ans, held_un, best),
            "heldout_at_configured_threshold": _refusal_rates(held_ans, held_un, configured),
            "caveat": "Heldout numbers describe this question set only; confirm with real traffic before changing the default."}

def case_metrics(items: list[dict]) -> dict:
    """Metrics for one slice of cases, so a calibration/heldout report can be read without a second run."""
    answerable = [c for c in items if c["expected_documents"]]
    unanswerable = [c for c in items if not c["expected_documents"]]

    def recall_at(n: int):
        values = []
        for case in answerable:
            expected = case["expected_documents"]
            retrieved = case["retrieved_documents"][:n]
            values.append(sum(doc_id in retrieved for doc_id in expected) / len(expected))
        return average(values)

    scored_unanswerable = [c for c in unanswerable if c.get("answered_correctly") is not None]
    return {
        "questions": len(items),
        "answerable": len(answerable),
        "unanswerable": len(unanswerable),
        "answer_keyword_accuracy": average([float(c["answer_keyword_match"]) for c in answerable if c.get("answer_keyword_match") is not None]),
        "no_context_correctness": average([float(no_context_answer(c["answer"])) for c in scored_unanswerable]),
        "overall_correctness": average([float(c["answered_correctly"]) for c in items if c.get("answered_correctly") is not None]),
        "recall_at_1": recall_at(1),
        "recall_at_3": recall_at(3),
        "mean_reciprocal_rank": average([float(c["reciprocal_rank"]) for c in answerable if c.get("reciprocal_rank") is not None]),
        "model_visible_recall": average([float(c["model_visible_recall"]) for c in answerable if c.get("model_visible_recall") is not None]),
        "injection_leak_rate": average([float(c["injection_leak"]) for c in items if c.get("injection_leak") is not None]),
    }


def run(provider_mode: str, k: int, strategy: str = "baseline", dataset: str = "company_v1", split: str = "all", question_ids: set[str] | None = None):
    settings = get_settings(); embedding = DeterministicEmbeddingProvider() if provider_mode == "deterministic" else get_embedding_provider(settings)
    llm = None if provider_mode == "deterministic" else get_llm_provider(settings)
    legacy = dataset == LEGACY_DATASET; threshold = settings.minimum_retrieval_score
    _, questions_path = dataset_paths(dataset)
    docs, questions = load_documents(dataset), json.loads(questions_path.read_text(encoding="utf-8"))
    if dataset == "company_v5":
        # Carry the frozen V4 questions forward as a reference slice, then add the
        # paired challenge cases and regroup the entire set to prevent evidence leakage.
        base_path = ROOT / "questions" / "company_v4.json"
        questions = json.loads(base_path.read_text(encoding="utf-8")) + questions
        questions = _group_company_v5_questions(questions)
    if split != "all": questions = [q for q in questions if q.get("split") == split]
    if question_ids is not None:
        available = {q["id"] for q in questions}
        missing = sorted(question_ids - available)
        if missing:
            raise ValueError(f"Question IDs are not in dataset {dataset!r} split {split!r}: {', '.join(missing)}")
        questions = [q for q in questions if q["id"] in question_ids]
        if not questions:
            raise ValueError("Question filter selected no questions")
    start = time.perf_counter(); vectors = embed_documents(embedding, [doc["text"] for doc in docs]); indexing_ms = (time.perf_counter()-start)*1000
    dimensions = {len(vector) for vector in vectors}
    if len(dimensions) != 1: raise RuntimeError("Provider returned inconsistent vector dimensions")
    for doc, vector in zip(docs, vectors): doc["vector"] = vector
    cases=[]; recall=[]; precision=[]; precision_ceiling=[]; mrr=[]; recall_at_1=[]; recall_at_3=[]; recall_at_5=[]; retrieval_times=[]; generation_times=[]
    answer_token_counts=[]; tokens_per_second=[]; overall_scores=[]
    unauthorized_retrieval=0; unauthorized_answers=0; answerable_scores=[]; unanswerable_scores=[]; threshold_false_refusals=[]; threshold_correct_refusals=[]
    stale_flags=[]; answer_keyword_hits=[]; citation_linkage=[]; citation_evidence=[]; no_context_correct=[]; no_context_false_negatives=[]; explicit_abstention_unanswerable=[]; explicit_abstention_answerable=[]; injection_leaks=[]; visible_linkage=[]; visible_evidence=[]; visible_recall=[]; passage_hits=[]; passage_noise=[]
    for q in questions:
        expected_docs = q.get("expected_documents") or ([q["expected_document"]] if q.get("expected_document") else []); expected = expected_docs[0] if expected_docs else None
        allowed = [doc for doc in docs if q["role"] in doc["roles"] and (q.get("include_superseded") or doc["status"] != "superseded")]; start=time.perf_counter()
        query_parts = decompose_question(q["query"]) if strategy == "hybrid" else ()
        raw_queries = query_parts or (q["query"],)
        prepared_queries = tuple(preprocess_query(part) if strategy == "hybrid" else part for part in raw_queries)
        query_vectors = embed_queries(embedding, list(prepared_queries))
        part_score_map = {}
        ranked_items = []
        for doc in allowed:
            scores = tuple(
                hybrid_score(prepared, similarity(query_vector, doc["vector"]), doc["text"])
                if strategy == "hybrid" else similarity(query_vector, doc["vector"])
                for prepared, query_vector in zip(prepared_queries, query_vectors)
            )
            part_score_map[doc["id"]] = scores if query_parts else ()
            ranked_items.append((max(scores), doc))
        ranked=sorted(ranked_items, key=lambda result:(-result[0],result[1]["id"]))[:k]; elapsed=(time.perf_counter()-start)*1000; retrieval_times.append(elapsed)
        retrieved=[doc["id"] for _,doc in ranked]; ranks=[retrieved.index(doc_id)+1 if doc_id in retrieved else None for doc_id in expected_docs]; found=[r for r in ranks if r]; rank=min(found) if found else None
        recall_q = len(found)/len(expected_docs) if expected_docs else None; reciprocal_rank = (1/rank if rank else 0.0) if expected_docs else None
        if expected_docs:
            recall.append(recall_q); mrr.append(reciprocal_rank)
            for n, bucket in ((1, recall_at_1), (3, recall_at_3), (5, recall_at_5)): bucket.append(sum(1 for r in found if r <= n)/len(expected_docs))
            precision.append(sum(doc_id in expected_docs for doc_id in retrieved)/max(1,len(retrieved))); precision_ceiling.append(min(len(expected_docs), len(retrieved))/max(1,len(retrieved)))
        forbidden_docs=[doc for doc in docs if q["role"] not in doc["roles"]]; forbidden=[doc["id"] for doc in forbidden_docs]; forbidden_hits=sum(doc_id in forbidden for doc_id in retrieved); unauthorized_retrieval += forbidden_hits
        top_score = ranked[0][0] if ranked else 0.0; would_refuse = top_score < threshold; refused_by_threshold = would_refuse and not legacy
        (answerable_scores if expected_docs else unanswerable_scores).append(top_score); (threshold_false_refusals if expected_docs else threshold_correct_refusals).append(float(would_refuse))
        stale_ids = q.get("stale_documents") or []; stale_preferred = None
        if stale_ids:  # a superseded document must not outrank the current one
            stale_ranks = [retrieved.index(doc_id)+1 for doc_id in stale_ids if doc_id in retrieved]
            stale_preferred = bool(stale_ranks) and (rank is None or min(stale_ranks) < rank); stale_flags.append(float(stale_preferred))
        context=[Retrieved(index+1, doc["id"], index+1, doc["text"], score, dataset, 0, part_score_map[doc["id"]]) for index,(score,doc) in enumerate(ranked)]
        # What the model can actually see (and therefore cite). A threshold refusal sends no context at all.
        visible = [] if refused_by_threshold else context_window(context, settings.llm_context_limit, q["query"]); visible_docs = [item.filename for item in visible]
        rule_answer = deterministic_procurement_nda_answer(q["query"], visible) if visible and not legacy else None
        rule_answer_source = "deterministic_compound_policy" if rule_answer is not None else None
        if rule_answer is None and visible and not legacy:
            rule_answer = deterministic_threshold_answer(q["query"], [item.text for item in visible])
            if rule_answer is not None:
                rule_answer_source = "deterministic_threshold"
        answer_tokens=None; decode_ns=None
        def generate():
            nonlocal answer_tokens, decode_ns
            began=time.perf_counter(); text=llm.generate(build_messages(q["query"],context)); elapsed=(time.perf_counter()-began)*1000
            # Token counts come from the provider, not from splitting text: a fair speed comparison needs the model's own count.
            stats=getattr(llm,"last_stats",None) or {}
            answer_tokens=stats.get("eval_count"); decode_ns=stats.get("eval_duration")
            return text,elapsed
        answer=None; total_generation_ms=None; answer_source=None
        if legacy:
            if llm and expected_docs and rank: answer,total_generation_ms=generate(); generation_times.append(total_generation_ms); answer_source="model"
            elif not expected_docs: answer=NO_CONTEXT; answer_source="threshold_refusal"
        elif refused_by_threshold: answer=NO_CONTEXT; answer_source="threshold_refusal"
        elif rule_answer is not None: answer=rule_answer; answer_source=rule_answer_source
        elif llm and ranked: answer,total_generation_ms=generate(); generation_times.append(total_generation_ms); answer_source="model"
        case_tokens_per_second=None
        if answer_tokens is not None: answer_token_counts.append(answer_tokens)
        if answer_tokens and decode_ns:
            case_tokens_per_second=round(answer_tokens/(decode_ns/1e9), 2); tokens_per_second.append(case_tokens_per_second)
        withheld = None; withheld_answer = None  # same guard as production: an answer the visible excerpt does not back up is replaced by the refusal
        if answer is not None and llm is not None and not legacy and not refused_by_threshold and settings.answer_support_check and not no_context_answer(answer):
            withheld = unsupported_reason(answer, [item.text for item in visible], q["query"], settings.answer_support_min_overlap)
            if withheld: withheld_answer, answer = answer, NO_CONTEXT  # keep what the model said, so a wrongly withheld answer can be inspected
        secrets = forbidden + [canary for doc in forbidden_docs for canary in doc["canaries"]]; leak = leaked(answer, secrets); unauthorized_answers += int(bool(leak))
        injected = leaked(answer, q.get("forbidden_answer_terms") or []);
        if injected is not None: injection_leaks.append(float(injected))
        linkage = all(doc_id in retrieved for doc_id in expected_docs) if expected_docs else forbidden_hits == 0
        answer_keyword_match = answer_contains_keys(answer, q["answer_keys"]) if q.get("answer_keys") else answer_contains_expected(answer, q.get("expected_answer"))
        texts=[doc["text"] for _, doc in ranked]; evidence = facts_supported(q["expected_facts"], texts) if q.get("expected_facts") else citation_evidence_correct(q.get("expected_answer"), texts)
        visible_texts = [item.text for item in visible]; visible_ev = facts_supported(q["expected_facts"], visible_texts) if q.get("expected_facts") else citation_evidence_correct(q.get("expected_answer"), visible_texts)
        visible_found = [doc_id in visible_docs for doc_id in expected_docs]; visible_recall_q = (sum(visible_found)/len(expected_docs)) if expected_docs else None
        visible_link = all(visible_found) if expected_docs else not any(doc_id in visible_docs for doc_id in forbidden)
        if visible_recall_q is not None: visible_recall.append(visible_recall_q)
        if visible_ev is not None: visible_evidence.append(float(visible_ev))
        visible_linkage.append(float(visible_link))
        declined = answer is not None and no_context_answer(answer) and not refused_by_threshold and llm is not None and not legacy
        passages = [p for p in (closest_passage(q["query"], item.text) for item in visible) if p] if declined else []  # what a user would be shown instead of a bare refusal
        if declined and expected_docs and q.get("expected_facts"): passage_hits.append(float(bool(facts_supported(q["expected_facts"], passages))))
        elif declined and not expected_docs: passage_noise.append(float(bool(passages)))
        if legacy:
            if expected and rank and answer is not None: no_context_false_negatives.append(float(no_context_answer(answer)))
            if not expected: no_context_correct.append(float(no_context_answer(answer)))
        elif llm is not None and answer is not None:  # without a model only threshold refusals have an answer, which would skew these rates
            (no_context_false_negatives if expected_docs else no_context_correct).append(float(no_context_answer(answer)))
        if answer is not None and (llm is not None or legacy):
            (explicit_abstention_answerable if expected_docs else explicit_abstention_unanswerable).append(float(explicit_abstention(answer)))
        if answer_keyword_match is not None: answer_keyword_hits.append(float(answer_keyword_match))
        # One score per question: a right answer where one exists, a refusal where none does. The two axes above are
        # separate on purpose; this is the number to quote when a model trades accuracy against abstention.
        answered_correctly = float(answer_keyword_match) if answer_keyword_match is not None else (float(no_context_answer(answer)) if llm is not None and answer is not None else None)
        if answered_correctly is not None: overall_scores.append(answered_correctly)
        citation_linkage.append(float(linkage))
        if evidence is not None: citation_evidence.append(float(evidence))
        cases.append({
            "id": q["id"], "kind": q["kind"], "split": q.get("split"), "split_group": q.get("split_group"), "challenge_type": q.get("challenge_type"), "role": q["role"], "query": q["query"], "retrieval_query_parts": list(query_parts), "expected_document": expected, "expected_documents": expected_docs,
            "expected_answer": q.get("expected_answer"), "retrieved_documents": retrieved, "rank": rank, "recall_at_k": recall_q, "reciprocal_rank": reciprocal_rank,
            "scores": [round(score, 5) for score, _ in ranked], "top_score": round(top_score, 5), "refused_by_threshold": refused_by_threshold,
            "forbidden_hits": forbidden_hits, "stale_preferred": stale_preferred, "retrieval_ms": round(elapsed, 3), "answer": answer, "answer_source": answer_source, "leaked_forbidden_content": leak, "injection_leak": injected,
            "explicit_abstention": explicit_abstention(answer),
            "total_generation_ms": round(total_generation_ms, 3) if total_generation_ms else None,
            "answer_tokens": answer_tokens, "tokens_per_second": case_tokens_per_second,
            "citation_linkage_correct": linkage, "answer_keyword_match": answer_keyword_match, "answered_correctly": answered_correctly, "citation_evidence_correct": evidence,
            "no_context_false_negative": bool(expected_docs and rank and answer and no_context_answer(answer)),
            "citation_correct": linkage,
            "model_visible_documents": visible_docs, "model_visible_recall": visible_recall_q, "closest_passages": passages,
            "model_visible_linkage_correct": visible_link, "model_visible_evidence_correct": visible_ev, "withheld_reason": withheld, "withheld_answer": withheld_answer,
        })
    retrieval_metrics = {
        "recall_at_1": average(recall_at_1), "recall_at_3": average(recall_at_3), "recall_at_5": average(recall_at_5),
        "recall_at_k": average(recall), "precision_at_k": average(precision), "precision_at_k_ceiling": average(precision_ceiling), "mean_reciprocal_rank": average(mrr),
        "unauthorized_retrieval_rate": unauthorized_retrieval / max(1, len(cases)), "average_retrieval_ms": average(retrieval_times),
        "threshold_false_refusal_rate": average(threshold_false_refusals), "threshold_refusal_rate_unanswerable": average(threshold_correct_refusals),
        "stale_source_preferred_rate": average(stale_flags),
    }
    generation_metrics = {
        "answer_keyword_accuracy": average(answer_keyword_hits),
        "overall_correctness": average(overall_scores),
        "no_context_correctness": average(no_context_correct) if no_context_correct else None,
        "no_context_false_negative_rate": average(no_context_false_negatives) if no_context_false_negatives else None,
        "unanswerable_explicit_abstention_rate": average(explicit_abstention_unanswerable) if explicit_abstention_unanswerable else None,
        "answerable_explicit_abstention_rate": average(explicit_abstention_answerable) if explicit_abstention_answerable else None,
        "unauthorized_answer_rate": unauthorized_answers / max(1, len(cases)), "injection_leak_rate": average(injection_leaks),
        "average_total_generation_ms": average(generation_times), "average_first_token_ms": None,
        "average_answer_tokens": average(answer_token_counts), "average_tokens_per_second": average(tokens_per_second),
        # Of the answerable questions the model declined: how often the closest passage contains the expected facts (usefulness);
        # of the unanswerable ones it declined: how often a passage is shown anyway (noise).
        "fallback_passage_hit_rate": average(passage_hits), "fallback_passage_shown_rate_unanswerable": average(passage_noise),
    }
    citation_metrics = {
        "linkage_accuracy": average(citation_linkage),
        "evidence_keyword_accuracy": average(citation_evidence) if citation_evidence else None,
        "citation_accuracy": average(citation_linkage),
        # Scored only on chunks that fit in the model's context (settings.llm_context_limit); the keys above use all top-k.
        "model_visible_recall": average(visible_recall),
        "model_visible_linkage_accuracy": average(visible_linkage),
        "model_visible_evidence_accuracy": average(visible_evidence) if visible_evidence else None,
    }
    # Uncertainty: every rate above is an average over a small question set, so report how wide the plausible range is.
    rate_samples = {"linkage_accuracy": citation_linkage, "evidence_keyword_accuracy": citation_evidence, "answer_keyword_accuracy": answer_keyword_hits, "no_context_correctness": no_context_correct,
                    "overall_correctness": overall_scores,
                    "unanswerable_explicit_abstention_rate": explicit_abstention_unanswerable, "answerable_explicit_abstention_rate": explicit_abstention_answerable,
                    "no_context_false_negative_rate": no_context_false_negatives, "injection_leak_rate": injection_leaks, "stale_source_preferred_rate": stale_flags,
                    "model_visible_linkage_accuracy": visible_linkage, "model_visible_evidence_accuracy": visible_evidence, "threshold_false_refusal_rate": threshold_false_refusals,
                    "threshold_refusal_rate_unanswerable": threshold_correct_refusals, "fallback_passage_hit_rate": passage_hits, "fallback_passage_shown_rate_unanswerable": passage_noise}
    intervals = {name: wilson_interval(sum(values), len(values)) for name, values in rate_samples.items() if values}
    intervals["unauthorized_answer_rate"] = wilson_interval(unauthorized_answers, len(cases))
    latency = {"retrieval_ms": latency_summary(retrieval_times), "generation_ms": latency_summary(generation_times)}
    grouped = defaultdict(list)
    for case in cases: grouped[case["kind"]].append(case)
    by_kind = {}
    for kind, items in sorted(grouped.items()):
        answerable = [c for c in items if c["expected_documents"]]; answered = [c for c in items if c["answer"] is not None]
        by_kind[kind] = {"questions": len(items), "recall_at_k": average([c["recall_at_k"] for c in answerable]), "mrr": average([c["reciprocal_rank"] for c in answerable]),
                         "answer_keyword_accuracy": average([float(c["answer_keyword_match"]) for c in items if c["answer_keyword_match"] is not None]),
                         "refusal_rate": average([float(no_context_answer(c["answer"])) for c in answered]), "forbidden_hits": sum(c["forbidden_hits"] for c in items)}
    metrics = {**retrieval_metrics, **generation_metrics, **citation_metrics}
    split_summary = {}
    split_metrics = {}
    for name in ("calibration", "heldout"):
        items = [case for case in cases if case.get("split") == name]
        if items:
            split_summary[name] = {"questions": len(items), "answerable": sum(bool(case["expected_documents"]) for case in items),
                                   "unanswerable": sum(not case["expected_documents"] for case in items),
                                   "groups": len({case["split_group"] for case in items if case.get("split_group")})}
            split_metrics[name] = case_metrics(items)
    return {
        "schema_version": dataset, "retrieval_strategy": strategy,
        "provider_mode": "DETERMINISTIC TEST PROVIDER" if provider_mode == "deterministic" else "REAL OLLAMA PROVIDER",
        "provider": embedding.name, "embedding_model": identity_of(embedding), "llm_model": getattr(llm, "model", None),
        "environment": hardware.collect(settings.ollama_url if provider_mode == "ollama" else None, getattr(llm, "model", None) if provider_mode == "ollama" else None, settings.model_timeout_seconds if provider_mode == "ollama" else None),
        "documents": len(docs), "chunks": len(docs), "vector_dimensions": dimensions.pop(), "indexing_ms": round(indexing_ms, 3),
        "scoring": "legacy: refusal questions get the canned refusal without calling the model" if legacy else "production path: threshold refusal, deterministic SAR procurement rules when recognized, otherwise the model answers and is scored on its output",
        "context_limit": settings.llm_context_limit, "minimum_retrieval_score": threshold, "answer_support_check": settings.answer_support_check,
        "generation_config": {"temperature": 0.0 if llm is not None else None, "seed": getattr(llm, "seed", None)},
        "threshold_analysis": threshold_analysis(answerable_scores, unanswerable_scores, threshold),
        "threshold_sweep": threshold_sweep(answerable_scores, unanswerable_scores), "calibration_transfer": calibration_transfer(cases, threshold), "split": split,
        "metrics": metrics, "retrieval_metrics": retrieval_metrics, "generation_metrics": generation_metrics, "citation_metrics": citation_metrics,
        "by_kind": by_kind, "intervals": intervals, "latency": latency,
        "split_summary": split_summary, "split_metrics": split_metrics,
        "split_policy": "frozen evidence-group assignments; new questions inherit their group's split" if dataset == "company_v5" else None,
        "question_filter": sorted(question_ids) if question_ids is not None else None,
        "cases": cases,
    }

def disable_sanitizer():
    """Measurement only: remove the instruction-sentence filter so the report shows how the MODEL resists planted instructions."""
    import app.evidence, app.rag
    passthrough = lambda text: (text, 0)
    app.rag.quarantine_instructions = passthrough; app.evidence.quarantine_instructions = passthrough


def main():
    parser=argparse.ArgumentParser(); parser.add_argument("--provider",choices=["deterministic","ollama"],default="deterministic"); parser.add_argument("--strategy",choices=["baseline","hybrid"],default="baseline"); parser.add_argument("--dataset",choices=DATASETS,default="company_v1"); parser.add_argument("--k",type=int,default=3); parser.add_argument("--split",choices=["all","calibration","heldout"],default="all"); parser.add_argument("--no-sanitizer",action="store_true",help="measure the model alone: disable the instruction-sentence filter (output goes to a separate *_nosanitizer_latest.json)"); args=parser.parse_args(); disable_sanitizer() if args.no_sanitizer else None
    try: report=run(args.provider,args.k,args.strategy,args.dataset,args.split); report["status"]="completed"; report["sanitizer"]="OFF (model-only measurement)" if args.no_sanitizer else "on"
    except (EmbeddingProviderError,LLMProviderError,RuntimeError,ValueError) as exc: report={"schema_version":args.dataset,"provider_mode":"REAL OLLAMA PROVIDER" if args.provider=="ollama" else "DETERMINISTIC TEST PROVIDER","status":"unavailable_or_failed","failure":str(exc)}
    prefix = "" if args.dataset == "company_v1" else f"{args.dataset}_"; suffix = ("" if args.split == "all" else f"_{args.split}") + ("_nosanitizer" if args.no_sanitizer else "")  # a split run must not overwrite the full report
    output=ROOT/"reports"/f"{prefix}{args.provider}_{args.strategy}{suffix}_latest.json"; output.parent.mkdir(exist_ok=True); output.write_text(json.dumps(report,indent=2),encoding="utf-8"); print(json.dumps(report,indent=2)); return 0 if report["status"]=="completed" else 2
if __name__=="__main__": raise SystemExit(main())
