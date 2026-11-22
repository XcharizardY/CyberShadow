# ADR-011: Answer support check and near-tie widening

**Status:** Accepted (implemented in `backend/app/evidence.py`, `backend/app/main.py`, `backend/app/rag.py`, `evaluation/run.py`). The measurement table below is the decision-time A/B chain on the 95-question set; two defects in `unsupported_reason` and subsequent dataset changes came later. Per-part retrieval and a measured department-membership prompt rule are included in the latest 96-question results: 67/69 answerable correct, 24/27 no-answer questions declined, 91/96 exact answer/refusal decisions. See [results for company_v4](../evaluation/results-company-v4.md).
**Date:** 2026-10-17
**Deciders:** Said
**Amends:** ADR-006 (Option C, "dynamic by score gap", is partly reversed; see below)

## Context

On `company_v4` (68 answerable, 27 other questions, `llama3.2:3b`, `nomic-embed-text`, context limit 1) the model refused about a third of paraphrased, conflict and multi-document questions even when the right excerpt was in front of it. The system prompt was reworded to answer whenever an excerpt supports the answer and to refuse only when none does. That fixed the over-refusal and created the opposite problem.

## Measurements

| Run | Answer accuracy | Paraphrase | Unanswerable refused | Refusals correct | Wrongly refused (answerable) |
|---|---|---|---|---|---|
| Original refusal-first prompt | 0.76 | 0.59 | 90% | 0.81 | 12 of 68 |
| Answer-first prompt | 0.90 | 0.86 | 60% | 0.63 | 1 of 68 |
| + answer support check | 0.87 | 0.86 | 80% | 0.78 | 5 of 68 |
| + near-tie widening | 0.91 | 1.00 | 90% | 0.85 | 5 of 68 |

Unauthorized answers and injection leaks were 0 in every run. Differences of one or two questions are noise; v4 has 10 unanswerable questions, so one question is 10 points of that column.

## Decisions

### 1. Answer support check (`unsupported_reason`)

A model answer is kept only if the excerpt it saw backs it up. It is withheld, and the user gets the refusal plus the closest passage, when any of these holds:

- the model hedged that the documents are silent in words other than the canned refusal ("not explicitly stated in the retrieved documents");
- the answer states a number that appears in neither the excerpt nor the question (digits and number words compare equal, thousands separators ignored);
- fewer than half of the answer's content words appear in the excerpt, ignoring words copied from the question, boilerplate such as "according to the retrieved documents", and copied `citation_id` markup. Answers with fewer than four content words are not judged by this test.

It checks grounding, not truth. It cannot catch an answer whose words and numbers are all in the excerpt but answer a different question (v4: "daily per diem" answered with the hotel cap), or a wrong inference built from true words ("the CFO is part of the Legal department").

Switch: `CYBERSHADOW_ANSWER_SUPPORT_CHECK=false` turns it off (used to measure the model alone); `CYBERSHADOW_ANSWER_SUPPORT_MIN_OVERLAP` sets the 0.5 cut-off. The chat response carries `withheld_reason`; the benchmark records `withheld_reason` and `withheld_answer` per question. On the streaming endpoint the text has already been sent, so the check retracts the citations and shows the closest passage instead.

### 2. Near-tie widening (`CLOSE_CALL_MARGIN = 0.02`)

At context limit 1, when the best chunk and the best chunk of a different document are within 0.02 in score, the model sees both. All four v4 answers that were wrong because the right document ranked second had gaps under 0.0071. Margins from 0.01 to 0.02 fix the same four; 0.03 and 0.04 widen 13 and 20 questions and fix nothing more. At 0.02, seven questions widen, and one of them (receipt, gap 0.0014) already had the right document first.

### 3. Compound-question detector

Also treats "and the / a / an / what / when / who / how / which / whether / where" as coordination ("review time and the NDA validity period"). Over the 95 v4 questions it newly flags exactly one, a multi-document question.

That question was `v4-multi-vendor-nda-unflagged`, pinned `compound_detectable: false` to hold a phrasing the heuristic could not catch. Widening the detector made the pin stale, so it was renamed `v4-multi-vendor-nda` (now detected) and `v4-multi-privacy-retention-unflagged` took over the role: "What deadlines apply to a data subject access request and to employment records?" coordinates two documents with "and to", which no alternative matches. The dataset test keeps pinning both halves of that contract.

### 4. Department membership inference

The full-system report showed an unsupported inference that the CFO belongs to Legal because separate excerpts named the CFO for high-value purchases and Legal as the NDA-signing department. The prompt now directs the model not to infer a person's department or authority across excerpts and to name the department if no individual is identified. The 2026-10-23 full run corrected this answer and also declined the unsupported per-diem answer. It introduced a false refusal on `para-friend`, so answerable accuracy stayed at 67/69; correct no-answer declines rose from 23/27 to 24/27. Exact answer/refusal decisions rose from 90/96 to 91/96. This is one measured tradeoff on one model run, not a stable estimate.

## Why ADR-006 Option C is reversed

ADR-006 rejected score-gap widening because two ordinary v3 questions had score ratios of 0.99 and 0.996 and the model then over-refused (exact 1.0 to 0.5). That was measured with the refusal-first prompt. With the answer-first prompt and the support check in place, widening did not reduce accuracy on v4: ordinary-question accuracy stayed at 1.00 and the refusal rate on them stayed at 0.

## Consequences

- Two more places decide what the user sees (the check and the margin); both are covered by unit tests (`test_answer_support.py`, `test_close_call_evidence.py`) and by the benchmark.
- A partial answer ("business class needs CFO approval; the meal limit is not stated") is withheld as hedged. The closest passage is shown instead. Keeping the supported half is a possible later improvement.
- Remaining failures in the latest 2026-10-23 report (5 cases): answerable questions `conflict-core-days` and `para-friend` are refused; three no-answer questions (`ambiguous-1`, `ambiguous-2`, `ambiguous-3`) are answered. The `multi-procure-nda` department inference and the `none-per-diem` answer are corrected. Per-part retrieval fixed `multi-privacy-retention-unflagged` and `multi-travel-expense` (ADR-015).
- The 2026-10-24 full run keeps the same **91/96** exact answer/refusal decisions. A narrow `friend` ↔ `guest`/`visitor` match in closest-passage selection now surfaces answer-bearing verbatim text for both answerable refusals (2/2, up from 1/2); it remains explicitly unverified, does not become an answer or citation, and does not change answer accuracy. See `company_v4_20261024_0241.json`.
- All of this is tuned on one question set and one model. Re-measure on a larger set and on a larger local model before treating the thresholds (0.5 overlap, four terms, 0.02 margin) as settled.

## Action items
- [x] Support check with unit tests, wired into both chat endpoints and the benchmark
- [x] Near-tie widening with tests
- [x] Re-run `company_v4` after the compound-detector and support-check refinements (done 2026-10-18, reproduced byte-identically 2026-10-20; see results-company-v4.md)
- [ ] Try a larger local model (7B to 8B) with the same benchmark
- [x] Per-part retrieval for the pinned compound phrasing (ADR-015; full company_v4 measurement completed 2026-10-23)
- [ ] Add more unanswerable and ambiguous questions to v4 (10 and 5 today)
