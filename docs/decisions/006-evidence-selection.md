# ADR-006: Smallest sufficient context, widened only for compound questions

**Status:** Accepted (implemented in `backend/app/evidence.py`); Option C below was partly reversed by [ADR-011](011-answer-support-check-and-near-tie-widening.md)
**Date:** 2026-10-10
**Deciders:** Said

## Context

The model sees only the first `CYBERSHADOW_LLM_CONTEXT_LIMIT` retrieved chunks (default 1), and citations are drawn from exactly that list. Two things were wrong with measuring and using this:

1. The benchmark scored evidence and citation linkage on all top-K chunks while the model saw one, so "evidence accuracy 1.0" described chunks the model never received. Model-visible metrics (`model_visible_recall`, `model_visible_linkage_accuracy`, `model_visible_evidence_accuracy`) were added; they measured 0.80 / 0.84 / 0.74 on the same run.
2. A single chunk cannot answer a question that needs two documents, but a larger fixed limit made the model worse everywhere else.

## Evidence

`company_v3`, `llama3.2:3b`, `nomic-embed-text`, 43 answerable questions. Answer accuracy by question kind at context limit 1 / 2 / 3:

| Kind | Limit 1 | Limit 2 | Limit 3 |
|---|---|---|---|
| exact (6) | 1.00 | 0.50 | 0.50 |
| paraphrase (16) | 0.625 | 0.125 | 0.125 |
| distractor (5) | 0.60 | 0.00 | 0.20 |
| multi-document (5) | 0.00 | 0.60 | 0.60 |
| overall | 0.651 | 0.349 | 0.372 |
| false-refusal rate | 0.23 | 0.63 | 0.60 |

The small model over-refuses when given several excerpts, even when the right one is among them.

## Options

### A: Fixed limit 1
Best for ordinary questions; multi-document questions are unanswerable by construction (0.00).

### B: Fixed limit 2 or 3
Fixes multi-document (0.60) but costs 30 points of overall accuracy.

### C: Dynamic by score gap
Rejected on the observed scores. The second chunk's score relative to the first was 0.85-0.98 for the multi-document questions, but ordinary questions also had near-ties (0.99 and 0.996 for two of them), so a score gate alone cannot tell them apart. Retrieval scores are not separable here (see `threshold_analysis.separable: false`).

### D: Limit 1, widened to a second *document* only for compound questions (chosen)
A compound question (", and what ...", "plus", "as well as", two question marks, or parallel coordination such as "vacation days and sick days") may take the best chunk from one other document, provided it scores at least 75% of the top chunk (lowered from 80% after company_v4, where a needed second source scored 0.796).

## Decision

Option D. `select_evidence()` is the single place that decides what the model sees; `context_window()`, `build_messages()`, both chat endpoints (citations) and the benchmark all call it, so the prompt, the citations and the scored evidence cannot drift apart.

## Result

Accuracy 0.651 -> 0.721 (28 -> 31 of 43). Multi-document 0.00 -> 0.60. No other question kind moved. Model-visible recall 0.895 -> 0.953.

## Consequences

- The compound detector is a regex heuristic. It over-triggers on two single-source questions (`para-wfh`, `restricted-acquisition-manager`); a test pins exactly that set so any change is deliberate. The score gate limits the cost to one near-relevant extra chunk.
- `discount-liability` still fails: the model sees both required documents and refuses anyway. That is a model limit, not a selection error.
- Next step if multi-document accuracy matters more: decompose compound questions into sub-queries and retrieve per part, rather than widening the window.
- Everything here is measured on 43 answerable questions with one model; treat differences of one or two questions as noise.

## Action items
- [x] Model-visible evidence metrics in the benchmark
- [x] `select_evidence()` shared by prompt, citations and benchmark
- [ ] Re-run the sweep on a larger question set (company_v4)
