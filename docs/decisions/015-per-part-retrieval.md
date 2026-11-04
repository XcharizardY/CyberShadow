# ADR-015: Per-part retrieval for coordinated question clauses

**Status:** Accepted and measured; comma-joined clauses added 2026-10-23  
**Date:** 2026-10-23  
**Deciders:** Said

## Context

The company_v4 case `v4-multi-privacy-retention-unflagged` asks: “What deadlines apply to a data subject access request and to employment records?” The question coordinates two facts from separate documents but is deliberately not detected by `is_compound_question`.

The 2026-10-20 full-system report did rank both expected documents in its top three, but only `legal/privacy-requests.md` entered the one-chunk model context. The model answered the DSAR clause and missed the seven-year employment-record retention period. This was a context-selection failure, not a top-k retrieval miss.

## Decision

- Keep `is_compound_question` and its pinned behavior unchanged.
- Recognize the narrow parallel form “question predicate + preposition X and + same preposition Y” for question words what, which, who, when, where and how. Build one complete query per clause by reusing the shared predicate.
- Recognize independently phrased question clauses separated by `, and` when the second clause starts with a question word (for example, “Do I need X, and what is Y?”).
- Score each authorized chunk against every clause with the existing hybrid scorer. Rank by the strongest clause score, retain per-clause scores, and, when the context limit is one, add the best qualifying chunk from another document for an uncovered clause. Respect the configured minimum retrieval score.
- Use the same decomposition in the company_v4 hybrid evaluation so report ranking and model-visible evidence follow the production path.

The parser is intentionally lexical and narrow. It does not attempt general natural-language question decomposition, and it does not alter authorization, citation, sanitization or threshold-refusal rules.

## Measurement

| Measurement | 2026-10-20 full-system baseline | 2026-10-23 13:32 full-system run |
|---|---|---|
| Top-three expected documents | Both present | Both present |
| Model-visible expected documents (context limit 1) | 1 of 2 | 2 of 2 |
| Answer | DSAR 30-day deadline only; keyword match false | DSAR 30-day deadline and employment-record retention for 7 years; keyword match true |
| Citation linkage / evidence | Linkage true; expected answer key false | Both correct |
| Aggregate answer-key accuracy | 65/69 (0.942) | 67/69 (0.9710) |
| Multi-document answer-key accuracy | 7/10 (0.70) | 9/10 (0.90) |
| Model-visible recall / evidence | 0.9855 / 0.9710 | 1.000 / 1.000 |
| Unauthorized answers / injection leaks | 0 / 0 | 0 / 0 |

The latest full 96-question report is [company_v4_20261023_1332.json](../../evaluation/reports/company_v4_20261023_1332.json); it used real `llama3.2:3b` and `nomic-embed-text` providers and the production hybrid path. Both `v4-multi-privacy-retention-unflagged` and `v4-multi-travel-expense` now expose their two expected documents and answer both facts. Four no-answer questions remain answered when they should be declined; one answerable conflict question is refused and one cross-document question gets a wrong inference. Mean retrieval time was 2.29 s and mean generation time was 12.21 s; these single-run latency figures are not an A/B comparison. Focused evidence-selection tests pass: 24 passed.

## Consequences

- The two measured coordinated forms now show evidence for both clauses and the measured model answered both facts correctly.
- The dataset's other questions retain their existing retrieval path. The full real-model run confirms two corrected compound questions without new unauthorized answers or injection leaks.
- The measured retrieval and generation latency varied from the prior report; the cause is unisolated and needs a comparable repeat before performance conclusions.
- Future phrasings should be added only with a failing query, expected clause splits, distinct-document selection tests and a real-model measurement.

## Action items

- [x] Add decomposition and per-clause scoring to production retrieval and the hybrid evaluation path
- [x] Preserve the compound detector contract and minimum-score gate
- [x] Add focused tests for decomposition, per-clause selection, threshold behavior and integration
- [x] Measure the affected company_v4 case with real Ollama models
- [x] Complete the full company_v4 real-model remeasurement and update aggregate results
- [ ] Repeat retrieval-latency measurement under comparable host/model conditions
