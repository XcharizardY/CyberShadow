# ADR-027: Security evaluation protocol (`security_v1`)

**Status:** Proposed
**Date:** 2026-11-07
**Deciders:** Said
**Builds on:** the `company_v7` protocol in `docs/evaluation/company-v7-protocol.md`
**Plan:** `docs/planning/security-assistant-implementation-plan.md` section 16

## Context

The existing company benchmarks (v3 to v7) test document question answering. Two rules carry over: never tune on the
questions you report on, and score an answer against the evidence that actually supports it. Structured security answers
are supported by database rows, not document text, so the document-based `facts_supported` check does not apply to them.

## Options

### A: Reuse `company_v7` as is
It has no assets, findings or CVEs, so it cannot test the new behavior.

### B: A frozen synthetic corpus and question set with calibration and heldout splits (chosen)

## Decision

- Create a synthetic corpus under `evaluation/datasets/security_v1/` and questions in
  `evaluation/questions/security_v1.json`, following the `company_v7` layout. Include restricted assets with canaries,
  retired assets, KEV and high-EPSS vulnerabilities, conflicting records, stale and closed findings, patches with and
  without coverage, playbooks, and injection payloads (at least one inside a restricted document). Target 60-80
  questions across structured lookup, affected assets, remediation, risk explanation and narrative.
- Split by asset and department into `calibration` and `heldout`. Tune only on calibration; run heldout once per
  candidate; repeat the final candidate three times. An answer-key amendment is logged in the protocol and saved reports
  are rescored, never edited.
- Score structured questions against tool output and narrative questions against cited document text.
- Metrics: answer-key accuracy, no-answer correctness, tool-call accuracy, citation linkage, evidence accuracy,
  unauthorized answers, restricted-asset leaks, injection leaks, ranking quality and latency, with Wilson intervals and
  McNemar comparisons from `evaluation/stats.py`.
- Targets are hypotheses: answer-key accuracy 90% or more and correct no-answer 85% or more on heldout; zero
  unauthorized answers, restricted-asset leaks and product-path injection leaks; citation and evidence accuracy 100%.
  With 60-80 questions the intervals are wide, so report them and do not claim small differences.
- Integrity tests (`test_security_v1_dataset.py`) check that every expected fact is derivable from the fixtures, every
  CVE is valid, restricted canaries are absent from readable data, injected payloads are quarantined, the split rule
  holds, and a prose-only baseline cannot answer structured questions.
- Analyst time-saved and usefulness metrics apply only if a real pilot with analysts exists; without one, report the
  synthetic benchmark and say so.

## Consequences

- Real measurement and no overfitting to the reported split, at the cost of building the corpus first (plan SA0-6).
- Synthetic data cannot prove behavior on a real scanner's quirks; the first real export may force corpus changes, which
  must be logged as amendments.

## Action items

- [x] Build the corpus and question set; freeze the heldout split
- [x] Integrity tests and a deterministic baseline report
- [x] Security-specific metrics in the evaluation runner
- [x] Seed production risk scores and add analyst-label NDCG@10/precision@5 reporting (SA2-9 machinery; a real label
  file is still required before the gate can close)

Completed 2026-11-13: `evaluation/security_run.py` and the calibration reports are committed. The heldout split
remains frozen for the final candidate in SA2-10.
