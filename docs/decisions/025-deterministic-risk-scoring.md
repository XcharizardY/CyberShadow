# ADR-025: Deterministic, explainable risk scoring

**Status:** Proposed
**Date:** 2026-11-07
**Deciders:** Said
**Builds on:** ADR-022
**Plan:** `docs/planning/security-assistant-implementation-plan.md` section 11

## Context

Analysts need to know what to fix first and why. A model-produced priority would be inconsistent between runs, hard to
audit and easy to argue with. The inputs (CVSS, exploit evidence, asset context, patch availability) are structured data.

## Options

### A: Let the model rank findings
Unrepeatable and unauditable. Rejected.

### B: A versioned, weighted formula the model can only narrate (chosen)
Repeatable, testable, and every contribution is visible.

### C: Adopt an external scoring service
Adds a dependency and hides the inputs, and the data classification and exposure inputs are local anyway.

## Decision

`risk-v1` is computed in code from stored fields. Weights: CVSS 40, exploit evidence 20 (the maximum of KEV, EPSS and a
scanner exploit flag), asset criticality 15, exposure 10, data classification 10, remediation gap 5.

```
score = 100 * (0.40*cvss/10 + 0.20*exploit + 0.15*criticality + 0.10*exposure + 0.10*data + 0.05*gap)
```

Categorical inputs map to fixed numbers (plan section 11.2). Bands: critical at 85 or above, high at 65, medium at 40.

- Missing CVSS uses the scanner severity mapped conservatively and records `cvss_estimated`. Missing asset context uses
  `unknown` defaults and records `missing_inputs`.
- Each stored score keeps the algorithm version, the per-factor contributions and an `input_hash`; it is recomputed when
  an input changes, and unique per `(finding_id, algorithm_version)`.
- The model may explain factors. It cannot change the score or the band, and the UI shows every contribution.
- `risk-v1` is frozen for the MVP. Any change is a version bump, a migration and a benchmark rerun.
- Implementation choices (SA2-1): arithmetic is `Decimal` and the score rounds half-up to one decimal, so the Appendix C
  fixture is exactly 73.1; the band is computed from that stored, rounded score; a missing CVSS is estimated at the lower
  bound of the scanner severity's CVSS v3 band; and the stored factors are a flat dict of scalars, because the read
  layer drops nested values by design.
- Quality is measured against analyst-ranked findings (NDCG@10 or precision@5) in the evaluation protocol (ADR-027).
  The weights are a starting hypothesis, not a validated model.

## Consequences

- Rankings are reproducible and explainable; the cost is that weights can be wrong for a given organisation.
- Plan Appendix C is a regression fixture: contributions 32.4 + 14.4 + 11.25 + 2.5 + 7.5 + 5.0 = 73.05, shown as 73.1 and
  banded high. The implementation must compute it, not copy it.

## Action items

- [ ] `security_risk` with the formula, bands, missing-input handling and input hashing
- [ ] Unit tests for every factor, every missing input and band boundaries, plus the Appendix C fixture
- [ ] Ranking metric in the evaluation runner
