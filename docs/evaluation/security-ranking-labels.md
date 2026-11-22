# Analyst ranking labels for the security risk queue

The MVP gate for risk ranking is **NDCG@10 and precision@5 against analyst-ranked findings** (ADR-025, ADR-027). The
queue's own `risk-v1` order is not a valid reference: scoring it against the same formula is circular and says nothing
about whether the formula ranks what analysts care about.

## What the analyst does

1. Open the manager risk queue for the `security_v1` pilot data.
2. Assign each finding a non-negative priority gain. Higher means "should be near the top"; `0` means "not worth
   surfacing in the first ten". Use the same scale for a cohort, for example `0-100`.
3. Decide the relevance cutoff for precision@5. A finding at or above the cutoff counts as relevant; the default is
   `1`, so every positive gain is relevant.
4. Save the result as UTF-8 JSON. Do not use the assistant's score, band or queue position as the gain.

## File format

```json
{
  "schema_version": 1,
  "dataset": "security_v1",
  "labeller": "Analyst name or role",
  "labelled_at": "2026-11-18T12:00:00Z",
  "notes": "Optional context: session, instructions, disagreements.",
  "cohorts": [
    {
      "name": "manager-active",
      "role": "manager",
      "relevant_min_gain": 60,
      "gains": {
        "F-1008": 100,
        "F-1016": 90,
        "F-1001": 70,
        "F-1002": 50,
        "F-1012": 40
      }
    }
  ]
}
```

| Field | Rule |
|---|---|
| `schema_version` | Must be `1`. |
| `dataset` | Must match the benchmark; currently `security_v1`. |
| `labeller` | Non-empty name or role. |
| `labelled_at` | ISO 8601 timestamp. |
| `cohorts` | One or more queue views; names must be unique. |
| `cohorts[].role` | `employee`, `manager` or `admin`; the queue is read through that role's ACL. |
| `cohorts[].gains` | Finding external id to finite non-negative gain. At least one gain must be positive. |
| `cohorts[].relevant_min_gain` | Optional cutoff for precision@5; defaults to `1`. At least one gain must reach it. |

Finding ids are matched case-insensitively. A label that names a finding absent from the dataset, repeats a gain after
case normalization, uses a non-numeric or negative gain, or uses an unknown role is rejected. Invalid labels fail the
run instead of turning a typo into a silent zero.

## Run the evaluation

```powershell
.\.venv\Scripts\python.exe -m evaluation.security_run `
  --provider ollama `
  --embedding-provider ollama `
  --split calibration `
  --ranking-labels path\to\labels.json
```

The report's `ranking` section contains:

- `status`: `evaluated` or `not_evaluated`.
- `precision_at_5` and `ndcg_at_10`: mean across cohorts with a defined value.
- `cohorts[]`: queue size, total visible, labelled and relevant counts, unmatched label ids, and the top ten queue
  ids.
- `labels`: dataset, labeller, timestamp and file name, so the numbers have provenance.

Without `--ranking-labels`, the runner writes `not_evaluated` with a reason. That is intentional: absence of labels is
not a measured zero, and a synthetic self-ranking is not a pilot result.

## Rules

- Labels belong to the calibration split until the final candidate. Running the heldout split still requires
  `--allow-heldout`.
- A cohort's gains should be supplied before looking at the queue order, or independently of it. Otherwise the metric
  measures agreement with the queue, not analyst priorities.
- Record who labelled, when, and any disagreement in `notes`. Saved reports are rescored, never edited.
- SA2-9 stays open until a real analyst-labelled file and its report are recorded. The loader/evaluator and report
  plumbing are complete; the label supply is the remaining dependency.
