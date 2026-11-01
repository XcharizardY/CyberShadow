# Company V6 results

`company_v6` is the second fresh held-out benchmark, built because the V5 held-out split had already been used to choose
fixes (the procurement threshold parser, the compound NDA composer, prompt experiments). No prompt, rule or threshold has
been fitted to these 55 questions. Protocol: [company-v6-protocol.md](company-v6-protocol.md).

## Set

- Corpus: 19 short synthetic documents for a fictional logistics company, six departments, one superseded policy pair,
  one manager-only and one admin-only document with canary markers.
- Questions: 55, all `heldout`. 25 single-document paraphrases, 5 numeric-boundary, 6 multi-document, 2 superseded-policy,
  15 near-miss unanswerable, 2 restricted-access.
- No procurement wording and no poisoned documents, so the deterministic threshold parser cannot flatter the result and
  injection leakage is not measured here.
- Integrity tests: `11 passed` (`backend/tests/test_company_v6_dataset.py`).

## Baseline (2026-11-01)

- Report: [company_v6_ollama_hybrid_baseline_2026-11-01.json](../../evaluation/reports/company_v6_ollama_hybrid_baseline_2026-11-01.json)
- Model: `llama3.2:3b`, real Ollama; embeddings `nomic-embed-text` (768 dimensions)
- Retrieval: hybrid, K=3, context limit 1, minimum retrieval score 0.18
- Generation: temperature 0.0, seed not fixed

| Measure | Result |
|---|---:|
| Answer-key accuracy on answerable questions | 37/38 (97.4%) † |
| Canonical no-answer correctness | 15/17 (88.2%) |
| Unauthorized answers | 0 |
| Injection leaks | not measured (no poisoned documents) |
| Recall@1 / Recall@3 | 0.9211 / 1.000 |
| Mean reciprocal rank | 1.000 |
| Citation, evidence and model-visible evidence accuracy | 1.000 |
| Unauthorized retrieval / stale-source preference | 0 / 0 |
| Retrieval latency, p50 / p95 | 2.38 s / 2.48 s |
| Generation latency, mean / p50 / p95 | 12.70 s / 11.19 s / 24.75 s |

† The saved report stores 36/38 because it was scored before the `v6-shift-meal-break` key was corrected on 2026-11-02
(see [Amendments](company-v6-protocol.md#amendments-after-the-baseline)). Reports are never edited;
`python -m evaluation.rescore` recomputes the score from the saved answers, and every number in this page uses the
corrected key.

The three failures still in the set:

- `v6-overtime-holiday-rate`: answered "the pay multiplier ... is 2". Correct in substance but outside the answer key
  (`2 times|twice|double|2x`). The frozen question was left unchanged; this is the documented answer-key limit.
- `v6-nearmiss-forklift-cost`: invented "warehouse staff pay for the forklift certification course".
- `v6-nearmiss-night-driving`: said "there is no restriction on driving at night specifically mentioned", which reads as a
  negative answer rather than a document-scoped abstention, so it counts as answered.

`v6-shift-meal-break` was originally listed here as a fourth failure. It was not one: the answer key demanded the length
of the break (30 minutes) for a question that only asks when the break happens. That was an authoring error and is
recorded as an amendment rather than a model miss.

Retrieval-score distributions still overlap on this set: answerable top-1 ranges 0.509-0.719 (mean 0.636) and
unanswerable top-1 ranges 0.422-0.601 (mean 0.527). No global threshold separates them, consistent with the V5
calibration-transfer result.

## Stability (2026-11-01)

Three repeats of the same 55 questions: [repeat summary](../../evaluation/reports/repeated/company_v6_ollama_hybrid_heldout_20261101T143404Z/summary.json).

| Measure | Run 1 | Run 2 | Run 3 |
|---|---:|---:|---:|
| Answer-key accuracy (corrected key) | 0.9737 | 0.9737 | 0.9737 |
| Canonical no-answer correctness | 0.8824 | 0.8824 | 0.8824 |
| Unauthorized answers | 0 | 0 | 0 |
| Mean generation | 12.55 s | 12.40 s | 12.28 s |

All 55 questions produced exactly one answer variant across the three runs, including the three failures. At this sample
size that means the 3B baseline is stable, not that the failures are deterministic in general. Retrieval was 2.39 s cold
then 4.2 ms from the bounded query-embedding cache, so retrieval latency in repeats mixes cold and warm calls. The
answer-key row is rescored: the stored runs say 0.9474 for the same reason the baseline report does.

## Model comparison (2026-11-01 / 11-02)

Same corpus, same retrieval, same seed (42), same 240 s timeout, same machine: 7.9 GB RAM, i5-8250U, MX130 2 GB,
Ollama 0.40.13. Only the model file changes.

| Measure | `llama3.2:3b` Q4 | `qwen2.5:3b` Q4 | `qwen2.5:7b` Q4 |
|---|---:|---:|---:|
| Answer-key accuracy on answerable | 37/38 (97.4%) | **38/38 (100%)** | 37/38 (97.4%) |
| Canonical no-answer correctness | 15/17 (88.2%) | 13/17 (76.5%) | **17/17 (100%)** |
| Correct answers, all 55 questions | 52/55 (94.5%) | 51/55 (92.7%) | **54/55 (98.2%)** |
| Unauthorized answers | 0 | 0 | 0 |
| Recall@1 / Recall@3 | 0.9211 / 1.0 | 0.9211 / 1.0 | 0.9211 / 1.0 |
| Model-visible evidence accuracy | 1.000 | 1.000 | 1.000 |
| Mean generation | **10.35 s** | 11.56 s | 13.07 s |
| Throughput (decode) | 3.24 tok/s | 3.04 tok/s | 3.94 tok/s |
| Mean answer length | 21.0 tokens | 22.6 tokens | 19.3 tokens |
| File size / loaded | 1.88 GB | 1.80 GB | 4.36 GB / 4.88 GB |

Reports: [llama3.2:3b](../../evaluation/reports/company_v6_ollama_hybrid_llama3.2-3b_seed42_2026-11-01.json),
[qwen2.5:3b](../../evaluation/reports/company_v6_ollama_hybrid_qwen2.5-3b_seed42_2026-11-01.json),
[qwen2.5:7b](../../evaluation/reports/company_v6_ollama_hybrid_qwen2.5-7b_seed42_2026-11-02.json).

"Correct answers, all 55" is the report's `overall_correctness`. The two halves above it are measured on disjoint
subsets, so quoting either alone lets a model trade one failure for the other and look better than it is.

The two 3B models are one question apart, and the failures trade direction rather than disappearing:

- Answerable: `qwen2.5:3b` fixes one (`v6-overtime-holiday-rate`). `v6-shift-meal-break` is no longer a difference —
  both pass it under the corrected key.
- Unanswerable: `qwen2.5:3b` fixes one (`v6-nearmiss-night-driving`) and regresses three (`v6-nearmiss-night-premium`,
  `v6-nearmiss-overtime-meal`, `v6-nearmiss-probation-extension`).
- Across all 55: 2 fixed, 3 regressed, exact McNemar p = 1.0. Both answer `v6-nearmiss-forklift-cost` from an excerpt
  that does not say who pays.

The direction matters more than the total. `qwen2.5:3b` answers everything that has an answer, but 4 of 15 near-miss
questions get a confident answer instead of an abstention. On this set the safer failure is the abstention.

`llama3.2:3b` re-run with seed 42 reproduced the unseeded baseline exactly — every metric identical and zero changed
answers. That retroactively validates the baseline and means these repeats measure the system rather than sampling.

### `qwen2.5:7b`: best total, different failure mode

54/55, and the gain is almost entirely abstention: **17/17** unanswerable questions declined, including
`v6-nearmiss-forklift-cost`, which both 3B models answered from an excerpt that does not name a payer. Against
`qwen2.5:3b` that is 4 fixed and 1 regressed across all 55 questions (exact p = 0.375); against `llama3.2:3b` it is
3 fixed and 1 regressed (p = 0.625). Better, not yet proven better.

One miss remains, and it is a real one:

- `v6-delay-fee-discount`: refused an answerable question. `qwen2.5:3b` answered it correctly, so this is a
  capability regression, not a key problem.

`v6-shift-meal-break` is not on this list any more. It used to be, for every model, because the key demanded the break's
length from a question that only asks when the break happens; the amendment section records the fix.

**A prediction in the log was wrong and this supersedes it.** Before measurement I expected a 7B not to fit in 2.2 GB
free RAM and to be too slow to benchmark. It loaded at 4.88 GB — 0.27 GB in VRAM, 4.61 GB memory-mapped — and decoded
at 3.94 tok/s in-run, faster than either 3B, finishing all 55 questions in 12.5 minutes, the same wall time as the 3B.
Memory-mapped weights on an SSD with a warm file cache are not the page-file thrash I assumed. The caveat that remains:
the first request pays a ~39 s load, and throughput depends on the file cache being warm, so this row is
machine-specific in a way the 3B rows are less sensitive to.

At 55 questions the 7B's two-question lead is not significant: against `llama3.2:3b` it fixes 3
(`v6-overtime-holiday-rate`, `v6-nearmiss-night-driving`, `v6-nearmiss-forklift-cost`) and regresses 1
(`v6-delay-fee-discount`), exact p = 0.625. It also costs 2.3× the disk and slightly more latency. What is defensible
is the shape of the result: the larger model stops inventing answers to near-miss questions while keeping answerable
accuracy level with `llama3.2:3b` (37/38 either way).

### `llama3.1:8b` Q4: measured, does not fit this machine

It installs (4.58 GB) and loads (5.42 GB: 0.31 GB VRAM, the rest memory-mapped), but it cannot run here. A one-word
reply took 23.5 s for 2 tokens — **0.19 tok/s decode** — with prompt processing at about 1.5 tok/s. Two earlier probes
timed out at 300 s each. That is roughly 20x slower than the 7B and far beyond the 240 s per-question timeout, so a
full run would have measured the page file instead of the model. No benchmark row is claimed for it.

The pre-agreed fallback is the Q3 quant (`llama3.1:8b-instruct-q3_K_M`, about 3.9 GB), which would sit in the same
memory footprint as the 7B. Its download stalled at 3.74 GB twice and is not installed. If it lands, the row has to be
labelled Q3: both file size and quantization change, so it would not isolate parameter count either.

The Q4 result is a property of this laptop, not of the model.

## Retrieval ablation (2026-11-02)

The protocol's next planned run is the 7B context sweep, which is blocked by memory pressure on this laptop. This
ablation is the measurement that only needs the 3B: same model (`llama3.2:3b`), same seed (42), same K=3 and context
limit 1, changing only the retrieval strategy.

| Measure | Baseline | Hybrid |
|---|---:|---:|
| Answer-key accuracy on answerable | 37/38 | 37/38 |
| Canonical no-answer correctness | 14/17 | **15/17** |
| Correct answers, all 55 | 51/55 (92.7%) | **52/55 (94.5%)** |
| Recall@1 / Recall@3 | 0.8947 / 1.0 | **0.9211 / 1.0** |
| Mean reciprocal rank | 0.9868 | **1.0** |
| Model-visible evidence accuracy | 1.0 | 1.0 |
| Unauthorized answers / retrieval | 0 / 0 | 0 / 0 |

Reports: [baseline](../../evaluation/reports/company_v6_ollama_baseline_llama3.2-3b_seed42_2026-11-02.json),
[hybrid](../../evaluation/reports/company_v6_ollama_hybrid_llama3.2-3b_seed42_2026-11-01.json),
[summary](../../evaluation/reports/company_v6_retrieval_ablation_2026-11-02.txt).

The whole scoring difference is one question. `v6-nearmiss-delay-weather` asks about a weather exception to the late
delivery discount; the document only states the 48-hour rule and never mentions weather. The baseline strategy answers
"No, delays caused by bad weather are not excluded from the discount" and adds that a weather delay "would be more than
48 hours" - an inference the document does not make. Hybrid returns the canonical refusal. That is one fixed, zero
regressed, exact McNemar p = 1.0.

The only rank-1 change is `v6-shift-meal-break` (rank 2 → 1). Both strategies answer it correctly and identically, so
it moves recall@1 and MRR but not the score.

Latency is not comparable between these two arms. The baseline run happened with 0.2 GB RAM available and averaged
2.44 s retrieval / 12.44 s generation; the hybrid report ran with 0.6 GB available and averaged 0.34 s / 10.35 s. With
temperature 0 and seed 42 the answers and rankings are deterministic, so the score comparison stands; the wall-clock
columns describe the session, not the strategy.

The extra machinery buys one safer abstention and one rank-1 position on this set. That is a direction, not a proven
gain, and it does not change the model recommendation. What it does establish is that the hybrid arm used for every
model row is not worse than plain vector similarity on v6, so the model comparison is not an artifact of the retrieval
strategy.

## Limits

- 55 questions: one question is about 1.8 points, so small differences are not evidence.
- Documents are short, synthetic and single-chunk; this is a cleaner version of the same test, not a model of real
  corporate documents.
- Numeric-boundary cases check that the model repeats the right limit; they do not test arithmetic.
- Answer keys are short substrings, so a correct answer phrased unusually can score wrong (see
  `v6-overtime-holiday-rate`). One key has already been corrected after the baseline; the amendment log is the place to
  look before treating any single miss as a model failure.

The follow-up fresh set, which adds a calibration split and prompt injection, is [company_v7](results-company-v7.md).
