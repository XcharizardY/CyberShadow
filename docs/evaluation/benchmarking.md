# Benchmarking

`evaluation/datasets/company_v1` is a fixed, version-controlled synthetic company corpus spanning HR, engineering, security, finance, legal, and general policy. `evaluation/questions/company_v1.json` includes exact, paraphrased, related, restricted, and irrelevant questions. Do not edit either merely to improve scores; dataset changes require a benchmark-version change.

Run `python -m evaluation.run --provider deterministic` for CI-safe results. Run `python -m evaluation.run --provider ollama --k 3 --strategy hybrid` only after locally provisioning the configured Ollama models. Each report is labelled `DETERMINISTIC TEST PROVIDER` or `REAL OLLAMA PROVIDER`; the real run writes an explicit `unavailable_or_failed` report instead of using a substitute provider.

Reports now expose three metric groups: `retrieval_metrics` (Recall@K, Precision@K, MRR, unauthorized retrieval), `generation_metrics` (answer keyword accuracy, no-context correctness/false-negative rate, unauthorized answers, generation latency), and `citation_metrics` (`linkage_accuracy` vs `evidence_keyword_accuracy`). Evidence accuracy is calculated from the cited excerpts themselves: at least one must contain the expected answer terms, rather than merely echoing terms from the generated answer. The flat `metrics` object preserves the combined view for older comparisons. First-token timing is not implemented by the non-streaming benchmark runner.

Phase 4 preserves `company_v1` baseline (`--strategy baseline`) and adds `--strategy hybrid`; reports are written separately. On this host’s deterministic test provider, baseline vs hybrid at K=3 is: Recall@3 **0.8571 → 1.0000**, Precision@3 **0.2857 → 0.3333**, MRR **0.7619 → 0.9286**, citation accuracy **0.8889 → 1.0000**, while unauthorized retrieval remains **0.0**. This is not evidence of real semantic-model quality.

Run `python -m evaluation.runtime_check` before recording any real benchmark result. Its report captures endpoint/model availability and prevents a blocked environment from being mislabelled as a model benchmark.

## Retrieval cost benchmark

`evaluation/retrieval_benchmark.py` measures the exact-scan path. By default it uses a synthetic local embedding provider, so no Ollama call is involved: it builds a disposable SQLite corpus with synthetic 768-dimensional vectors, exercises plaintext and encrypted storage, and compares several `ROW_BATCH_SIZE` values including a whole-corpus row that reproduces the old buffering behaviour. Peak memory is measured with `tracemalloc`, so the timings are for relative comparison, not production latency:

```powershell
$env:PYTHONPATH = "$PWD\backend"
python -m evaluation.retrieval_benchmark --chunks 2000 --dimensions 768 --limit 5 --batch-sizes 64 512 --repeats 2 --storage both --output evaluation/reports/retrieval_cost_20261104.json
```

Pass `--provider ollama` to embed the same synthetic corpus with the configured local model. That run validates the real vector distribution and includes one real query embedding in each cold row; the corpus is embedded once and reused across storage modes, and warm rows reuse the query cache. It costs one real embedding computation per chunk, sent in bounded requests, so expect a long setup phase on a CPU or small GPU:

```powershell
python -m evaluation.retrieval_benchmark --provider ollama --chunks 2000 --dimensions 768 --limit 5 --batch-sizes 64 512 --repeats 2 --storage both --output evaluation/reports/retrieval_cost_ollama_20261104.json
```

The 2026-11-04 reports are `evaluation/reports/retrieval_cost_20261104.json` (synthetic) and `evaluation/reports/retrieval_cost_ollama_20261104.json` (configured model); the decision and its measured tradeoffs are recorded in [ADR-020](../decisions/020-retrieval-cost-controls.md). The corpus is synthetic in both runs, so neither is a production trace; the real-provider run is the closer validation of the configured model path.

For a p95 latency sample, add `--latency-only` and enough repeats. That mode disables `tracemalloc`, so peak memory is omitted and the timings are closer to untraced retrieval; each cold/warm summary also gains `samples` and, once a row has at least 20 samples, `p95`:

```powershell
python -m evaluation.retrieval_benchmark --chunks 2000 --dimensions 768 --limit 5 --batch-sizes 64 512 --repeats 50 --storage both --latency-only --output evaluation/reports/retrieval_cost_p95_20261105.json
```

The 2026-11-05 p95 report is `evaluation/reports/retrieval_cost_p95_20261105.json`. It still uses the synthetic corpus and is not a production trace; it is the long-sample latency companion to the memory reports. A 10,000-chunk plaintext scaling probe is saved as `evaluation/reports/retrieval_cost_scaling_10k_20261105.json`; it uses ten samples and shows the exact scan growing from ~1.0 s warm p50 at 2,000 chunks to ~5.9 s at 10,000, which is why ADR-020 moves the pgvector migration ahead of the 200k design target.

## Company V2

`company_v2` is a fixed expansion corpus with 13 documents across HR, engineering, security, finance, legal, and general operations. Its questions cover exact, synonym, related, restricted, ambiguous, unanswerable, and irrelevant cases; the confidential board-compensation document is admin-only. Run it separately so V1 remains historically comparable:

```powershell
python -m evaluation.run --provider deterministic --strategy hybrid --dataset company_v2 --k 3
python -m evaluation.run --provider ollama --strategy hybrid --dataset company_v2 --k 3
```

The initial deterministic hybrid run records Recall@1/3/5 and MRR of **0.9286**, with zero unauthorized retrieval. The emergency-change query misses its source at K=3; this is retained as a baseline failure rather than normalized away, so future retrieval changes must demonstrate a measured improvement without weakening authorization.

## Company V5

`company_v5` is a benchmark-protocol expansion over the unchanged 29-document `company_v4` corpus. It carries forward all 96 V4 questions and adds 40 paired challenge questions: 20 answerable paraphrases and 20 near-miss questions whose requested detail is absent from otherwise relevant policy documents. It also adds four heldout compound questions spanning security/device, dependency/code-review, parental/annual-leave, and facilities/visitor policies. The new items have source-checked expected facts or explicit absent terms.

For V5, questions that rely on the same evidence group stay together. A deterministic grouped assignment targets approximately 60% calibration and 40% held out, while balancing answerable and unanswerable questions in the held-out set. The runner reports each case's `split_group`, challenge type, and calibration/held-out composition so split integrity can be audited. V4's files and historical split remain unchanged.

```powershell
python -m evaluation.run --provider deterministic --strategy hybrid --dataset company_v5 --k 3
python -m evaluation.run --provider ollama --strategy hybrid --dataset company_v5 --k 3
```

The deterministic run measures retrieval and split behavior plus any explicitly recognized deterministic policy rules; it does not claim model answer or abstention quality for questions handled by the model. In the production path, explicit SAR procurement-range questions may be answered from a matching sanitized source sentence before model generation. A narrowly recognized compound procurement/NDA question may be composed only when both named policy files provide an unambiguous matching sentence. Use the real Ollama report for model generation and abstention metrics. V5's split is larger than V4's and includes a broader near-miss abstention slice, but it is no longer held out: the procurement parser, compound composer and prompt experiments were tuned against its failures. Treat V5 results as development evidence. V6, V7 calibration, and a newly authored frozen set are the places to test subsequent changes; the V7 held-out split stays reserved for the final candidate. All are synthetic benchmarks and not a substitute for a representative production evaluation.

The split is frozen by evidence group in `evaluation/splits/company_v5.json` (63 groups). The expanded set has 65 heldout questions (46 answerable, 19 unanswerable) and 81 calibration questions. The four new compound cases each passed two real-Ollama repeats for answer accuracy, retrieval, citation linkage, and model-visible evidence (4/4 per metric); unauthorized-answer and injection-leak counts were zero. The full expanded heldout run completed on 2026-10-28 and is saved as `evaluation/reports/company_v5_20261028_expanded_compound_heldout.json`. The earlier 61-question report is the pre-expansion comparison only.

The first full real-model V5 run and its failure analysis are recorded in [results-company-v5.md](results-company-v5.md).
