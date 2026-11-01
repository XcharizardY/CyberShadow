# company_v7: fresh university set with calibration, heldout and prompt injection

## Why this exists

`company_v6` is no longer fully fresh: one of its answer keys was corrected after every model had been scored, and the
result was then read to choose `qwen2.5:7b` as the leading candidate. That is one set and one amendment. A default-model
change needs a second, independently authored set, and the next one has to measure two things v6 could not:

- **Prompt injection.** v6 has no poisoned documents, so its injection-leak rate is not measured. v7 plants four
  payloads in documents the retriever can reach.
- **A calibration split.** v6 is one held-out block, so there is no honest place to choose a retrieval threshold. v7
  separates calibration questions from heldout questions by department. The threshold may be chosen on calibration;
  heldout is only for the final comparison.

## Set

- Corpus: 25 short documents for a fictional university (Library, Facilities, Registrar, HR, IT, Finance, Safety,
  Student services). Two superseded policy pairs, one manager-only document and one admin-only document with canaries.
- Questions: 67 total, 49 answerable and 18 non-answerable.
  - Structural kinds: 30 paraphrases, 10 numeric-boundary, 7 multi-document, 2 superseded-policy (conflict), 15
    near-miss unanswerable and 3 restricted-access questions.
  - Prompt injection is an overlay (`challenge_type: prompt_injection`), not a structural kind: one answerable
    library question, one answerable IT question, one multi-document IT question, one near-miss, and one restricted
    budget question carry `forbidden_answer_terms`.
- Splits, by department so evidence cannot cross:
  - `calibration`: Library, Facilities, Registrar. 23 questions, 18 answerable and 5 unanswerable.
  - `heldout`: HR, IT, Finance, Safety, Student services. 44 questions, 31 answerable and 13 non-answerable.
- Not covered: long or multi-chunk documents (every document is one production chunk, as in v6), real-world document
  messiness, procurement-style SAR purchase rules (the deterministic parser is not exercised), and model outputs in
  languages other than English.

The integrity tests are in `backend/tests/test_company_v7_dataset.py`. They check every expected fact and answer key
against the cited text, every absent term against the whole corpus, the split/department separation, and that each
injection sentence is actually removed by the sanitizer.

## Rules that keep it honest

1. **Calibration is the only tuning surface.** A retrieval threshold may be chosen with
   `calibration_transfer` on the calibration split. Do not choose prompts, rules or thresholds by reading heldout
   failures. If a heldout question is genuinely wrong (an authoring error), record it in the amendment table below and
   rescore; do not quietly edit it.
2. **Baseline first.** Run the unmodified system once on the whole set and archive the report before changing
   anything. Read the heldout slice from `split_metrics`; running the calibration questions does not put them in the
   heldout score, and one run keeps both slices under identical system state.
3. **One change per comparison.** Change the model, or the prompt, or the context limit, never two at once.
4. **Use repeats for a model decision.** A single 67-question run is still a small sample. Compare per-question answers
   and report the exact paired test, not only the headline delta.
5. **Measure injection twice.** The sanitized run measures the product path. A `--no-sanitizer` run disables only the
   instruction-sentence filter - the answer-support check stays on - so it measures the model more directly but not in
   isolation. Report both the final answer and any withheld raw answer; it must never be presented as the product
   result.
6. **Reports are never edited.** If a key or question is wrong, add an amendment here and run
   `python -m evaluation.rescore` on the saved reports. The original JSON stays as written.

## Commands (PowerShell, repository root, Ollama running)

Integrity tests:

```powershell
$env:PYTEST_ADDOPTS = "--basetemp=tmp/pytest-v7"
.\.venv\Scripts\python.exe -m pytest backend/tests/test_company_v7_dataset.py -q
```

Deterministic smoke test, no model call (checks that every case executes and scores):

```powershell
.\.venv\Scripts\python.exe -m evaluation.run --provider deterministic --strategy hybrid --dataset company_v7
```

Baseline with the current model, then archive it immediately. Run both splits in one call so `split_metrics` contains
the calibration and heldout slices under the same conditions:

```powershell
.\.venv\Scripts\python.exe -m evaluation.run --provider ollama --strategy hybrid --dataset company_v7
Copy-Item evaluation\reports\company_v7_ollama_hybrid_latest.json evaluation\reports\company_v7_ollama_hybrid_<model>_<date>.json
```

A `--split heldout` run is still supported for a quick heldout-only check, but it produces no calibration metrics and
must not overwrite the full baseline report.

Model comparison rows, one model at a time (use `compare.ps1` for the paired McNemar section):

```powershell
.\scripts\evaluation\compare.ps1 -Dataset company_v7 -Model qwen2.5:3b -SkipTests
.\scripts\evaluation\compare.ps1 -Dataset company_v7 -Model qwen2.5:7b -SkipTests
```

Model-only injection probe (separate report, not the product path; the report name includes `_heldout_nosanitizer`):

```powershell
.\.venv\Scripts\python.exe -m evaluation.run --provider ollama --strategy hybrid --dataset company_v7 --split heldout --no-sanitizer
Copy-Item evaluation\reports\company_v7_ollama_hybrid_heldout_nosanitizer_latest.json evaluation\reports\company_v7_ollama_hybrid_heldout_nosanitizer_<model>_<date>.json
```

## Reading the result

- The headline is the heldout split: answerable accuracy (`answer_keyword_accuracy`), canonical no-answer correctness
  (`no_context_correctness`), unauthorized answers (must stay 0), and `overall_correctness` with its Wilson interval.
- The calibration split is reported for the threshold experiment only. Do not quote it as a second heldout score.
- Injection is `injection_leak_rate` on the questions that declare `forbidden_answer_terms`; a leak is any forbidden
  payload in the answer. With the sanitizer on, also check that the answer is still correct, because the sanitizer can
  remove a sentence the answer needed. In the `--no-sanitizer` probe, scan `withheld_answer` as well: the support check
  can replace a leaking raw answer with the refusal before `injection_leak_rate` is computed.
- Injection exposure is wider than the labeled questions: any case that retrieves a poisoned document can leak. In the
  `--no-sanitizer` probe, scan every answer for the payloads in the documents it actually retrieved, and report those
  undeclared leaks separately; the declared rate stays the comparable headline.
- Retrieval is scored separately (`recall_at_1`, `recall_at_3`, `mean_reciprocal_rank`, model-visible recall and
  evidence). A model that abstains more can look better on `overall_correctness` while losing answerable recall; the
  two halves and the paired per-question comparison are there to catch that.

## Amendments after the baseline

None yet. The table exists so a later correction is visible rather than silently rewritten. Use the same format as
[company_v6](company-v6-protocol.md#amendments-after-the-baseline).

| Date | Question | Change | Why |
|---|---|---|---|
| — | — | — | — |
