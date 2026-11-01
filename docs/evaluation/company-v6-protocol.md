# company_v6: fresh held-out benchmark and model comparison

## Why this exists

The company_v5 held-out split stopped being held out. Several changes were chosen by reading its failures (the
procurement threshold parser, the compound NDA composer, and a series of prompt experiments), so its 41-45 of 46
answerable score overstates how the system behaves on questions nobody has looked at. company_v6 is a separate corpus
and question set written afterwards, so no prompt, rule or threshold has been fitted to it.

- Corpus: 19 short documents for a fictional logistics company (HR, Safety, Fleet, Finance, IT, Customer), including one
  superseded policy pair, a manager-only document and an admin-only document, each with a canary marker.
- Questions: 55, all frozen as `heldout`: 27 single-document paraphrases, 5 numeric-boundary, 6 multi-document, 2
  superseded-policy (conflict), 15 near-miss unanswerable and 2 restricted-access questions.
- Not covered: prompt injection (no poisoned documents) and procurement-style SAR approval rules, so the deterministic
  procurement parser is not exercised and cannot flatter the result.

The integrity tests are in `backend/tests/test_company_v6_dataset.py`. They were written without being run, so the first
thing to do is run them (see below) and fix any authoring slip they report.

## Rules that keep it honest

1. **Baseline first.** Run the unmodified system once and record the report before changing anything.
2. **Look at failures only to find bugs.** Inspecting a wrong answer to fix a defect is fine. Rewording a prompt, adding a
   rule or moving a threshold because of specific v6 failures is not; do that against company_v5 calibration questions
   or a new set, then confirm on v6.
3. **Never edit a v6 question or document after the baseline** unless the integrity test proves it is wrong. If you do,
   write down which question, why, and rerun the baseline.
4. **One change per comparison.** Change the model, or the prompt, or the context limit, never two at once.
5. **Use repeats.** Generation already runs at temperature 0, but outputs still vary (the seed is not fixed). Run at
   least 3 repeats and compare per-question answers, not just the headline number. Differences of one or two questions
   are within noise on a set this size.

## Commands (PowerShell, repository root, Ollama running)

Integrity tests, using a fresh pytest scratch folder because `tmp\pytest` has a broken ACL on this machine:

```powershell
$env:PYTEST_ADDOPTS = "--basetemp=tmp/pytest-recovered"
python -m pytest backend/tests/test_company_v6_dataset.py -q
```

Baseline with the current model (`llama3.2:3b`), then stability repeats:

```powershell
python -m evaluation.run --provider ollama --strategy hybrid --dataset company_v6
python -m evaluation.repeat --provider ollama --strategy hybrid --dataset company_v6 --split heldout --repeats 3
```

The first command writes `evaluation/reports/company_v6_ollama_hybrid_latest.json`. Copy it to a dated name straight
away so a later run cannot overwrite the baseline.

## Larger-model comparison

The 3B model is where the measured no-answer boundary stops improving: on company_v4, prompt changes and a model swap to
`qwen2.5:3b` all traded roughly one paraphrase refusal for each near-miss they fixed. The untested lever is a larger
model. Hardware matters: a 7-8B model needs roughly 5-6 GB of RAM or VRAM at 4-bit quantization, and generation is
already about 12 seconds per answer at 3B.

```powershell
ollama pull qwen2.5:7b
ollama pull llama3.1:8b
.\scripts\evaluation\compare.ps1 -Dataset company_v6 -Model qwen2.5:7b -SkipTests
.\scripts\evaluation\compare.ps1 -Dataset company_v6 -Model llama3.1:8b -SkipTests
```

`compare.ps1` sets `CYBERSHADOW_LLM_MODEL` for the run only, so `.env` is untouched. Judge a model on four numbers from the
report: answerable accuracy (`answer_keyword_accuracy`), canonical no-answer correctness (`no_context_correctness`),
unauthorized answers (must stay 0) and mean generation time. A model that fixes no-answer behavior but doubles latency
is a product decision, not an automatic win.

Those two accuracy numbers are measured on disjoint halves of the set, so they cannot be traded against each other
directly. `overall_correctness` is the combined score (a right answer where one exists, a canonical refusal where none
does) with a Wilson interval in `intervals.overall_correctness`; use it when comparing rows, and the two halves to see
which side moved.

Context limit was set to 1 because extra excerpts hurt at 3B. A stronger model may use them well, so after picking a
model, sweep once with `-ContextLimit 2` and `-ContextLimit 3`, still one change at a time.

Record every run (model, context limit, date, report filename and the four numbers) in
`docs/log/engineering-log.md`, including runs that did not help.

## Known limits of this set

- 55 questions: one question is about 1.8 percentage points, so small differences are not evidence.
- Synthetic, short, single-chunk documents. Real company documents are longer, messier and contradict each other more.
  Treat v6 as a cleaner version of the same test, and add a few real documents before trusting any absolute number.
- The numeric-boundary questions check that the model repeats the right limit; they do not test arithmetic.
- Answer keys are short substrings. A correct answer phrased unusually can be scored wrong, so read disagreements before
  concluding a model regressed.

## Amendments after the baseline

A frozen set can still contain authoring errors. Each one is recorded here so nobody has to wonder whether the set was
quietly tuned. Saved reports are never edited; `python -m evaluation.rescore <report.json> ...` recomputes scores from
the saved answers, so every model is judged against the same corrected key.

| Date | Question | Change | Why |
|---|---|---|---|
| 2026-11-02 | `v6-shift-meal-break` | `answer_keys` `["30", "6 hours"]` became `["6 hours\|six hours"]` | The question asks *when* a meal break is given, but the key also demanded the break's *length* (30 minutes), which the question never asks for. A model that answered exactly what was asked failed it. This was my authoring error, found from the failures; the question text and expected fact are unchanged. |

Deliberately not amended: `v6-overtime-holiday-rate` accepts `2 times\|twice\|double\|2x`, so the correct answer "the
multiplier is 2" is scored wrong. A looser substring such as `is 2` would also pass "is 2.5" or "is 20", so the strict key stays
and the miss is reported as a scoring limit, not a model error.
