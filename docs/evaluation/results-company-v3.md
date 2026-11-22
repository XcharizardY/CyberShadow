# Results: company_v3 progression (October 2026)

Dataset `company_v3` (22 documents, 43 answerable + 25 unanswerable/restricted/ambiguous/irrelevant questions), real Ollama provider, `llama3.2:3b` + `nomic-embed-text`, hybrid retrieval, context limit 1 unless stated. One run per row; with 43 answerable questions, treat 1-2 question differences as noise.

## Progression

| Step | Correct answers (of 43) | Accuracy | False refusals | Injection leak | Notes |
|---|---|---|---|---|---|
| Start (corrected scoring) | 24 | 0.56 | 10 | 0.33 | Model-visible evidence 0.74; conflict 0/4; multi-document 0/5 |
| + sanitizer | 24 | 0.56 | 10 | **0.0** | A prompt-wording alternative gave 22 correct and 12 refusals; reverted (ADR-008) |
| + document lifecycle | 28 | 0.65 | 10 | 0.0 | Conflict 0 -> 3 of 4; `stale_source_preferred_rate` 0.75 -> 0 (ADR-007) |
| + compound-question evidence selection | **31** | **0.72** | 11 | 0.0 | Multi-document 0 -> 3 of 5 (ADR-006) |
| + closest-passage fallback | 31 | 0.72 | 11 | 0.0 | 9 of the 11 refused questions now show the answering sentence (ADR-009) |

Unauthorized retrieval and unauthorized answers were 0 in every run.

Counting the closest passage, 40 of 43 answerable questions give the user the right information (31 answers + 9 passages). The 3 that do not: two where retrieval ranked a different document first (`team-lunch`, `core-days`) and one answer missing a required word (`emergency-fix`).

## Experiments that did not ship

| Experiment | Outcome |
|---|---|
| Context limit 2 or 3 for every question | Overall accuracy fell from 0.65 to 0.35-0.37 (ADR-006) |
| System-prompt hardening + trailing reminder | Blocked the leak but cost 2 correct answers (ADR-008) |
| Embedding task prefixes | Slightly worse overall (ADR-010) |

## Measurement fixes made along the way

- Evidence and citation metrics were computed over all top-K chunks, while the model saw one. Model-visible variants were added; the original "1.0" figures overstated what the model received.
- A refusal could be scored as a correct answer when an answer key overlapped the refusal wording (`not|never` vs "does **not** contain"). Scorers now reject refusals outright.
- The benchmark reimplements retrieval, so every production rule (lifecycle, evidence selection) had to be mirrored and then pinned with a test. A known limitation: it embeds whole documents rather than production chunks.

## Reproducing

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\evaluation\compare.ps1             # tests + benchmark + before/after table
powershell -ExecutionPolicy Bypass -File .\scripts\evaluation\compare.ps1 -TaskPrefixes
powershell -ExecutionPolicy Bypass -File .\scripts\evaluation\compare.ps1 -Model <ollama-model>
```

Reports are written to `evaluation\reports\`; `last_comparison.txt` holds the latest table.

## Known weaknesses

- Ten answerable questions are still refused by the 3B model even with the right chunk visible (wording differs from the document). Passages mitigate this; a larger model is the real fix.
- `team-lunch` and `core-days`: the right document ranks third.
- The only injection attack in the set is blatant; pattern-evading attacks are not yet measured.
