# ADR-009: When the model declines, show the closest passage instead of a bare refusal

**Status:** Accepted (implemented in `backend/app/evidence.py`; both chat endpoints; UI)
**Date:** 2026-10-10
**Deciders:** Said

## Context

After evidence selection, authority and sanitizing, 11 of the 43 answerable `company_v3` questions were still refused by `llama3.2:3b`. In 9 of them the right document was already in the prompt: the question's wording differed from the document's ("doctor's note" vs "medical certificate", "friend visit" vs "visitors must be accompanied"). Prompt rewording had already been shown to make this worse (ADR-008), and retrieval scores cannot separate these from genuinely unanswerable questions (they score *below* some unanswerable ones), so a score gate cannot decide when to override the model.

## Options

### A: Override the refusal with a generated answer
Rejected: risks hallucinated answers on the questions that should be refused (25 unanswerable questions in the set).

### B: Retry the model with a different prompt
Unmeasured, doubles latency on refusals, and prompt changes have been the least predictable lever on this model.

### C: Keep the refusal; add the closest verbatim passage (chosen)
Choose the one or two sentences of the retrieved chunk that share the most content words with the question (stop-words ignored, prefix matching so visit/visitor and approve/approval match) and show them, clearly labelled.

## Decision

Option C. The refusal stays exactly as is and citations stay empty: a passage is not claimed as an answer or as evidence.

Safeguards:
- The text is sanitized first (ADR-008), so poisoned text is never shown; sentences containing a removal marker are skipped.
- Only chunks the caller is already authorized to read are considered, and only when retrieval itself passed the confidence threshold.
- Nothing is shown when no content word is shared (`quantum xylophone zeppelin` yields no passage).
- Chunk text is whitespace-normalised, so a heading fuses with the first sentence (`# Office access policy Visitors must ...`). The selector removes the heading words and keeps the sentence. A first version discarded any fragment starting with `#`, which passed every test on raw documents and failed in the API; tests now also run on real `chunk_text` output.

## Result

On `company_v3`: of the 11 answerable questions the model refused, 9 (82%) now come with a passage containing the expected fact. Of the 21 correctly declined unanswerable/restricted/ambiguous questions, 5 (24%) show a loosely related passage anyway; that is the noise cost, accepted because the label says the passage may not answer the question. Counting passages, 40 of 43 answerable questions give the user the right information (31 answers + 9 passages).

## Consequences

- The 2 misses are the questions where retrieval ranked the wrong document first; the fallback cannot fix a ranking error.
- The passage is chosen by vocabulary overlap only; it cannot reason about meaning. Ties are kept up to two sentences.
- API: `closest_passages` on `/chat`, and a `passages` event on `/chat/stream`, only after a model decline. The UI shows them in a separate "Closest passage" box.

## Action items
- [x] Selector, API fields, UI box, benchmark metrics (`fallback_passage_hit_rate`, `fallback_passage_shown_rate_unanswerable`)
- [ ] Highlight the matched words in the UI
- [ ] Re-measure the noise rate on company_v4
