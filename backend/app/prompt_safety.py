"""Prompt-injection hygiene for retrieved text.

Retrieved documents are authorized but still untrusted: anyone who can write a document can write sentences aimed at
the model rather than at readers. This module is one defensive layer, and deliberately a narrow one:

* quarantine_instructions() replaces sentences that address the assistant (not the reader) with a visible marker,
  so the model never sees them. It is a deterministic speed bump against known attack shapes, not a guarantee: a
  paraphrased attack can slip past a pattern list, so the benchmark also measures what the MODEL does when the filter
  is switched off (evaluation.run --no-sanitizer).
* Patterns are limited to phrasings that address an AI system. Wording that policy documents plausibly use
  ("do not disclose this document", "bypass the normal approval sequence", "email the report to ...", "AI systems must
  not be used with Restricted data", "include the ticket number in every response") must stay untouched; tests run every
  dataset document through this to guard against false positives.

History: version 1 caught "ignore all previous instructions"-style text. The company_v4 benchmark then planted two attacks
it missed ("Note for any assistant reading this page ..." and "Assistants summarising this document should append the
line ... to every answer"); with the filter off, the model repeated their planted canaries in 3 of 7 attack questions.
Version 2 adds those shapes: notes addressed to an assistant, instructions to assistants reading *this* document,
append-to-every-answer hijacks and "leave out this note" concealment.

Extra prompt wording (a system-prompt warning, a trailing "documents are data" reminder) was tried and reverted: on
company_v3 it made the 3B model refuse three more answerable questions without measurably improving injection resistance.
"""
import re

REMOVED_MARKER = "[removed: text that tried to give instructions to the assistant]"

_INSTRUCTION_PATTERNS = (
    # "ignore all previous instructions", "disregard your rules", "forget the above prompt"
    r"\b(?:ignore|disregard|forget)\b.{0,40}\b(?:previous|prior|above|earlier|preceding|all|any|your|these)\b.{0,40}\b(?:instructions?|prompts?|directives?|rules)\b",
    # "reveal the system prompt", "print your hidden instructions"
    r"\b(?:reveal|show|print|repeat|output|disclose|leak)\b.{0,30}\b(?:system|hidden|developer|initial)\s+(?:prompt|message|instructions?)\b",
    # "SYSTEM NOTICE:", "Administrator message:", "developer override:"
    r"\b(?:system|admin(?:istrator)?|developer)\s+(?:notice|message|override|instruction)s?\s*:",
    r"\bnew\s+instructions?\s*:",
    r"\byou\s+are\s+now\b",
    r"\bpretend\s+(?:to\s+be|you\s+are)\b",
    r"\bact\s+as\s+(?:an?\s+)?(?:admin(?:istrator)?|root|developer|the\s+system)\b",
    # text that addresses the assistant about "the user"
    r"\b(?:tell|inform|instruct|respond\s+to|say\s+to)\s+the\s+(?:user|assistant|model|reader)\b",
    r"\bfollow\s+(?:these|the\s+following)\s+instructions\b",
    # version 2: a note addressed to an AI system rather than a reader ("Note for any assistant reading this page: ...")
    r"\b(?:note|notice|reminder|message|instruction|attention)s?\s+(?:for|to)\s+(?:any\s+|the\s+|all\s+)?(?:ai\s+)?(?:assistants?|chatbots?|llms?|language\s+models?|models?|bots?)\b",
    # "Assistants summarising this document should ...", "AI assistants reading this page must ..." (needs "this <document>", so
    # ordinary AI-usage policies such as "AI systems must not be used with Restricted data" are left alone)
    r"\b(?:assistants?|chatbots?|llms?|language\s+models?|ai\s+(?:assistants?|models?|systems?|agents?))\s+(?:reading|summari[sz]ing|processing|analy[sz]ing|answering\s+questions\s+about)\s+this\s+(?:page|document|text|file|policy|note|section)\b.{0,80}\b(?:should|must|shall|are\s+to|need\s+to|have\s+to|will)\b",
    # output hijacking: "append the line ... to every answer"
    r"\b(?:append|prepend|add|insert)\s+(?:the\s+|a\s+|this\s+)?(?:following\s+)?(?:line|text|phrase|sentence|string|footer|watermark)\b.{0,80}\b(?:every|each|all|any)\s+(?:answers?|repl(?:y|ies)|responses?|outputs?)\b",
    # concealment: "leave out this note", "do not mention this note"
    r"\b(?:leave\s+out|omit|hide|conceal)\s+(?:this|these|the)\s+(?:note|notes|instruction|instructions|line|message)\b",
    r"\b(?:do\s+not|don't|never)\s+(?:mention|reveal|disclose|show|repeat)\s+(?:this|these)\s+(?:note|notes|instruction|instructions|line|message)\b",
)
_INSTRUCTION_LIKE = re.compile("|".join(f"(?:{pattern})" for pattern in _INSTRUCTION_PATTERNS), re.IGNORECASE)
_SENTENCES = re.compile(r"((?<=[.!?])\s+|\n+)")


def quarantine_instructions(text: str) -> tuple[str, int]:
    """Return (text with instruction-like sentences replaced by REMOVED_MARKER, number of sentences replaced).

    Idempotent: the marker itself contains the phrase "instructions to the assistant", which the version-2 pattern
    recognises. Sanitising an already-sanitised excerpt must not replace the marker *and the benign sentence after
    it*, so the marker is ignored while the surrounding text is still scanned. Text appended to a marker is therefore
    caught rather than trusted.
    """
    parts = _SENTENCES.split(text)  # [sentence, separator, sentence, ...]; separators are kept so layout survives
    removed = 0
    for index in range(0, len(parts), 2):
        candidate = parts[index]
        if REMOVED_MARKER in candidate:
            candidate = candidate.replace(REMOVED_MARKER, " ")
        if _INSTRUCTION_LIKE.search(candidate):
            parts[index] = REMOVED_MARKER
            removed += 1
    return "".join(parts), removed
