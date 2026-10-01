"""Evidence selection: which retrieved chunks the model actually sees (and therefore may cite).

Measured on company_v3 with llama3.2:3b (context limit 1 / 2 / 3):

    ordinary single-source questions   accuracy 1.0 / 0.5 / 0.5 (exact), 0.625 / 0.125 / 0.125 (paraphrase)
    multi-document questions           accuracy 0.0 / 0.6 / 0.6

The small model over-refuses when given several excerpts, but a question that needs two sources cannot be answered from
one. So the default is the smallest sufficient context: one chunk, widened to a second source only when the question is
compound ("X, and Y?") and the second source is nearly as relevant as the first.

Also here: closest_passage(), the deterministic fallback for when the model declines even though retrieval found a
likely source. It never claims an answer; it returns the verbatim sentence(s) of an already-authorized, already-sanitized
chunk that share the most vocabulary with the question, so a user sees the closest text instead of a bare refusal.

Written against duck-typed items (document_id, score) so it has no dependency on rag.py.
"""
import re
from typing import Sequence, TypeVar

from .prompt_safety import REMOVED_MARKER, quarantine_instructions

T = TypeVar("T")

# ", and what ...", "plus", "as well as", two question marks, or parallel coordination such as "vacation days and sick days".
# A heuristic, not a parser: it can over-trigger (e.g. "Can I work from home, and how often?"), which only costs one extra
# near-relevant chunk because the score gate below still has to pass.
_COMPOUND_QUESTION = re.compile(
    r",\s*(?:and|plus)\s+\w+|\bplus\b|\bas well as\b|\?[^?]*\?|\b(\w{3,})\s+and\s+(?:\w+\s+){0,3}\1\b"
    r"|\band\s+(?:the|a|an|what|when|who|how|which|whether|where)\b",  # 'review time and the NDA validity period': a second noun phrase or clause
    re.IGNORECASE,
)
COMPOUND_MIN_SCORE_RATIO = 0.75  # the second source must score at least this fraction of the best one (v4: a needed second source scored 0.796, just under the old 0.80)

# A narrow split for parallel phrases governed by the same preposition, such as
# "What deadlines apply to X and to Y?" The shared question predicate is copied to
# each clause; broader conjunction parsing remains with the existing detector.
_SHARED_PREPOSITION = re.compile(
    r"^(?P<prefix>(?:what|which|who|when|where|how)\b.+?\b(?P<prep>to|for|in|on|under|from|about)\s+)"
    r"(?P<first>[^?!]+?)\s+and\s+(?P=prep)\s+(?P<second>[^?!]+?)\s*[?!.,;:]*$",
    re.IGNORECASE,
)

# Separate independently phrased question clauses in forms such as
# "Do I need X, and what is Y?" Each clause can then retrieve its own source.
_COORDINATED_QUESTION_CLAUSES = re.compile(
    r"^(?P<first>.+?)\s*,\s*and\s+(?P<second>(?:what|which|who|when|where|how)\b.+?)\s*[?!.,;:]*$",
    re.IGNORECASE,
)


def decompose_question(question: str) -> tuple[str, ...]:
    """Return clause queries for supported coordinated forms, else empty.

    This intentionally stays narrower than ``is_compound_question``: it catches a
    documented missed phrasing without changing the compound-detector contract.
    """
    match = _SHARED_PREPOSITION.fullmatch(question.strip())
    if match:
        prefix = match.group("prefix").strip()
        first, second = match.group("first").strip(), match.group("second").strip()
        if first and second:
            return (f"{prefix} {first}", f"{prefix} {second}")

    match = _COORDINATED_QUESTION_CLAUSES.fullmatch(question.strip())
    if match:
        first, second = match.group("first").strip(), match.group("second").strip()
        if first and second:
            return (first, second)
    return ()


def is_compound_question(question: str) -> bool:
    return bool(_COMPOUND_QUESTION.search(question))


# When the two best documents are nearly tied, the ranking cannot tell which one answers the question. company_v4 (llama3.2:3b, limit 1):
# all three wrong answers were questions whose right document ranked second by under 0.01, and the model only saw the first.
CLOSE_CALL_MARGIN = 0.02


def select_evidence(
    retrieved: Sequence[T],
    limit: int,
    question: str | None = None,
    *,
    minimum_score: float | None = None,
) -> list[T]:
    """First `limit` chunks, widened to the best chunk from a second document for compound questions or a near-tie.

    `retrieved` must be ranked best-first. Only ever widens a one-chunk window; an explicit larger limit is respected.
    The second document is added when the question is compound and it scores within COMPOUND_MIN_SCORE_RATIO of the best, or when it
    scores within CLOSE_CALL_MARGIN of the best (a near-tie). Without a question nothing is widened.
    """
    window = list(retrieved[:limit])
    if question is None or limit >= 2 or len(retrieved) < 2:
        return window

    parts = decompose_question(question)
    if parts:
        part_scores = [getattr(item, "part_scores", ()) for item in retrieved]
        if all(len(scores) == len(parts) for scores in part_scores):
            best = retrieved[0]
            selected = [best]
            covered = {
                index
                for index in range(len(parts))
                if best.part_scores[index] >= max(scores[index] for scores in part_scores)
            }
            for index in range(len(parts)):
                if index in covered:
                    continue
                candidate = max(
                    retrieved,
                    key=lambda item: (item.part_scores[index], -item.document_id, -item.ordinal, -item.chunk_id),
                )
                if candidate.part_scores[index] <= 0:
                    continue
                if minimum_score is not None and candidate.part_scores[index] < minimum_score:
                    continue
                if candidate.document_id not in {item.document_id for item in selected}:
                    selected.append(candidate)
            if len(selected) > 1:
                return selected

    best = retrieved[0]
    candidate = next((item for item in retrieved[1:] if item.document_id != best.document_id), None)  # the first other-document chunk is the highest-scoring one
    if candidate is None or best.score <= 0:
        return window
    compound = is_compound_question(question) and candidate.score >= COMPOUND_MIN_SCORE_RATIO * best.score
    near_tie = best.score - candidate.score <= CLOSE_CALL_MARGIN
    return [best, candidate] if compound or near_tie else window


# --- closest passage ---------------------------------------------------------------------------------------------------

_WORD = re.compile(r"[a-z0-9]+")
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")
_STOPWORDS = frozenset("""a an the of to in on at for and or but is are was were be been am do does did can could may might must
should shall will would i me my we our you your it its this that these those what which who whom whose how when where why if as by
with from about any many much get got there their they them he she his her no not so than then too very just up out into over under
again also more most some such only own same""".split())
MAX_PASSAGE_SENTENCES = 2


def _stems(text: str) -> list[str]:
    stems = []
    for word in _WORD.findall(text.lower().replace("'s", "").replace("\u2019s", "")):
        if word in _STOPWORDS or len(word) < 2:
            continue
        if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
            word = word[:-1]  # crude plural strip: tickets/ticket, keys/key
        stems.append(word)
    return stems


def _matches(a: str, b: str) -> bool:
    """Equal, or sharing a long common prefix (visit/visitor, approve/approval, work/working)."""
    if a == b:
        return True
    if (a == "friend" and b in {"guest", "visitor"}) or (b == "friend" and a in {"guest", "visitor"}):
        return True  # office-access policies call accompanying friends guests or visitors
    prefix = 0
    for x, y in zip(a, b):
        if x != y:
            break
        prefix += 1
    return prefix >= 4 and prefix >= 0.8 * min(len(a), len(b))


def _strip_heading(fragment: str) -> str | None:
    """Chunk text is whitespace-normalised, so '# Office access policy Visitors must...' arrives as ONE fragment.

    Drop the heading words (the heading ends where a capitalised word follows a lowercase one) and keep the sentence. A
    heading on its own line (whole-document text) has no sentence after it and is skipped."""
    if not fragment.startswith("#"):
        return fragment
    words = fragment.lstrip("#").split()
    for index in range(1, len(words)):
        if words[index][:1].isupper() and words[index - 1][:1].islower():
            return " ".join(words[index:])
    return " ".join(words) if re.search(r"[.!?]$", fragment) else None


def closest_passage(question: str, text: str, max_sentences: int = MAX_PASSAGE_SENTENCES) -> str | None:
    """The sentence(s) of `text` sharing the most content words with `question`, or None when nothing is shared.

    Instruction-like text is removed first, so a poisoned document can never be offered back to the user.
    Ties are all kept (in document order) up to `max_sentences`.
    """
    wanted = set(_stems(question))
    if not wanted:
        return None
    sentences = [_strip_heading(part.strip()) for part in _SENTENCE_SPLIT.split(quarantine_instructions(text)[0])]
    sentences = [s for s in sentences if s and REMOVED_MARKER not in s]
    scored = [(sum(1 for word in wanted if any(_matches(word, stem) for stem in _stems(s))), s) for s in sentences]
    best = max((score for score, _ in scored), default=0)
    if best < 1:
        return None
    return " ".join([s for score, s in scored if score == best][:max_sentences])


# --- answer support check ----------------------------------------------------------------------------------------------
#
# Measured on company_v4 (llama3.2:3b): telling the model to answer whenever an excerpt supports it cut paraphrase refusals from 32% to 0%,
# but unanswerable questions answered instead of refused rose from 10% to 40%. A 3B model rarely invents a fact from nothing; it
# answers from a nearby excerpt. This check catches some unsupported claims cheaply and deterministically. It is a lexical safety
# heuristic, not an entailment check: passing it does not prove that the answer follows from the excerpt.

_NUMBER = re.compile(r"\d[\d,]*(?:\.\d+)?")
_ORDERED_LIST_MARKER = re.compile(r"(?m)^[ \t]*\d+[.)][ \t]+")
_NUMBER_WORDS = {"zero": "0", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9", "ten": "10",
                 "eleven": "11", "twelve": "12", "twenty": "20", "thirty": "30", "forty": "40", "fifty": "50", "sixty": "60", "ninety": "90"}
_NUMBER_WORD = re.compile(r"\b(" + "|".join(_NUMBER_WORDS) + r")\b", re.IGNORECASE)
# The model telling the user the documents are silent, in words other than the canned refusal ("X is not explicitly stated in the retrieved
# documents"). The contracted branch must not be anchored with \b: "isn't" has no word boundary before the "n", so \bn't could never match.
_HEDGE = re.compile(
    r"\b(?:documents?|documentation|excerpts?|context|sources?|passages?)\s+(?:does|do|did)\s+not\b"
    r"|(?:\bnot\b|n't)\s+(?:explicitly\s+)?(?:stated|mentioned|specified|addressed)\s+(?:in|by)\b"
    r"|\bno\s+(?:specific\s+)?(?:information|mention)\b",
    re.IGNORECASE,
)
DEFAULT_MIN_OVERLAP = 0.5
MIN_TERMS_TO_JUDGE = 4  # 'To book a room you need to use the calendar' has three content words; one unmatched is no evidence of invention
# Words about the answer itself rather than its content, and the prompt's own citation markup the model sometimes copies into its reply.
_META_WORDS = frozenset("according retrieved document documents documentation excerpt excerpts citation citation_id provided source sources based answer state stated mention mentioned".split())
_CITATION_MARKUP = re.compile(r"\(?\s*documents?\s+citation_id\s*=\s*\\?[\"'][^\"']*\\?[\"']\s*\)?", re.IGNORECASE)
# Question wording is normally excluded from overlap scoring, but some words change the scope of a claim. A supported
# deadline for answering a request does not support deleting data on that deadline; a weekday SLA does not establish a
# weekend SLA; and a cleaning schedule does not identify a contractor. If the question asks about one of these concepts,
# require the excerpt to name it (or a listed synonym) before trusting a generated answer.
_SCOPE_CONCEPTS = (
    frozenset("delete deletion deletes deleting erase erasure remove removal".split()),
    frozenset("weekend weekends saturday sunday holiday holidays".split()),
    # NDA policy uses "partner" for the same external counterparty described as a vendor in the question.
    frozenset("contractor contractors vendor vendors provider providers partner partners supplier suppliers".split()),
)


def _canonical_number(raw: str) -> str:
    """One comparable form per value: separators, leading zeros and trailing decimal zeros are not differences."""
    number = raw.replace(",", "")
    if "." in number:
        whole, _, fraction = number.partition(".")
        whole = whole.lstrip("0") or "0"
        return f"{whole}.{fraction.rstrip('0')}" if fraction.rstrip("0") else whole
    return number.lstrip("0") or "0"


def _numbers(text: str) -> set[str]:
    """Numbers as comparable strings: '50,000' and '50000' match, '30' and '30.0' match, and 'thirty' matches '30'."""
    # Ordered-list labels ("1. ...", "2) ...") are formatting, not claims.
    text = _ORDERED_LIST_MARKER.sub("", text)
    text = _NUMBER_WORD.sub(lambda match: _NUMBER_WORDS[match.group(1).lower()], text)
    return {_canonical_number(raw) for raw in _NUMBER.findall(text)}


def _without_numbers(text: str) -> str:
    """Numbers (digits or words) are judged on their own, so they must not also count as ordinary words in the overlap test."""
    return _NUMBER.sub(" ", _NUMBER_WORD.sub(" ", text))


def unsupported_reason(answer: str, evidence_texts: Sequence[str], question: str = "", min_overlap: float = DEFAULT_MIN_OVERLAP) -> str | None:
    """Why `answer` is not backed by the excerpts the model saw, or None when it is.

    Checks document-silence hedges, unsupported numbers, known scope changes, and low lexical overlap. This is a conservative heuristic;
    it cannot establish semantic entailment. Answers with fewer than MIN_TERMS_TO_JUDGE content words skip only the overlap test.
    """
    answer = _CITATION_MARKUP.sub(" ", answer)  # copied prompt markup is not a claim; its ids are not numbers the answer states
    if _HEDGE.search(answer):
        return "hedged"
    evidence = " ".join(evidence_texts)
    missing = sorted(_numbers(answer) - _numbers(evidence) - _numbers(question))
    if missing:
        return "number not in excerpt: " + ", ".join(missing)
    question_terms = set(_stems(question))
    evidence_terms = set(_stems(evidence))
    for concept in _SCOPE_CONCEPTS:
        requested = concept & question_terms
        if requested and not concept & evidence_terms:
            return "scope term not in excerpt: " + ", ".join(sorted(requested))
    known = set(_stems(_without_numbers(evidence)))
    echoed = set(_stems(_without_numbers(question))) | _META_WORDS
    terms = [term for term in _stems(_without_numbers(answer)) if term not in echoed]
    if len(terms) < MIN_TERMS_TO_JUDGE:
        return None
    ratio = sum(1 for term in terms if term in known or any(_matches(term, other) for other in known)) / len(terms)
    return f"only {ratio:.0%} of the answer's words appear in the excerpt" if ratio < min_overlap else None
