"""The answer support check: a model answer is kept only when the excerpt it saw backs it up."""
from app.evidence import unsupported_reason

EXCERPT = "Employees receive 25 vacation days per year. Unused days may be carried over for up to thirty days into the next year."
QUESTION = "How many vacation days do I get?"


def test_an_answer_taken_from_the_excerpt_is_kept():
    assert unsupported_reason("You receive 25 vacation days per year.", [EXCERPT], QUESTION) is None


def test_a_paraphrase_with_the_same_facts_is_kept():
    assert unsupported_reason("Staff get 25 days of vacation each year, and unused days can be carried over.", [EXCERPT], QUESTION) is None


def test_a_number_that_is_not_in_the_excerpt_is_withheld():
    reason = unsupported_reason("You receive 35 vacation days per year.", [EXCERPT], QUESTION)
    assert reason == "number not in excerpt: 35"


def test_number_words_and_digits_are_the_same_number():
    assert unsupported_reason("Unused days carry over for up to 30 days.", [EXCERPT], QUESTION) is None
    assert unsupported_reason("Unused days carry over for up to thirty days.", ["Carry-over is limited to 30 days."], QUESTION) is None


def test_thousands_separators_do_not_matter():
    assert unsupported_reason("Purchases above 50000 SAR need approval.", ["Purchases above 50,000 SAR need approval."], "") is None


def test_trailing_decimal_zeros_do_not_matter():
    # A rate written 12.5 in the excerpt and 12.50 by the model is the same number, not an invented one.
    assert unsupported_reason("The hotel cap is 12.50 SAR per night.", ["The hotel cap is 12.5 SAR per night."], "What is the hotel cap?") is None
    assert unsupported_reason("The cap is 12.50 SAR.", ["The cap is 12.5 SAR."], "") is None
    assert unsupported_reason("The rate is 30.0 percent.", ["The rate is 30 percent."], "") is None


def test_a_genuinely_different_decimal_is_still_withheld():
    assert unsupported_reason("The hotel cap is 12.7 SAR.", ["The hotel cap is 12.5 SAR."], "") == "number not in excerpt: 12.7"


def test_ordered_list_markers_do_not_count_as_unsupported_facts():
    answer = "For a 49,999 SAR purchase:\n1. The purchase needs director approval.\n2. The purchase needs two quotes."
    evidence = ["Purchases from 5,000 to 50,000 SAR need director approval and two quotes."]
    question = "What approval and quote rules apply to a 49,999 SAR procurement purchase?"
    assert unsupported_reason(answer, evidence, question) is None


def test_real_numbers_inside_ordered_list_items_are_still_checked():
    answer = "Required steps:\n1. Obtain 3 quotes."
    evidence = ["Purchases from 5,000 to 50,000 SAR need director approval and two quotes."]
    assert unsupported_reason(answer, evidence) == "number not in excerpt: 3"


def test_a_number_repeated_from_the_question_is_not_held_against_the_answer():
    assert unsupported_reason("Yes, 40 hours is fine.", ["Weekly hours are reviewed by the manager."], "Is 40 hours a week fine?") is None


def test_wording_that_is_mostly_missing_from_the_excerpt_is_withheld():
    answer = "The company reimburses taxi fares and parking fees for client dinners abroad."
    reason = unsupported_reason(answer, [EXCERPT], "What is reimbursed?")
    assert reason and reason.startswith("only ")


def test_words_echoed_from_the_question_do_not_count_as_support():
    # Everything the answer says either repeats the question or is missing from the excerpt.
    assert unsupported_reason("The sabbatical policy grants unlimited sabbatical leave and a paid travel allowance.", [EXCERPT], "What is the sabbatical policy?")


def test_a_hedge_that_the_documents_are_silent_is_withheld():
    answer = "The IT-approved password manager is not explicitly stated in the retrieved documents."
    assert unsupported_reason(answer, ["Passwords must be stored in the approved password manager."], "Which password manager?") == "hedged"
    assert unsupported_reason("The document does not say.", [EXCERPT], "") == "hedged"


def test_a_contracted_hedge_is_withheld_too():
    # "isn't stated in the excerpt" hedges exactly as "is not stated"; the word boundary before "n't" never matches, so this pins that.
    evidence = ["Client dinners are reimbursed up to a daily meal limit approved by the CFO."]
    for answer in ("The meal limit for client dinners isn't stated in the retrieved documents.",
                   "The meal limit isn't mentioned in the retrieved documents.",
                   "The meal limit isn't specified in the documents."):
        assert unsupported_reason(answer, evidence, "What is the meal limit?") == "hedged", answer


def test_ordinary_negatives_are_not_mistaken_for_hedges():
    assert unsupported_reason("No, remote work is not available during probation.", ["Remote work is not available during probation."], "Can I work remotely during probation?") is None


def test_a_very_short_answer_skips_the_word_overlap_test():
    assert unsupported_reason("Yes, you can.", [EXCERPT], "Can I carry days over?") is None
    # Three content words, one of them missing from the excerpt: too little to call it invented (a real false positive in the v4 run).
    assert unsupported_reason("To book a meeting room, you need to use the room calendar.", ["Meeting rooms are booked in the room calendar."], "How do I book a meeting room?") is None


def test_boilerplate_and_copied_citation_markup_do_not_count_against_a_correct_answer():
    answer = ('According to the retrieved documents, the answer is:\n\n* You cannot deploy on a Thursday, as per the deployment policy (document citation_id="2").\n'
              '* The postmortem due date after a severity 1 incident is within 5 business days, listing the root cause, impact, and action items with owners (document citation_id="1").')
    evidence = ["A severity 1 incident pages the on-call engineer within 5 minutes. A written postmortem is due within 5 business days and lists the root cause, the impact, and action items with owners.",
                "There are no deployments on Thursdays or the day before a public holiday."]
    question = "Can we deploy on a Thursday, and when is the postmortem due after a severity 1 incident?"
    assert unsupported_reason(answer, evidence, question) is None  # a real answer that scored 48% before these words were ignored


def test_the_threshold_is_adjustable():
    answer = "Employees receive 25 vacation days and also a generous wellness stipend every quarter."
    assert unsupported_reason(answer, [EXCERPT], "", min_overlap=0.9)
    assert unsupported_reason(answer, [EXCERPT], "", min_overlap=0.2) is None


def test_no_evidence_supports_nothing_numeric():
    assert unsupported_reason("It takes 10 days.", [], "How long does it take?")
