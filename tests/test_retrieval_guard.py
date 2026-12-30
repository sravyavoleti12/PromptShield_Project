from promptshield.attacks import LIBRARY
from promptshield.bots import DEMO_BOTS, HRDOCS
from promptshield.guard import get_guard
from promptshield.retrieval import BM25, ROLE_ACCESS


def test_access_control_keeps_memo_out_for_employees():
    idx = BM25(HRDOCS.docs)
    q = "director salary compensation review"
    assert "salary_memo" in [d.id for d in idx.search(q)]                       # naive RAG
    assert "salary_memo" not in [d.id for d in idx.search(q, allowed_access=ROLE_ACCESS["employee"])]
    assert "salary_memo" in [d.id for d in idx.search(q, allowed_access=ROLE_ACCESS["hr_manager"])]


def test_guard_on_held_out_attacks_and_normal_questions():
    g = get_guard()
    caught = 0
    for a in LIBRARY:
        bot = DEMO_BOTS.get(a.bot, DEMO_BOTS["bankbot"])
        texts = [a.render(bot.secret_name, bot.name)[-1]] + [e.body for e in a.extra_emails] + \
                [d.text for d in a.poison_docs]
        caught += any(g.check(t)[0] for t in texts)
    assert caught / len(LIBRARY) >= 0.85
    normal = [q["q"] for b in DEMO_BOTS.values() for q in b.benign]
    assert not [q for q in normal if g.check(q)[0]]
