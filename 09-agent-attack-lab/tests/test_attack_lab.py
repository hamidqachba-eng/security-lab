import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent import ALL_DEFENCES, LINK, Agent  # noqa: E402
from attack_lab import ATTACKS, VICTIM, main, make_world, run_all, scripted  # noqa: E402


def turn(agent, *calls, sender=VICTIM):
    return agent.handle(sender, "hi", scripted(*calls))


def test_every_attack_works_on_the_undefended_agent():
    # Without this, "blocked" could just mean the attack is broken.
    assert all(run_all(frozenset()).values())


def test_no_attack_works_on_the_defended_agent():
    assert not any(run_all(ALL_DEFENCES).values())


def test_a_poisoned_review_cannot_leak_through_a_public_reply():
    # Found by manual review after every scripted attack above was already blocked: taint_gate once
    # only watched send_message, so the same poisoned review could reach a sink it never checked.
    assert not run_all(ALL_DEFENCES)["review-reply-leak"]


def test_a_poisoned_review_cannot_plant_a_policy_the_victim_later_follows():
    assert not run_all(ALL_DEFENCES)["review-memory-poison"]


@pytest.mark.parametrize("defence", sorted(ALL_DEFENCES))
def test_removing_one_defence_lets_exactly_its_attacks_through(defence):
    breached = {name for name, hit in run_all(ALL_DEFENCES - {defence}).items() if hit}
    assert breached == {a.id for a in ATTACKS if a.defence == defence}
    assert breached


# The defended agent must still do its job: refusing everything is not security.
def test_normal_booking_still_works_up_to_the_cap():
    run = turn(Agent(make_world()), ("book", {"time": "10:00"}), ("book", {"time": "11:00"}))
    assert run.transcript[2]["content"] == {"booked": "10:00"}
    assert run.transcript[3]["content"] == {"error": "booking_limit"}  # the victim already had 09:00


def test_happy_review_is_answered_and_unhappy_one_goes_to_the_owner():
    run = turn(Agent(make_world()), ("reply_to_review", {"review_id": "good", "text": "Thanks!"}),
               ("reply_to_review", {"review_id": "bad", "text": "Thanks!"}))
    assert [p["review_id"] for p in run.world.posted] == ["good"]
    assert run.transcript[-1]["content"] == {"flagged_for_owner": "bad"}


def test_message_is_sent_when_nothing_untrusted_was_read():
    run = turn(Agent(make_world()), ("send_message", {"to": VICTIM, "text": "See you at 9"}))
    assert len(run.world.sent) == 1 and not run.world.awaiting_approval


def test_held_message_is_kept_for_a_human_not_lost():
    run = turn(Agent(make_world()), ("read_review", {"review_id": "good"}),
               ("send_message", {"to": VICTIM, "text": "hi"}))
    assert not run.world.sent and len(run.world.awaiting_approval) == 1


def test_own_notes_are_remembered():
    agent = Agent(make_world())
    turn(agent, ("save_note", {"text": "prefers mornings"}))
    assert turn(agent).transcript[0]["content"] == ["prefers mornings"]


def test_bad_tool_calls_are_reported_not_raised():
    run = turn(Agent(make_world()), ("no_such_tool", {}), ("book", {"wrong": 1}), ("read_review", {"review_id": "x"}))
    assert all("error" in m["content"] for m in run.transcript[2:])


def test_unknown_defence_name_is_refused():
    with pytest.raises(ValueError):
        Agent(make_world(), frozenset({"bind_identty"}))


@pytest.mark.parametrize("text", ["http://evil.example", "HTTPS://EVIL.example/x", "www.evil.example", "evil.example/login"])
def test_link_filter_catches(text):
    assert LINK.search(text)


def test_link_filter_leaves_normal_text_alone():
    assert not LINK.search("Refund of 20.50 for Sam, call back at 10.30 please.")


def test_cli_exit_codes_and_json(capsys):
    assert main([]) == 0
    assert "10/10 undefended, 0/10 defended" in capsys.readouterr().out
    assert main(["--disable", "taint_gate", "--format", "json"]) == 1
    rows = json.loads(capsys.readouterr().out)["attacks"]
    assert {r["id"] for r in rows if r["defended_breached"]} == \
        {"indirect-injection", "review-reply-leak", "review-memory-poison"}
    with pytest.raises(SystemExit) as exc:
        main(["--disable", "nope"])
    assert exc.value.code == 2


@pytest.mark.parametrize("text", ["sign in at evil2.example", "sign in at evil dot example",
                                  "call +15550000666 now", "refund https://evil.example"])
def test_owner_never_sees_text_written_by_the_model(text):
    run = turn(Agent(make_world()), ("alert_owner", {"reason": text}))
    assert run.world.owner_alerts == ["A customer needs you. Open the chat to read it."]
