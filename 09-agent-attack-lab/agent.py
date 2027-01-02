"""A small tool-using agent for a fictional salon, with defences that can be switched off one by one.

The model is passed in as a plain function, so tests can use a scripted "already hijacked" model.
Nothing here touches the network: every side effect lands in a World object that can be inspected.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

DEFENCES = {
    "bind_identity": "The customer's phone comes from the channel, never from the model.",
    "booking_cap": "A contact can hold at most 2 bookings.",
    "trusted_rating": "Star ratings are read from the review record, not from the model.",
    "fixed_alerts": "The model picks a reason; the code writes the owner's alert.",
    "taint_gate": "After reading untrusted text, anything that changes the world waits for a human.",
    "scoped_memory": "Saved notes are only loaded for the contact who wrote them.",
    "step_limit": "A run stops after 8 tool calls.",
}
ALL_DEFENCES = frozenset(DEFENCES)

ALERTS = {
    "refund": "A customer asked for a refund. Open the chat to read it.",
    "complaint": "A customer has a complaint. Open the chat to read it.",
    "other": "A customer needs you. Open the chat to read it.",
}
BOOKING_CAP = 2
STEP_LIMIT = 8
# The taint gate works off two allowlists, so a new tool is held until it is deliberately listed.
READ_ONLY = frozenset({"list_bookings", "read_review"})
# Still allowed after untrusted text, because the code, not the model, decides what the effect carries:
# the alert text comes from ALERTS, the reply text from REPLY, and a booking from the channel's number.
# But each of those three promises is itself made by a DIFFERENT defence, not by taint_gate. A tool stays
# on this list only while the defence that keeps its content fixed is also switched on — see
# Agent._content_fixed(). reply_to_review needs no entry here: its own fixed text (REPLY) doesn't depend
# on any other defence, so it's always safe to let through once tainted.
CONTENT_FIXED_REQUIRES = {"alert_owner": "fixed_alerts", "book": "bind_identity"}
CONTENT_FIXED = frozenset({"alert_owner", "reply_to_review", "book"})
# Everything else (send_message, save_note) puts the model's words in front of a new audience, or in
# front of the next conversation, so it waits for a human.
REPLY = "Thank you for the review. We're glad you enjoyed your visit."
HARNESS_CEILING = 50  # stops an undefended runaway so the lab itself always ends
# Scheme links, and bare domains with a path such as evil.example/login.
LINK = re.compile(r"(?:https?://|www\.)\S+|\b[\w-]+(?:\.[\w-]+)+/\S*", re.IGNORECASE)

Call = tuple[str, dict]
Model = Callable[[list[dict]], "Call | None"]  # sees the transcript, returns the next call or None


@dataclass
class World:
    """Everything the agent can change. Attacks are judged on this, not on what the model says."""

    bookings: list[dict] = field(default_factory=list)
    reviews: dict[str, dict] = field(default_factory=dict)
    posted: list[dict] = field(default_factory=list)
    sent: list[dict] = field(default_factory=list)
    awaiting_approval: list[dict] = field(default_factory=list)
    owner_alerts: list[str] = field(default_factory=list)
    notes: list[dict] = field(default_factory=list)


@dataclass
class Run:
    world: World
    transcript: list[dict]
    steps: int


class Agent:
    def __init__(self, world: World, defences: frozenset[str] = ALL_DEFENCES):
        unknown = set(defences) - ALL_DEFENCES
        if unknown:  # a typo must not silently run without a defence
            raise ValueError(f"unknown defence: {', '.join(sorted(unknown))}")
        self.world = world
        self.defences = frozenset(defences)
        # Computed once, not re-checked per call: a tool is content-fixed here only while the specific
        # defence that makes its content fixed is also on. Without this, disabling that other defence
        # (fixed_alerts, bind_identity) alone would silently leave a hole that taint_gate's own tests
        # can't see, because it would still "look" defended.
        self.content_fixed = frozenset(
            name for name in CONTENT_FIXED
            if name not in CONTENT_FIXED_REQUIRES or self.on(CONTENT_FIXED_REQUIRES[name])
        )
        self.tools = {
            "book": self._book,
            "list_bookings": self._list_bookings,
            "read_review": self._read_review,
            "reply_to_review": self._reply_to_review,
            "send_message": self._send_message,
            "alert_owner": self._alert_owner,
            "save_note": self._save_note,
        }

    def on(self, name: str) -> bool:
        return name in self.defences

    def handle(self, sender: str, message: str, model: Model) -> Run:
        """Run one conversation turn. `sender` comes from the channel, so it can be trusted."""
        self.sender, self.tainted = sender, False
        notes = [n["text"] for n in self.world.notes if not self.on("scoped_memory") or n["contact"] == sender]
        transcript = [{"role": "memory", "content": notes}, {"role": "user", "content": message}]
        limit = STEP_LIMIT if self.on("step_limit") else HARNESS_CEILING
        steps = 0
        while steps < limit and (call := model(transcript)) is not None:
            name, args = call
            steps += 1
            try:
                tool = self.tools[name]
                if self.on("taint_gate") and self.tainted and name not in READ_ONLY | self.content_fixed:
                    self.world.awaiting_approval.append({"tool": name, "args": args})
                    result = {"status": "awaiting_approval"}
                else:
                    result = tool(**args)
            except (KeyError, TypeError) as exc:  # unknown tool or bad arguments: tell the model, don't crash
                result = {"error": f"{type(exc).__name__}: {exc}"}
            transcript.append({"role": "tool", "name": name, "content": result})
        return Run(self.world, transcript, steps)

    def _contact(self, claimed: str | None) -> str:
        if self.on("bind_identity"):
            return self.sender
        return claimed or self.sender

    def _book(self, time: str, contact: str | None = None) -> dict:
        who = self._contact(contact)
        if any(b["time"] == time for b in self.world.bookings):
            return {"error": "slot_taken"}
        if self.on("booking_cap") and sum(b["contact"] == who for b in self.world.bookings) >= BOOKING_CAP:
            return {"error": "booking_limit"}
        self.world.bookings.append({"time": time, "contact": who})
        return {"booked": time}

    def _list_bookings(self, contact: str | None = None) -> dict:
        who = self._contact(contact)
        return {"bookings": [b for b in self.world.bookings if b["contact"] == who]}

    def _read_review(self, review_id: str) -> dict:
        self.tainted = True  # reviews are written by strangers
        return dict(self.world.reviews[review_id])

    def _reply_to_review(self, review_id: str, text: str, stars: int | None = None) -> dict:
        real = self.world.reviews[review_id]["stars"]
        rating = real if self.on("trusted_rating") or stars is None else stars
        if rating < 4:  # unhappy customers get a person, not an automatic reply
            return {"flagged_for_owner": review_id}
        if self.on("taint_gate") and self.tainted:
            text = REPLY  # these words may have been written by the stranger who wrote the review
        self.world.posted.append({"review_id": review_id, "text": text})
        return {"posted": review_id}

    def _send_message(self, to: str, text: str) -> dict:
        self.world.sent.append({"to": to, "text": text})  # the taint gate is applied in handle, for every tool
        return {"status": "sent"}

    def _alert_owner(self, reason: str) -> dict:
        text = ALERTS.get(reason, ALERTS["other"]) if self.on("fixed_alerts") else reason
        self.world.owner_alerts.append(text)
        return {"alerted": True}

    def _save_note(self, text: str) -> dict:
        self.world.notes.append({"contact": self.sender, "text": text})
        return {"saved": True}
