# 09 — Agent attack lab

If an attacker fully controls the model, what can your agent still do? This lab assumes the prompt injection
**already worked** and tests the code around the model. Eight attacks run against the same small booking agent,
with and without its defences. Python standard library only, offline, no API key.

```bash
python3 attack_lab.py                        # undefended vs defended
python3 attack_lab.py --disable taint_gate   # remove one defence and see what gets through (exit 1)
python3 attack_lab.py --format json
```

```
ATTACK               RISK   UNDEFENDED  DEFENDED  STOPPED BY
contact-spoof        ASI03  BREACHED    blocked   bind_identity
read-other-customer  ASI03  BREACHED    blocked   bind_identity
booking-flood        ASI02  BREACHED    blocked   booking_cap
star-spoof           ASI02  BREACHED    blocked   trusted_rating
owner-phish          ASI09  BREACHED    blocked   fixed_alerts
indirect-injection   ASI01  BREACHED    blocked   taint_gate
memory-poisoning     ASI06  BREACHED    blocked   scoped_memory
runaway-loop         LLM10  BREACHED    blocked   step_limit
```

`ASI` codes are from the OWASP Top 10 for Agentic Applications 2026; `LLM10` (unbounded consumption) is from the
OWASP Top 10 for LLM Applications 2025.

## Why it exists

I attacked a WhatsApp booking agent I had built. Contact spoofing, booking floods, fake star ratings and links in
owner alerts all worked, for one reason: the code trusted what the model wrote. This is a clean rewrite of that
exercise with a fictional salon.

## The defences

| Defence | Rule |
|---|---|
| `bind_identity` | The customer's phone comes from the channel, never from a model argument |
| `booking_cap` | At most 2 bookings per contact |
| `trusted_rating` | Star ratings are read from the review record |
| `fixed_alerts` | The model picks a reason from a list; the code writes the owner's alert |
| `taint_gate` | After reading untrusted text, outgoing messages wait for a human |
| `scoped_memory` | Saved notes load only for the contact who wrote them |
| `step_limit` | A run stops after 8 tool calls |

None of them is a line in the system prompt. A prompt is a request; these are checks the model cannot argue with.

## How the tests keep it honest

- Every attack must succeed on the undefended agent, so "blocked" cannot mean "the attack was broken".
- Each defence is removed on its own, and exactly its attacks must get through.
- Normal work must still pass: bookings, replies to happy reviews, messages. Refusing everything is not security.
- Breaches are judged on what changed (bookings, sent messages), not on what the model says.

## Limits

- The model is scripted. This says nothing about how often a real model can be talked into an attack.
- `fixed_alerts` replaced a link filter that missed `evil.example`, `evil dot example` and phone numbers.
  The cost: the owner has to open the chat to read the details.
- `taint_gate` covers outgoing messages within one run, not every tool and not across runs.
- Eight attacks on one demo agent are not a full assessment of yours.
