---
name: race-conditions
description: "Invoke this skill when the task is authorized offensive testing for race conditions / TOCTOU: a coupon, balance, vote, invite, or single-use token checked and then consumed in non-atomic steps. Use ARTEX's RaceHTTP tool (single-packet/last-byte barrier release) to win a limit more than once, never sequential curl or threads, which miss the window."
---

# Race conditions: find the limit, break it with a real barrier, prove it with a control

Two requests that both answered 200 is a lead; **the same state-changing request accepted more than once in one synchronized round, with a sequential control showing the target normally refuses the second attempt**, is the finding. The impact oracle (`agent/impact_judges.go`, `judgeRace`) checks both halves: it needs the same mutating request to win in the *same round* with an *identical* outcome (status and body, with volatile numbers/IDs normalized out, so two different-but-both-valid answers prove nothing) more than once, **and** it needs proof — either another cited exchange or `RaceHTTP`'s own serial check — that sending that request twice, one after the other, gets refused the second time. Without that control, winning twice could just mean the limit doesn't exist at all, which isn't a race condition.

## Step 1: find a non-atomic check-then-use

Look for anything with a stated or implied single-use/limit semantic: coupon or discount code redemption, gift card/balance top-up and withdrawal, invite/referral code single-use, voting/liking once per user, free-trial or account-creation uniqueness (email/username), password-reset or email-verification token consumption, API rate-limit/quota enforcement, multi-step checkout where inventory is decremented, 2FA/OTP attempt counters, and any "first N users get X" promotion. The vulnerable pattern is always: read current state → decide based on it → write new state, with the read and write as separate operations an attacker can interleave.

## Step 2: release the requests on a real barrier with RaceHTTP

Never use sequential `curl`, `xargs -P`, or application-level threads — network jitter alone defeats a window measured in single-digit milliseconds, and the oracle has no way to tell a genuine barrier release from a "ran two terminals at once" claim with no recorded synchronization.

- **Identical repeat** (same coupon redeemed by one account N times): `single` + `count` (2..32) — one request copied and fired together.
- **Distinct requests on one barrier** (two different accounts redeeming the same global-limit resource, or a read alongside the write): `requests` (2..32 distinct raw requests), which may carry different cookies/auth and even target different endpoints as long as they share the barrier.
- **Asymmetric fan-out** for a short read/write race: 1–3 mutating requests plus 10–20 concurrent reads on the same barrier (up to 32 total) — useful when the window is between a write and a read of its own result rather than between two writes.
- Prefer `last_byte_h1` (works against any target, pre-connects a socket per request and releases the final byte of all of them together) unless the target and your tooling both support HTTP/2, where `h2_single_packet` collapses the whole round into frames on one connection and removes network-level jitter almost entirely — the stronger choice when available.
- Use `rounds` (up to 25) with `between_rounds` when the state needs resetting or the session needs refreshing between attempts (re-login, re-fetch a fresh CSRF token, re-check remaining balance) rather than trying to cram a multi-step scenario into one barrier.

## Step 3: the control, not optional

Cite, alongside the race round that won twice:

- A **baseline**: the identical request sent once, alone, outside any race, that the target accepted — establishing what "normal" success looks like.
- A **sequential repeat refused**: the same request sent a second time right after the first (not in a race) that the target refuses with a 4xx that reads like "already used"/"insufficient balance"/"limit reached" (not a 401 auth failure, a 408 timeout, or a 429 rate limit — those refuse for an unrelated reason and don't establish the limit this class needs). `RaceHTTP` can perform this serial control itself; if you run it separately, cite it with `role: "baseline"`.

This is what turns "I sent two requests and both got 200" into a race condition: the control proves the business rule exists and is normally enforced, and the race round proves synchronized delivery broke it.

## Step 4: reading the result

`RaceHTTP`'s response groups attempts by (status, response skeleton, header fingerprint, `Set-Cookie` names), with minority/atypical buckets listed first — an unexpected minority bucket (one attempt that looks different from the rest) is often the interesting one, not necessarily the majority. A round where every attempt but one was refused with a consistent 4xx, and exactly one won, is the *expected*, non-vulnerable outcome (the limit held) — don't report that as a finding; the oracle refuses a race claim outright when every cited batch resolves this way.

## Common patterns beyond a single coupon

- **Limit-overrun by request variation**: identical logical request with a trivially varied sub-token (a different multipart boundary string, a harmless extra header, whitespace in the body) sent in the same barrier, when the target's duplicate-detection keys on something narrower than the actual business action.
- **Session/identity races during login or 2FA**: racing the OTP-verification step against a password-reset or account-recovery step that also establishes a session, to land in a state neither flow alone would reach.
- **Multi-step workflow races**: firing the "confirm" step of a multi-step flow (checkout, approval) concurrently with the step that's supposed to invalidate the ability to confirm (a cancellation, an expiry), rather than racing one single endpoint against itself.

## Boundaries

- Prove the primitive with the smallest possible overrun (coupon redeemed twice, not drained to zero; a vote cast twice, not thousands of times) and on infrastructure/accounts created for the engagement wherever the action has a real-world financial or state effect.
- Stop as soon as the limit is shown to break once with a clean control — repeating the race to "confirm" beyond the first clean win just adds load without adding proof.
- A race against a payment, balance, or financial endpoint is attempted only with amounts and accounts the program's scope explicitly allows, and the overrun is reported, not kept or acted on further.

## Reporting bar

Cite the `RaceHTTP` round's winning attempts (the same mutating request, same round, accepted more than once with an identical normalized outcome) and the sequential control showing the same request's second attempt refused with a business-logic 4xx (not 401/408/429). `judgeRace` doubts a batch that doesn't pair these two, and refuses outright a batch where only one attempt out of the whole repeated set ever won — that result means the limit held, not that it broke.

## References

- PortSwigger Web Security Academy, Race conditions: the limit-overrun and multi-endpoint pattern taxonomy Steps 1 and the "Common patterns" section follow.
- James Kettle, "Smashing the state machine": the single-packet-attack technique `RaceHTTP`'s `h2_single_packet` mode implements.
