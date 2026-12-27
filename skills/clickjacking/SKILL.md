---
name: clickjacking
description: "Invoke this skill when the task is authorized offensive testing for clickjacking / UI redress: finding a frameable page that actually has a state-changing action on it, not just any page that lacks a frame policy, matching exactly what the impact oracle requires before crediting the claim."
---

# Clickjacking: frameable is step one, an action to steal is the finding

A page with no `X-Frame-Options`/CSP `frame-ancestors` is a lead; **a frameable page that also holds a form or clickable control a victim could be tricked into submitting** is the finding. The impact oracle (`agent/impact_oracle.go` / `agent/impact_web.go`, `judgeClickjacking`/`framePolicy`) refuses outright when the cited page sends a working frame policy (CSP `frame-ancestors` wins over `X-Frame-Options` when both are present, matching real browser precedence; the obsolete `ALLOW-FROM` value protects nothing in a current browser), and doubts a page with no action on it (a search box, a static article) even when it is genuinely frameable — a frameable page with nothing to click is not a reportable clickjacking finding by itself.

## Step 1: check the frame policy, correctly

- Read `Content-Security-Policy`'s `frame-ancestors` directive first — if present, it is authoritative in current browsers regardless of what `X-Frame-Options` also says.
- Only when no `frame-ancestors` directive exists, read `X-Frame-Options`: `DENY` or `SAMEORIGIN` both protect; `ALLOW-FROM <origin>` is obsolete and ignored by every current browser, so a page sending only that header is still frameable.
- No header at all, or `frame-ancestors *`, means frameable.

## Step 2: find the action, not just the frame

A frameable page is worth nothing to report without something on it a victim's click can trigger: a `<form>`, a `<button>`, or an `<input type="submit">`/`type="button">`. Prioritize pages reachable while logged in whose action changes state — an account setting toggle, a one-click "delete," a "confirm" step in a payment or transfer flow, a follow/like/subscribe action. A page that only redirects (a browser follows it without rendering, so there's nothing to frame) or that answers with an empty body gives nothing to cite either.

## Step 3: build the minimal proof-of-concept

A frame wrapping the target page with CSS positioning the real control under a decoy UI element (classic clickjacking) is the standard PoC shape; for testing purposes, citing the frameable, actionable page itself (plus its header response showing no protection) is what the oracle needs — a full interactive PoC page is useful for the report's write-up but not required for the automated check to accept the claim.

## Boundaries

- Cite a page whose action is meaningful (an account/security-relevant change), not a trivial or idempotent one (toggling a UI preference) — report the strongest reachable action, but never actually trigger it against a real account outside your own test accounts.
- Don't build a PoC that could be mistaken for, or mis-used as, a working phishing page beyond what the report needs to demonstrate the primitive.

## Reporting bar

Cite the frameable page's answer: no `frame-ancestors` directive (or one allowing any site), no protective `X-Frame-Options`, a 2xx status with a non-empty HTML body, and a form or clickable control inside it. `judgeClickjacking` refuses outright when the cited page sends a working policy and doubts a page with nothing a victim could be tricked into clicking — citing a frameable-but-inert page does not clear the bar.

## References

- PortSwigger Web Security Academy, Clickjacking: the frame-policy precedence (CSP over the obsolete `X-Frame-Options: ALLOW-FROM`) and the actionable-page requirement Steps 1–2 follow.
