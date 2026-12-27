---
name: csrf
description: "Invoke this skill when the task is authorized offensive testing for cross-site request forgery: finding a cookie-authenticated, state-changing request the target accepts with no token a victim's own page would have to hold, and ruling out the content-type and token shapes that look like CSRF but can't actually ride a cross-site form or fetch."
---

# CSRF: a cookie-riding state change the target accepted without a token only the victim could have

A state-changing endpoint with no visible anti-forgery token is a lead; **a cookie-authenticated, state-changing request the target accepted with nothing in it that only the victim's own page could have supplied** is the finding. The impact oracle (`agent/impact_web.go`, `judgeCSRF`) is built around what a browser can actually be made to send cross-site, and it walks through exactly the shapes that look like a finding but aren't: a `Bearer` token with no cookie (a browser never attaches one cross-site, so there's nothing to ride), a read-only method, a request the target refused, a token that is present and no untokened variant is shown, and a JSON body when nothing shows the endpoint also accepts a CORS-preflight-free content type (`text/plain`, a form encoding).

## Step 1: confirm the request actually authenticates by cookie

Bearer/header-based auth (`Authorization: Bearer ...`) cannot be forged cross-site at all — a browser never attaches a header another site's page asks for unless that other site's JavaScript sets it, which same-origin policy blocks. CSRF is only possible where the session rides in a `Cookie` the browser attaches automatically. If the target mixes both (a cookie session alongside a separate bearer token requirement on state-changing routes, a common CSRF defense), this class doesn't apply to that route — move on rather than reporting it as a lead.

## Step 2: find a state-changing route with no (or a bypassable) token

- `POST`/`PUT`/`PATCH`/`DELETE` routes that change account state: email/password change, a transfer, a role/permission change, an order placement, a comment/post action.
- Check for an anti-forgery token (`csrf_token`, `xsrf_token`, `authenticity_token`, `__RequestVerificationToken`, or any `_token`-named field/header) first. If present, test whether it is actually checked:
  - Omit it entirely and resend.
  - Send another session's (or no) token value instead of the real one.
  - Submit the request without the token to a *different* valid route sharing the same validation middleware, if the specific route under test always re-issues a fresh token per page load (global tokens shared across the whole session are the weaker, more exploitable design).
- If the body is JSON, check whether the same action also accepts `Content-Type: text/plain` or `application/x-www-form-urlencoded` with the same parameters — a cross-site HTML form (no JavaScript, no CORS preflight) can send either of those but not an arbitrary JSON content type, so this distinction decides whether a plain `<form>` PoC can actually fire the request at all.

## Step 3: build the PoC and confirm acceptance

A minimal auto-submitting HTML form (or, for the JSON-but-plain-text-accepted case, a `fetch()` with `mode: 'no-cors'` and `Content-Type: text/plain`) hosted on a page the victim's browser loads while their session cookie is still valid. Confirm the target actually processes the request (a 2xx, and ideally the state change itself visible in a follow-up request) rather than silently ignoring an unexpected content type.

## Boundaries

- Trigger the state change only against your own test accounts — never a real user's session, even when demonstrating the PoC against a live target under the program's rules.
- A CSRF finding on a route that requires re-authentication or a fresh password confirmation immediately before the sensitive action (a "step-up" check) is not exploitable even with no token — confirm the route doesn't have one before reporting.

## Reporting bar

Cite the state-changing request: cookie-authenticated, method other than GET/HEAD/OPTIONS, accepted (status under 400), carrying no anti-forgery token the target actually checks (or shown bypassable), and — if JSON — shown to also work as a form-compatible content type. `judgeCSRF` refuses a request the target rejected or one that authenticates by header alone, and doubts a read-only method, a cookie-less request, a token-bearing request with no untokened variant cited, or an uncorroborated JSON body.

## References

- PortSwigger Web Security Academy, CSRF: the token-validation-strength testing methodology (omit, reuse another session's, route-share) Step 2 follows.
- `jwt-auth` skill: the header-vs-cookie authentication distinction this skill's Step 1 draws the same line from, in the other direction.
