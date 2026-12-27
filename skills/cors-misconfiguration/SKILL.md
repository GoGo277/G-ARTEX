---
name: cors-misconfiguration
description: "Invoke this skill when the task is authorized offensive testing for CORS misconfiguration: finding an endpoint that both trusts an attacker-controlled Origin and allows credentials, and telling that apart from the two shapes that get reported constantly but are not exploitable (a wildcard origin, and a reflected origin with no credentials)."
---

# CORS misconfiguration: the one combination that actually matters

A reflected `Access-Control-Allow-Origin` is a lead; **a reflected (or `null`-trusting) origin together with `Access-Control-Allow-Credentials: true` on a 2xx answer that has something in it** is the finding — browser rules make the rest deterministic, which is exactly why the impact oracle (`agent/impact_oracle.go`, `judgeCORS`) judges this one from headers alone, no model needed. It refuses a wildcard `*` outright (browsers never send credentials to a wildcard origin, so only already-public data is exposed) and doubts a reflected origin without credentials (only data available with no session at all is exposed) — both shapes are reported constantly in bug bounty and both are correctly worth nothing without the credentials half.

## Step 1: send a cross-origin request and read the response headers, nothing else matters first

Send the target request with an `Origin` header naming a domain you control (or, for the `null`-origin case, a sandboxed iframe or a `data:` URI, which browsers send as `Origin: null`) and read exactly two response headers on the answer: `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`. No proxy tooling or guesswork needed — this is the entire signal.

## Step 2: the only combination that is exploitable

| ACAO | ACAC: true | Exploitable? |
|---|---|---|
| `*` | (ignored) | No — browsers refuse credentials on a wildcard; only unauthenticated data leaks, not a session-bound finding |
| reflects the sent `Origin`, a different registrable domain | yes | **Yes** — any site can read this endpoint's response while the victim is logged in |
| reflects the sent `Origin`, a different registrable domain | no / absent | No — same as the wildcard case, no session-bound data exposed |
| `null` | yes | **Yes** — and often *more* exploitable than a reflected origin, since a sandboxed iframe or a `data:` URI can trigger `Origin: null` from literally anywhere, no attacker-controlled domain or redirect chain needed |
| the app's own origin (same registrable domain) | anything | No — this is same-site, not cross-origin trust at all |

Test the reflected-origin row specifically by sending a clearly foreign `Origin` (your own test domain) and confirming the response echoes it back verbatim rather than enforcing an allowlist — a fixed, hardcoded ACAO value that happens to equal your origin by coincidence doesn't exist; if it reflects whatever you send, that's the misconfiguration.

## Step 3: confirm the endpoint actually has something worth stealing

The proof needs a 2xx answer with a non-empty body — an endpoint that always 204s, or that answers identically with or without a session, gives an attacker nothing to read even with perfect CORS misconfiguration. Prioritize endpoints that return session-bound data: profile/account info, an API token, a CSRF token value (reading one via a misconfigured CORS endpoint is itself a path to bypassing CSRF protections elsewhere), or any authenticated listing.

## Boundaries

- Read only enough of the response to confirm it is session-bound and non-trivial (a field name, an account identifier) — don't build or demonstrate a full exfiltration page beyond what the finding needs.
- A finding here against an endpoint that returns only public, unauthenticated data is not worth reporting regardless of header misconfiguration — confirm the data is actually gated by the session first.

## Reporting bar

Cite the answer carrying both `Access-Control-Allow-Origin` naming your test origin (or `null`) and `Access-Control-Allow-Credentials: true`, with a 2xx status and a non-empty body. `judgeCORS` refuses a wildcard origin outright and doubts a reflected origin with no credentials header — citing either alone, however the Origin reflects, does not clear the bar.

## References

- PortSwigger Web Security Academy, CORS: the ACAO/ACAC combination table and the `null`-origin sandboxed-iframe technique this skill's Step 2 follows directly.
