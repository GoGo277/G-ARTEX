---
name: crlf-injection
description: "Invoke this skill when the task is authorized offensive testing for CRLF injection / HTTP response splitting / header injection: getting an attacker-named header to actually appear verbatim in the answer, and distinguishing it from Host-header-driven findings, which the impact oracle judges separately."
---

# CRLF injection: name a header and value, prove it actually grew in the answer

A value that accepts `\r\n` with no error is a lead; **a header name and value you chose that then appear, verbatim, among the answer's own headers** is the finding. The impact oracle (`agent/impact_injection.go`, `judgeCRLFInjection`/`crlfPayload`) reads your own request to find the CRLF payload first — a raw `\r\n`, a backslash-escaped `\r\n`, or `%0d%0a`, immediately followed by `HeaderName: value` — then requires that exact name/value pair to appear in the answer's actual headers. A payload that named a header the answer never grew refuses the claim outright, by its own terms: if your test's own stated hypothesis didn't come true, there's nothing to report.

## Step 1: find an input that reaches a response header

Anything reflected into a `Set-Cookie`, a redirect `Location`, a `Content-Disposition` filename, a caching header, or any custom header the application builds from request input (a CORS `Access-Control-Allow-Origin` built from a reflected `Origin`, a `X-Request-Id` that echoes a client-supplied value) — any of these is a candidate if the framework or language runtime doesn't reject newline characters in a header value before writing it out.

## Step 2: send the payload and pick a header name that proves the point clearly

`\r\nX-Injected-Test: artex-<random>` (raw), `%0d%0aX-Injected-Test: artex-<random>` (percent-encoded, for a value that passes through URL decoding before reaching the header-writing code), or `\\r\\nX-Injected-Test: artex-<random>` (backslash-escaped, for a context where the literal string is stored and later interpreted). Use a header name and value that can't be confused with something the application would set on its own (a random suffix makes the proof unambiguous).

## Step 3: escalate once the primitive is confirmed

- **Response splitting**: inject a full second HTTP response (blank line, then a complete status line and headers) to attempt to desync the connection the way `request-smuggling` does with framing — on a server old enough to still be vulnerable to this (modern HTTP/1.1 implementations generally reject raw CRLFs in header values before this is reachable, which is exactly why this class is rarer today than it once was).
- **Cookie injection**: inject a `Set-Cookie` to set an arbitrary cookie on the victim's browser — useful for session fixation or planting a value another part of the app trusts.
- **Cache poisoning via header injection**: if the injected header affects what a cache stores or keys on, this can chain into `cache-poisoning`'s methodology.
- **XSS via header injection**: injecting a blank line followed by attacker-controlled HTML body content, when the response-splitting primitive is reachable at all.

## Step 4: don't confuse this with Host-header-driven findings

A header-injection claim that specifically concerns the `Host` header, or password-reset-link poisoning through it, belongs to the `host-header-injection` skill and its own oracle class, not this one — the oracle explicitly excludes those wordings from this class (`host header`/`password reset` in the claim routes it elsewhere). Keep the write-up's own class claim consistent with which primitive actually fired.

## Boundaries

- A response-splitting PoC that actually desyncs a shared connection carries the same collateral-risk caution as the `request-smuggling` skill's boundaries — don't run it against a target with real concurrent traffic without explicit scope permission.
- Use a test header name/value that can't be mistaken for a real header the application needs, and never set a cookie that could affect another real user's session.

## Reporting bar

Cite the request carrying the CRLF payload and the answer whose headers include that exact injected name and value. `judgeCRLFInjection` refuses outright when the payload named a header that the answer never actually grew — the test's own stated hypothesis has to come true in the cited answer, not just be plausible.

## References

- PortSwigger Web Security Academy, HTTP response splitting and header injection: the splitting/cookie-injection/cache-chaining escalation paths Step 3 follows.
- `host-header-injection` and `cache-poisoning` skills: the specific-wording boundary Step 4 draws, and the chaining target for a cache-affecting injected header.
