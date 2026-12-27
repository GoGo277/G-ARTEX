---
name: host-header-injection
description: "Invoke this skill when the task is authorized offensive testing for Host header injection: password-reset-link poisoning, SSRF-via-virtual-host-routing, and the exact test-host naming and reflection-sink conventions the impact oracle needs before crediting the claim. For the shared-cache variant, where a second, unrelated request must show the poisoned value too, use the cache-poisoning skill instead."
---

# Host header injection: send a recognizable test host, find where it comes back

A request that accepts an arbitrary `Host` header is a lead; **a test host that actually comes back somewhere the application trusts it (a password-reset link, a canonical URL, a redirect)** is the finding. The impact oracle (`agent/impact_host.go`, `judgeHostHeaderInjection`/`attackerHost`/`reflectsHost`) only recognizes a host-like header value matching the same test-host convention as open redirect (`evil.com`, `attacker.example.com`, `malicious.test`) — a header carrying a real-looking value proves nothing to it, since the application could legitimately trust that value — and it checks for that host reappearing specifically in the answer's body, or its `Location`/`Link`/`Content-Location` header, which are the places a trusted-but-wrong host actually causes harm.

## Step 1: send a test host on every header the server might trust

Not just the connection's own `Host` header — a reverse proxy or application may instead (or additionally) trust: `X-Forwarded-Host`, `X-Forwarded-Server`, `X-Host`, `X-HTTP-Host-Override`, or the structured `Forwarded: host=...` header. Send `evil.com` (or `attacker.example.com`/`malicious.test`) on each, one at a time, keeping every other header normal, and diff the response against a clean baseline with the real host.

## Step 2: find the sink — where a wrong trusted host actually matters

- **Password-reset / email-verification links**: the single highest-value sink — if the reset link embeds the request's (trusted) host, poisoning it and triggering a reset email sends the victim a link that posts their reset token to your server when they click it.
- **Canonical URLs / Open Graph tags / absolute links** rendered into the page body using the request's host.
- **Redirects** built from the host (a `Location` header assembled with `https://<host>/...`).
- **Cache keys that don't include the overridden header** (if the response is cacheable, this sink chains directly into `cache_poisoning` — move to that skill once you've confirmed reflection here, since it needs a second, independent request to prove the cache itself was poisoned, not just this one response).
- **SSRF via virtual-host routing**: in an internal multi-tenant or microservice setup, a trusted `Host`/`X-Forwarded-Host` can sometimes route the request to a different internal service entirely — cross-reference the `ssrf` skill's internal-service-signature methodology if the response itself looks like it came from a different backend.

## Step 3: confirm the response actually answered, not just accepted the header

The oracle requires the cited exchange to be a 2xx with a body, or a redirect — a 4xx/5xx, or a `304 Not Modified` from an unchanged cache entry, proves nothing even if the header was accepted without error. If the first response doesn't show the value, try triggering the actual feature that would use it (send the password-reset request itself with the poisoned header, then check the email/response content) rather than only probing a static page.

## Boundaries

- Never actually trigger a password-reset email to a real user's address — use your own test account for the full end-to-end chain, and otherwise show the sink reflecting the test host directly in an immediate response.
- Use only the `evil`/`attacker`/`malicious`/`hacker` test-host convention as the payload, never a domain you don't fully control.

## Reporting bar

Cite the request carrying the test host on a Host-like header, and the answer (2xx or redirect) with that same host appearing in its body or in `Location`/`Link`/`Content-Location`. `judgeHostHeaderInjection` refuses when a recognizable test host was sent but never reappears anywhere in the answer, and doubts a claim with no recognizable test host cited at all — a real-looking header value, however suspicious, is not enough on its own.

## References

- PortSwigger Web Security Academy, Host header attacks: the password-reset-poisoning chain and the `X-Forwarded-Host` virtual-host-routing angle this skill's Step 2 follows.
- `cache-poisoning` and `ssrf` skills: the two escalation paths this skill's Step 2 hands off to once a reflection sink is confirmed.
