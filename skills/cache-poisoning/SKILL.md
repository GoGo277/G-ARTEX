---
name: cache-poisoning
description: "Invoke this skill when the task is authorized offensive testing for web cache poisoning or cache deception: poisoning a shared cache with an attacker-controlled Host-like header value, then proving it with a second, independent request to the same path — the exact pair the impact oracle requires, since one reflecting request alone only proves host-header injection, not a poisoned cache."
---

# Cache poisoning: poison it, then prove a stranger's request got the poison back

A reflected test host in your own response is a lead, and by itself it is only host header injection; **a second, unrelated request to the same path that comes back carrying the same poisoned value, with no poisoning header of its own** is what actually proves the cache — not just this one response — was poisoned. The impact oracle (`agent/impact_host.go`, `judgeCachePoisoning`) requires exactly this pair: one cited exchange that reflects a test host (the same condition `judgeHostHeaderInjection` accepts), and a second, cited exchange to the same path carrying none of the poisoning headers, that still shows the first one's host. Citing only the poisoning request itself — however convincing the reflection looks — gets a doubt, not a finding; the second request is what separates "I can make my own response weird" from "I poisoned something other visitors now get."

## Step 1: find the poisoning input and the cacheable page together

This only works where both halves exist on the same path: an input the cache key doesn't account for (a Host-like header is the classic one — see the `host-header-injection` skill's Step 1 for the full header list — but an unkeyed query parameter or a cache-ignored header like `X-Forwarded-Proto` can poison too), and a response that is actually cached (check `Cache-Control`, `Age`, `X-Cache`/`CF-Cache-Status`/`X-Served-By`-style headers for a hit/miss signal, or simply time the response and look for a sudden drop on the second identical request).

## Step 2: poison it

Send the poisoning request with a test host (`evil.com`/`attacker.example.com`, same convention as `host-header-injection`) on the unkeyed input, confirming the response itself reflects that host somewhere (the same sink list: body, `Location`, canonical link, `Link` header) — this is the same proof `judgeHostHeaderInjection` already accepts on its own, but here it's only step one.

## Step 3: prove it with a second, clean request — this is the part that actually matters

Send a second request to the **same path**, carrying **none** of the poisoning headers (a plain, ordinary request, exactly as an unrelated real visitor would send), and show it comes back with the *same* poisoned host still in it. If a CDN/cache layer is in front of the origin, this second request should ideally come from a different connection or after enough time that it's clearly reading the cache rather than coincidentally hitting the same origin worker. This pair — poisoning request, then clean request showing the carryover — is non-negotiable for this class; a single reflecting request is a different, lesser finding (host header injection), not this one.

## Step 4: cache deception, the inverse pattern

A related but distinct primitive: tricking the cache into storing a *sensitive, authenticated* response under a *public-looking* cache key, typically by appending a static-looking extension to a dynamic authenticated path (`/account/profile/nonexistent.css`) when the cache keys purely on extension/path pattern rather than the full authenticated response. Confirm by requesting that crafted URL while authenticated, then requesting the exact same URL unauthenticated (or as a different account) and checking whether the first response's private content comes back.

## Boundaries

- Poisoning a real shared cache that serves other users carries real collateral risk — confirm the program's scope explicitly allows cache-poisoning tests before poisoning anything beyond a response only your own requests would ever read, and prefer demonstrating the primitive against a path/parameter combination unlikely to be hit by real traffic during the test.
- Use only the test-host convention from `host-header-injection` for the poisoning value.

## Reporting bar

Cite both exchanges: the poisoning request (Host-like header naming the test host, answer reflecting it) and the second, independent request to the same path with no poisoning header, whose answer still carries that same host. `judgeCachePoisoning` doubts a report citing fewer than two exchanges, or one where no second clean request to the same path is found — the poisoning half alone, however clean, is not enough.

## References

- PortSwigger Web Security Academy, Web cache poisoning and Cache deception: the unkeyed-input and extension-based-deception methodology this skill follows.
- `host-header-injection` skill: Step 1's full list of Host-like headers, and the shared reflection-sink/test-host convention this skill's poisoning half reuses directly.
