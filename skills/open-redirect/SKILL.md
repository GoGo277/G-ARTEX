---
name: open-redirect
description: "Invoke this skill when the task is authorized offensive testing for open redirect / unvalidated URL redirection: finding every redirect-controlling parameter fast, picking a payload the oracle actually recognizes as a deliberate test, and telling a real finding apart from the app's own expected cross-domain redirects."
---

# Open redirect: fast parameter sweep, a payload the oracle recognizes, one clean proof

A redirect to some other host is a lead; **a redirect to a test host that the application was never already sending anyone to** is the finding. The impact oracle (`agent/impact_oracle.go`, `judgeRedirect`/`opensRedirect`) only accepts a redirect target host matching the convention `(?:[\w-]+\.)*(?:evil|attacker|malicious|hacker).(?:[a-z]+|example.(com|net|org))$` — i.e. a name like `evil.com`, `attacker.example.com`, `malicious.test` — because any other external host could be one the application already trusts, so **always send a payload using one of those literal words**, not a randomly chosen domain, or the proof won't be recognized even when it genuinely works. It also requires the request to carry nothing but ordinary browser headers (no auth token that would make "any account can trigger this" the real story) and refuses the claim if a baseline shows the app already redirects everyone to that same host regardless of input.

## Step 1: sweep every redirect-controlling surface fast

- Query parameters named `url`, `redirect`, `redirect_uri`, `return`, `returnTo`, `next`, `dest`, `destination`, `continue`, `target`, `callback`, `checkout_url`, `image_url` — grep the app's own JS bundles and OpenAPI spec for parameter names actually in use rather than guessing a fixed list, since custom names are common.
- OAuth/SSO `redirect_uri`/`state` parameters — often validated more loosely than a plain login redirect since the app assumes only its own auth flow reaches it.
- Logout flows (`?next=` after logout is a frequently under-tested redirect sink), unsubscribe links, and any "go back" parameter in a multi-step form.
- Header-driven redirects: a `Location` built from a reflected `Referer` or `X-Forwarded-*` value (this overlaps with the `host_header_injection` skill's sink — check that skill's Step for the header angle on the same target).

## Step 2: the payload, and why it has to look like this

Send `evil.com`, `attacker.example.com`, `malicious.test`, or `//evil.com` (protocol-relative, which browsers resolve the same way) as the parameter value — not an arbitrary domain you don't control and not a domain the program's own scope would consider a real callback host. Try the bare host, `https://evil.com`, `//evil.com`, `/\evil.com` (backslash-as-slash, which browsers normalize) and `https:evil.com` (scheme without `//`, which some parsers mis-handle) if the plain form is filtered.

## Step 3: cite the clean proof and the control

1. **The redirect**: the answer's `Location` header (or a client-side redirect — `window.location`, a meta refresh, a `<script>` doing the navigation, which the oracle also recognizes when a `Location` header isn't used) naming the test host.
2. **A clean request**: no header beyond the ordinary ones a browser sends on its own (`Host`, `User-Agent`, `Accept*`, `Connection`, `Sec-Fetch-*`, `Cache-Control`) — an auth token or session cookie on the request undermines the "anyone can trigger this with just a link" story the finding needs, and the oracle treats a request carrying anything else as not proving the general case.
3. **Implicitly required**: no other cited baseline already redirects to that same test host for an unrelated reason (a wildcard subdomain test host the app happens to always bounce through) — if one does, the oracle won't credit the finding, since that's the app's own configured behavior, not an injected redirect.

## Boundaries

- Use only the literal `evil`/`attacker`/`malicious`/`hacker` test-host convention above as the payload — never a domain that could itself be mistaken for a real third party or that you don't fully control, even for a proof-of-concept chain.
- Don't chain into an actual phishing page or credential-harvesting demo beyond what proves the redirect itself fires; a static page confirming the parameter, or no page at all (a DNS-only canary), is enough.

## Reporting bar

Cite the answer whose redirect target (`Location`, or a client-side navigation) is the test host you sent, and confirm the request carried no header beyond ordinary browser ones. `judgeRedirect` doubts a claim with no redirect to another host at all, and refuses outright when nothing cited redirects anywhere off-site; a redirect to a host the app already sends everyone to (shown by a matching baseline) is not credited either.

## References

- PortSwigger Web Security Academy, DOM-based and server-side open redirection: the parameter-sweep and bypass-encoding (backslash, protocol-relative, missing-scheme) techniques Steps 1–2 follow.
- `host_header_injection` skill: the header-driven redirect sink this skill's Step 1 cross-links to.
