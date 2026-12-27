---
name: subdomain-takeover
description: "Invoke this skill when bbot's baddns/baddns_direct/baddns_zone modules (see the bbot-recon skill) have flagged a dangling DNS record, to verify it's a real takeover and not a stale fingerprint, decide whether claiming the resource is even permitted, and frame the impact correctly (parent-domain cookie/CSP trust, phishing, not automatically RCE). Candidate discovery itself belongs to bbot-recon/scopesentry; this skill is what to do once a candidate surfaces."
---

# Subdomain takeover: verify before you claim, and know what the claim actually buys

A CNAME/NS record pointing at a cloud service that no longer resolves to anything live is a lead; **registering that same resource name on the provider and serving content from the victim's own subdomain** is the finding — but a real, unregistered dangling pointer and a transient outage that merely *looks* dangling are easy to confuse, and the fingerprint databases every takeover scanner uses go stale. `bbot-recon`'s `baddns`/`baddns_direct`/`baddns_zone` modules (`bbot -t example.com -p baddns-heavy -n takeover`, per that skill's Recipes) surface the candidates; this skill is the verification and exploitation discipline for what they find, and the honest impact framing the real bounty data shows this class actually earns.

## Step 1: don't trust the scanner's verdict on its own

A dangling CNAME to `something.herokuapp.com`, `something.github.io`, `something.s3.amazonaws.com`, `something.azurewebsites.net`, `something.cloudfront.net`, `something.fastly.net`, or similar is a *candidate*, not a confirmed finding. Before anything else:

1. **Request the subdomain directly** and read the actual response body — a provider's "no such app"/"bucket does not exist"/"repository not found" page confirms the resource is genuinely unclaimed; a generic 404, a maintenance page, or a page with real content means it's not dangling (the scanner's fingerprint is stale, or the resource moved rather than being deleted).
2. **Check whether the provider name itself is even still correct** — baddns' fingerprint list covers dozens of providers and some entries lag behind a provider renaming or retiring a service; cross-check the exact CNAME target's domain against the provider's current documented "unclaimed" response text if the scanner's own match looks uncertain.
3. **Rule out a transient DNS/infra issue** — re-resolve after a few minutes; a record that resolves inconsistently is not the same bug as one that never will.

## Step 2: check whether claiming the resource is even in scope before you do it

This is the one step most takeover reports skip and most programs explicitly care about: registering the dangling resource (creating the GitHub Pages repo, S3 bucket, Heroku app under that exact name) **takes an action on a third-party provider**, not just on the target. Read the program's policy on this specifically:
- Many programs explicitly **permit** claiming it briefly to post a harmless proof page, then releasing it — this is the strongest possible PoC.
- Some programs **forbid** actually registering the resource (liability, or because a previous hunter's claim caused confusion) and want the dangling-record evidence alone, or a request to the provider's own "is this name available" check as proof without full registration.
- When the policy doesn't say either way, treat claiming it as the higher-risk path and prefer proving availability without full registration wherever the provider offers a dry-run/availability-check (many do, exactly because of this scenario) — escalate to full claim-and-release only once the program's own language is checked by `html-injection`/scope-reading discipline, or the operator confirms it's wanted.

## Step 3: when registration is confirmed permitted, claim it minimally and prove, then release

- Register the exact resource name, serve a minimal, clearly-marked PoC page (a canary string, not a defaced-looking page), and confirm the subdomain itself now serves it.
- **State the real impact honestly** — the paid examples in `reddelexc/hackerone-reports` are mostly $750–$3,000 for a bare "I can serve content here," which is accurate: on its own this is content spoofing/phishing-hosting on a trusted-looking subdomain. The impact jumps materially, and should be reported as such, only when you can additionally show:
  - **Cookie scope overlap**: a session or CSRF-relevant cookie set with `Domain=.example.com` (no leading subdomain restriction) is sent to *any* subdomain, including the one you just claimed — confirm by requesting the claimed subdomain and checking whether the victim's cookie arrives, which upgrades this from spoofing to session/CSRF-token theft.
  - **CSP/CORS allowlist overlap**: if the main site's CSP `script-src`/`connect-src` or CORS policy allowlists `*.example.com`, the claimed subdomain is now a permitted script host or an accepted CORS origin — chains directly into the `xss`/`cors-misconfiguration` skills' own methodology, now from a position of full control over the allowlisted origin.
  - **Mail-related takeover (MX/SPF/DKIM dangling records)**: a dangling MX or an SPF record naming a now-unclaimed provider can let you receive or spoof mail for the domain — a distinct, often higher-severity variant worth calling out by name rather than folding into the generic case.
- **Release the claimed resource** once the PoC is captured, unless the program asks you to hold it for their own verification — don't leave a claimed-but-abandoned resource sitting there after the report.

## Boundaries

- Never serve anything beyond a clearly-marked, inert PoC on a claimed resource — no login-form clone, no real-looking content, nothing that could deceive a real visitor who stumbles onto it before the report is triaged.
- Confirm program policy (Step 2) before registering anything; when genuinely unclear and the operator hasn't said, report the dangling-record evidence without claiming rather than guessing wrong on a third-party provider.
- Don't probe or claim resources named in `baddns_zone`'s output that fall outside the task's authorized scope, even if DNS delegation makes them technically reachable from an in-scope parent zone.

## Reporting bar

No oracle judge in ARTEX scores this class by name. Cite: the DNS lookup showing the dangling record, the request to the subdomain showing the provider's own "unclaimed" response (Step 1) or, once claimed, the PoC actually being served from the victim's subdomain (Step 3) — and state plainly which of Step 3's escalation conditions (cookie scope, CSP/CORS overlap, mail record) were actually confirmed versus merely possible, per the `report-writing` skill's own discipline against overclaiming.

## References

- `bbot-recon` skill: the `baddns`/`baddns_direct`/`baddns_zone` detection modules and the `takeover` recipe this skill's Step 1 verifies the output of.
- `reddelexc/hackerone-reports`: the real paid range ($750–$3,000 for bare takeover PoCs) this skill's Step 3 impact guidance is grounded in.
- EdOverflow's `can-i-take-over-xyz` fingerprint catalog: the provider-specific "unclaimed" response text Step 1's cross-check draws from.
- `xss`, `cors-misconfiguration`, `csrf` skills: the escalation chains Step 3's cookie-scope and CSP/CORS-overlap cases hand off to.
