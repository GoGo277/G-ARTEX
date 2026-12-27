---
name: report-writing
description: "Invoke this skill when drafting the human-readable write-up for a confirmed finding (the update_finding_report text, or any report destined for HackerOne, Bugcrowd, Intigriti or a direct disclosure) — title, structure, impact narrative, severity justification and tone. Use it after finding-evidence has already bound proof; this skill is about how persuasively and clearly a true, already-proven claim is communicated, never about inflating what it claims."
---

# Report writing: the same true finding, written so it gets triaged fast and paid fairly

A confirmed finding with bound evidence is necessary; **a write-up a triager can read once, reproduce without guessing, and rate correctly on the first pass** is what actually gets it accepted, prioritized, and paid well. Across the thousands of publicly disclosed reports on HackerOne's Hacktivity and Bugcrowd's Crowdstream, the ones that triage fastest and pay best share a recognizable shape — not because of clever wording, but because they remove every reason for a triager to ask a follow-up question or doubt the severity. This skill is about that shape. It is never about claiming more than `finding-evidence` already proved: every sentence here has to trace back to bound evidence, exactly as `update_finding_report`'s `evidence_quotes` already requires verbatim, bound lines — this skill is how to arrange true claims persuasively, not how to make a weaker finding sound stronger than it is.

## Step 1: a title that names the exact mechanism and variant, not just the class name

Pulling the top-paid titles per class from a 15,000-report public HackerOne dataset (`reddelexc/hackerone-reports`) shows a consistent pattern that corrects a common assumption: most high-bounty titles do **not** dramatize the consequence — they name the **exact endpoint/parameter/feature** and the **precise variant** of the bug:

- `SQL Injection in report_xml.php through countryFilter[] parameter` ($25,000) — the file and the exact parameter, not "SQL injection vulnerability."
- `Server Side Request Forgery (SSRF) via Analytics Reports` ($25,000), `Full Response SSRF via Google Drive` ($17,576), `Blind SSRF to internal services in matrix preview_link API` ($6,000) — the variant (`Full Response`, `Blind`) and the exact feature, every time.
- `Stored XSS in markdown via the DesignReferenceFilter` ($16,000), `Time-Based SQL injection at city-mobil.ru` ($15,000) — variant first, then location.
- `Arbitrary file read via the bulk imports UploadsPipeline` ($29,000), `Steal private objects of other projects via project import` ($20,000) — plain-language description of what was read/stolen and through which feature, with no class jargon at all in some of the very highest earners.

The weaker titles in the same dataset (`open redirect in rfc6749`, generic `$1,000–$3,000` entries) are weak for being *too generic about the location*, not for failing to state an impact — "which library/endpoint/parameter" carries more signal to a triager than a dramatized consequence clause does. State the consequence explicitly in the title only when a genuine escalation chain is proven beyond the base primitive (`CSRF leads to Kubernetes cluster compromise`, `Open Redirect leak of authenticity_token lead to full account take over` — both real, both chained, both earning accordingly) — see Step 3. A base-class finding with no further chain gets a precise, mechanism-naming title, not an inflated one.

If the proven consequence is modest, say so precisely (`Stored XSS in profile bio field (self-XSS only; requires the victim to view their own profile)`) rather than defaulting to a bare class name that undersells the specificity, or a dramatized clause the body won't back up.

## Step 2: the structure every fast-triaged report uses

1. **Summary** — two or three sentences: what the bug is, where it is, what it lets an attacker do. A triager should be able to stop reading here and already know the severity class.
2. **Steps to reproduce** — numbered, copy-pasteable, assuming nothing about what the triager already knows. State the exact endpoint, method, parameter, and payload; include the literal request (or a `curl` equivalent) rather than describing it in prose ("I sent a request with the payload in the name field" reproduces nothing; the actual request does). Every step here must correspond to a bound `proof`/`verification` exchange — don't describe a step you didn't actually bind.
3. **Proof of concept** — the evidence itself: the exact response line(s) proving the claim (`evidence_quotes`, verbatim), and, where the finding is visual (XSS firing, a UI spoof, a rendered PDF), describe precisely what the screenshot/export would show so a triager without ARTEX's own tooling can still verify by eye.
4. **Impact** — see Step 3 below; this is almost always the section that decides the payout, not the technical steps.
5. **Remediation** — a concrete, specific fix (the exact header to add, the exact parameterization to use, the exact library function that would have prevented it), not a generic "please sanitize input."
6. **Severity** — see Step 4; state it plainly and justify it, don't make the triager compute it themselves.

## Step 3: impact — the section that actually gets a finding paid, not just accepted

The single most common gap between a report that gets "Informative"/low-bounty and one that gets paid well is a vague impact paragraph ("this could lead to serious consequences") versus a concrete one. Write the impact as a **specific scenario with a specific victim and a specific consequence**: "An attacker who gets any user to view a crafted profile page steals that user's session cookie and can take over their account, including changing their email and payment details" — not "this could allow an attacker to compromise user accounts." State:

- **Who is affected** (any visitor, only admins, only users who click a link) — this directly drives severity.
- **What they lose** (account takeover, data disclosure of which specific data, funds, service availability) — name the actual data/capability reached, from the evidence, not the category's worst-case.
- **How much interaction it needs** (nothing, one click, a believable social-engineering step) — low-interaction is worth stating explicitly, since triagers weight this heavily and a report that doesn't mention it gets asked about it, costing a round-trip.
- **Chaining, if proven** — if this finding combines with another confirmed finding for greater impact (an open redirect that makes a CSRF deliverable, an XSS that defeats a CSRF token, a host-header injection that enables the cache-poisoning you also found), state the chain explicitly and cite both findings' evidence. This is exactly the escalation logic ARTEX's own `agent/finding_chains.go` encodes (e.g., its `headless_renderer` row recognizing that HTML injection into a PDF/screenshot renderer is a materially bigger finding than plain HTML injection) — write the report at the level of the *chained* impact when the chain is actually proven, not at the level of the weakest link.

Never extend the scenario past what the evidence shows. "This proves account takeover of the test account; the same primitive would apply to any account whose profile page a victim views" is honest. "This is a critical vulnerability affecting the entire platform" with no second account or chained proof is not — state the scope you actually tested, and say explicitly if you believe (but did not prove) it generalizes.

## Step 4: severity — state the CVSS vector or VRT mapping, don't make the triager guess

- **HackerOne and Intigriti** score primarily on CVSS (3.1 or 4.0 depending on the program). Give the full vector string (e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N`) and a one-line justification per metric that matters (why `UI:R` not `UI:N`, why `S:C` if it crosses a security boundary like a sandboxed renderer or a different privilege level). A self-scored vector that matches the program's own triager scoring on the first pass avoids a severity dispute that otherwise costs days.
- **Bugcrowd** scores by VRT (Vulnerability Rating Taxonomy) category/subcategory, not raw CVSS — name the exact VRT path if known (e.g. "Server-Side Injection > SQL Injection") rather than only a CVSS score.
- Justify from the actual proven impact (Step 3), not from the vulnerability class's theoretical ceiling — a blind SQLi with confirmed read-only data extraction from a non-sensitive table scores differently than one confirmed to reach credential tables, and the report should say which was actually shown.

## Step 5: tone — professional, concrete, no padding

- No alarmist language ("CRITICAL!!!", "this is extremely dangerous") — let the CVSS score and the impact scenario carry the weight; a triager discounts hype reflexively.
- No apologizing for or complaining about possible duplicates, no begging about bounty amount, no mention of how long the finding took — none of this helps triage and all of it reads as unprofessional in a space triagers read hundreds of reports in.
- Keep steps-to-reproduce terse and mechanical; keep the impact paragraph the one place that reads like prose, since it's the one place persuasion matters.
- Hedge exactly as much as the evidence warrants and no more: "confirmed" when bound and verified, "likely" only when stated as an inference and labeled as such — this mirrors `finding-evidence`'s `confidence=observed|inferred` distinction directly in the prose.

## Step 6: preempt the common rejection reasons in the write-up itself

- **"Not applicable / out of scope"** — state plainly, near the top, that the asset and finding fall within the program's published scope (name the specific scope rule if the program's policy is ambiguous about it).
- **"Self-XSS" / "requires unlikely interaction"** — if the primitive requires the victim to take an action, state exactly what action and why it's plausible (a link shared in a support ticket a victim's teammate opens, not "if the admin somehow runs this in their own console").
- **"Already known / duplicate"** — nothing to do in the write-up itself beyond being specific enough (Step 1's title) that a triager comparing against open duplicates can tell this is the same root cause quickly rather than re-investigating from scratch, which cuts both ways in your favor if it genuinely is new.
- **"Informative / no impact shown"** — this is Step 3's entire purpose; a report that reaches this stage almost always has a Steps-to-Reproduce section but no concrete Impact paragraph.

## Boundaries

- Every claim in the write-up must trace to bound evidence (`finding-evidence`'s `proof`/`verification` traffic) — this skill never justifies a stronger claim than the evidence shown; it only justifies writing the true claim more clearly.
- Don't copy specific sentences or structure verbatim from any single real disclosed report — borrow the general shape (title convention, section order, impact-scenario framing) that's common across many public write-ups, not one particular author's wording.
- State scope/tested-surface honestly (Step 3's last paragraph) — never imply a wider blast radius than what was actually tested.

## Reporting bar

No oracle judge scores prose quality — the bar here is a different one: does the write-up let a triager reproduce the finding without a follow-up question, and does its impact section state a specific, evidenced scenario rather than a generic severity claim. Pass the final text through the same discipline `finding-evidence` already requires of `update_finding_report`'s `evidence_quotes`: verbatim, bound, and never exceeding what was actually proven.

## References

- HackerOne Hacktivity (publicly disclosed reports) and Bugcrowd Crowdstream: the structural conventions (title shape, section order, impact-scenario framing) this skill generalizes from, without reproducing any single report's specific wording.
- `reddelexc/hackerone-reports` (15,316 real disclosed reports: program, title, bounty, upvotes, vulnerability class): the actual title patterns Step 1's examples are pulled from, sorted by real bounty per class — this is measured signal, not a guess at what a good title looks like.
- HackerOne's own Hacker101 "How to write a good vulnerability report" guidance and Bugcrowd's submission guidelines: the severity-justification and scope-confirmation conventions in Steps 4 and 6.
- FIRST.org CVSS 3.1/4.0 specification: the vector-string justification Step 4 follows.
- `finding-evidence` skill: the evidence-binding discipline this skill's every claim must trace back to.
