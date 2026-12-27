---
name: secrets-and-source-exposure
description: "Invoke this skill when a task finds an exposed .git/.svn directory, source map, source archive, hardcoded or leaked signing/API key, or a leaked/default/weak credential. These are leads (finding_chains.go marks each clue: true), not findings on their own — this skill is the chain-it-or-it's-worth-nothing discipline: what to actually do with each before reporting."
---

# Secrets and source exposure: a clue, not a finding, until it's chained

Finding a `.git` directory, a hardcoded AWS key, or a password in a leaked credential dump is a lead; **what that source, key, or credential actually lets you reach** is the finding. ARTEX's own `agent/finding_chains.go` encodes this explicitly: `exposed_source`, `exposed_key`, and `working_credential` are all marked `clue: true` — the chaining logic itself refuses to treat them as endpoints. Real disclosed-report bounty data confirms this isn't just an internal convention: a bare `exposed .git/config` or a bare "two AWS keys and a database password exposed" report pays **$0–$150**; the same class of finding chained to something concrete — gist.github.com auth bypass via leaked SSH certs ($10,000), a leaked API key leading to a support portal takeover ($1,500) — pays in a completely different range. Reporting the exposure alone wastes the finding.

## Exposed source (`.git`/`.svn`/`.hg`, source maps, source archives)

A `.git` directory left in the webroot, a `.js.map` that un-minifies the bundle, or a downloadable source archive isn't the finding — the finding is whatever you learn once you read it:

1. **Recover it properly, not just the live tree**: `.git` exposure means the *full history* is reachable (`git clone <url>/.git recovered/` where the server serves raw objects, or a dumper tool when it only serves directory listings) — a secret removed from the current code in a later commit is still in history, and history is usually where the real credential lives.
2. **Ingest it** (`ingest_source_surface`, per `finding_chains.go`'s own action text) rather than reading files by eye one at a time — this is exactly what `codeaudit`/`gsc-sast`/`greybox-source` are built to work from once you have it.
3. **What you're actually looking for**: hardcoded credentials or API keys (grep history, not just HEAD — `git log -p --all -S'password'`/`-S'api_key'` style searches), internal hostnames/architecture the public app doesn't reveal, commented-out debug endpoints, and — the highest-value outcome — a dangerous sink the `codeaudit`/`gsc-sast` skills can now analyze with full source instead of guessing black-box.
4. A source map alone (no full repo) still de-minifies client-side logic enough to find hardcoded API keys, internal endpoint names, or client-side auth logic worth attacking (feeds `xss`'s DOM-sink-hunting Step 3 directly).

## Exposed/leaked signing or API keys

A hardcoded JWT secret, a signing key in a leaked config, or an API key found in a JS bundle or a `.env` file is worth nothing in the report until you show what it signs or unlocks:

1. **Identify exactly what the key signs or authenticates** — a JWT HMAC secret: forge a token for another account and show the application accepts it (this *is* the `jwt-auth` skill's own methodology — use it directly once the secret is in hand, rather than treating this as a separate primitive).
2. **An API key**: find which API it authenticates to and what it's scoped to reach — the real $1,500 example above was a leaked API key reaching an admin-capable support portal, not the key's mere existence.
3. **A signing key for anything else** (a session cookie HMAC, a password-reset-token signer, a serialized-data MAC) — forge a value and show the application accepts it, the same proof shape as `jwt-auth`'s token-forgery step, generalized to whatever the key actually signs.

## Leaked or default credentials

A credential found in a breach dump, a default admin password never changed, or one hardcoded in recovered source is worth nothing until it's tried:

1. **Try it on every login surface, administration first** — per `finding_chains.go`'s own action text for this class. A credential that works on a low-value customer-facing login is a different finding than the same credential working on an admin panel.
2. **Stop after the first successful login that proves the point** — this is `credential-stuffing`-adjacent territory; don't spray the credential across accounts you have no reason to test, and never attempt more than the single confirming login on any account not already in scope as a test account.
3. **State what the account can actually do** once logged in — the proof is the access reached, not the login screen accepting the password.

## Boundaries

- Recovering `.git` history and reading it is not the same as publishing it — keep the recovered repository in your own work directory, never in the report body beyond the specific lines that prove the finding.
- A leaked credential is tried on login surfaces to confirm it works, never sprayed across many accounts, never used to pivot into reading real user data beyond what's needed to prove account access, and never used to change anything.
- A forged token or signed value is used to prove acceptance (a successful authenticated request), not to actually act destructively as the impersonated account.

## Reporting bar

None of these three classes has a dedicated impact-oracle judge — they're explicitly leads (`clue: true`) in ARTEX's own chaining model, so the bar is: don't call `report_finding` on the exposure alone. Chase the chain (source → sink, key → forged acceptance, credential → successful login with stated access) and report *that*, citing the exposure as supporting evidence per `finding-evidence`'s `record_fact`/`report_finding` split — the bare exposure is a fact; the thing it unlocks is the finding.

## References

- `agent/finding_chains.go`: the exact `exposed_source`/`exposed_key`/`working_credential` rows (`clue: true`, each with the chaining action this skill expands on) this skill is built directly from.
- `reddelexc/hackerone-reports`: the real bounty gap ($0–$150 bare exposure vs. $1,500–$10,000 chained) cited above.
- `jwt-auth`, `codeaudit`/`gsc-sast`/`greybox-source`, `xss` skills: where each chain actually gets proven once the secret or source is in hand.
