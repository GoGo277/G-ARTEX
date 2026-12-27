---
name: capability-chaining
description: "Invoke this skill on every finding, right after proving it and before moving to the next task: fill in report_finding's grants field accurately so ARTEX's own capability-chaining engine (agent/capability_chain.go, agent/chain_perceptor.go) can compute what to do next, and then actually pursue the suggestion it surfaces (next_action, capability_path) instead of stopping at the first proven bug. This is the single mechanism that turns one modest finding into a maximum-value chain."
---

# Capability chaining: the engine that turns one bug into the bounty that pays for the subscription

A single proven vulnerability is worth something; **the longest real chain of capabilities it opens, pursued to the end**, is worth an order of magnitude more. ARTEX already has a working engine for this — `agent/capability_chain.go`'s `capabilityHops` graph and `agent/chain_perceptor.go`'s per-finding `NextAction` suggestions — but every vuln-class skill in this collection teaches how to *prove one primitive*, not how to feed that proof back into the chain so the next hop gets computed automatically. This skill is that missing link, and it is the direct mechanism behind why a chained finding earns so much more than the sum of its parts in real bounty data (an open redirect alone: a few hundred dollars; the same redirect used as the delivery mechanism for an OAuth token theft: thousands).

## Step 1: know the 15 capability verbs the engine tracks

`read_file`, `write_file`, `read_source`, `read_database`, `write_database`, `request_internal`, `run_script_in_browser`, `read_other_user_data`, `know_credential`, `know_signing_key`, `act_as_user`, `act_as_admin`, `execute_command`, `reach_scoped_service`, `access_scoped_service` (`agent/capability_chain.go`'s `capabilityKinds`). Every vuln-class skill you've already used maps onto one or more of these: a confirmed `lfi`/`file-write-traversal` proof is `read_file`/`write_file`; `sqli`/`nosqli` reading real rows is `read_database`; `ssrf` is `request_internal`; `xss` firing in another user's browser is `run_script_in_browser`; `secrets-and-source-exposure` finding a working login is `know_credential`; a forged JWT from `jwt-auth` is `know_signing_key`; `command-injection` is `execute_command`.

## Step 2: fill in `grants` on every `report_finding` call where you actually proved one

`report_finding`'s `grants` field (`capabilityGrantsSchema` — `agent/tools.go`) takes a list of `{verb, object, holder}`: the verb from Step 1's list, `object` naming exactly what/where ("the admin user table via /api/users", never a password/token/key value itself — say where it's stored, not what it is), and optional `holder` for which identity it works as (defaults to the attacker). **Only grant what you actually saw work this run** — this field is read by the same evidence discipline as everything else in `finding-evidence`; a grant with no real proof behind it corrupts the chain computation for every later step.

This is not optional bookkeeping: `agent/capability_chain.go`'s `capabilityHops` graph and `agent/chain_perceptor.go`'s suggestions are computed **from exactly this data**. A finding reported with no `grants` is invisible to the chaining engine — it proved something but the system has no way to know what, so nothing downstream gets suggested from it.

## Step 3: when a capability is held, pursue the hop the graph already knows about

Once a capability is granted, the engine surfaces a `next_action` (per finding class, e.g. a confirmed file read: "chain file read to inspect app config, signing secrets (.env, framework SECRET_KEY, /proc/self/environ) and test session forgery or RCE") or a `capability_path` (a multi-hop route toward a capability a goal actually needs). The highest-value hops worth actively chasing, by real-world payout pattern:

- `read_file`/`read_source` → `know_signing_key`/`know_credential` → `act_as_admin`: the single most common path to a real account-takeover-grade finding, and exactly what `secrets-and-source-exposure` and `jwt-auth` are built to prove once you're on this path.
- `request_internal` (SSRF) → `know_credential` (cloud metadata) → `access_scoped_service`: the path from a modest-looking SSRF to actual cloud account compromise, which is why the real data shows SSRF's highest earners ($25,000+) are full-credential-reaching, not bare proof-of-concept.
- `execute_command` → `read_database`/`read_file`/`know_credential`: don't stop at "I got code execution" — the application's own config/database access from that shell is usually worth stating explicitly as its own capability, since it's what severity scoring (`report-writing`'s Step 4) actually keys off.
- `act_as_user` → `act_as_admin` via role/mass-assignment testing, or `act_as_user` → `read_other_user_data` via object-ID replay: this is `idor-access-control`'s own territory, triggered the moment any session-holding capability is granted.
- Hops that cross into `reach_scoped_service`/`access_scoped_service` only fire within the task's declared scope — the engine itself won't suggest leaving scope, and neither should you.

## Step 4: know when to stop

Not every hop is worth taking. Stop pursuing a chain when: the next hop would need an action outside the program's scope or policy (check before, not after, per every vuln-class skill's own Boundaries sections), the capability is already enough to state the strongest honest severity (per `report-writing`'s own "don't extend past what's proven" discipline), or continuing would need destructive/persistent access (`command-injection`'s Step 5 no-C2 boundary applies here identically — proving the next capability is read/identify-only, never a foothold).

## Boundaries

- Never grant a capability you didn't personally verify this run — a fabricated or inferred grant breaks the chain computation for every other finding in the task, not just this one.
- Pursuing a suggested hop still means re-reading that primitive's own vuln-class skill (and its Boundaries) before acting — this skill tells you *that* the next step exists and is worth taking, not how to execute it safely.
- A long chain is not an excuse to skip the evidence discipline at any single hop — each step still needs its own bound proof per `finding-evidence`, not just the first and last.

## Reporting bar

No oracle judge scores chaining itself — the bar is structural: every `report_finding` call that proved a capability includes an accurate `grants` entry, and every finding chosen as a stopping point states, honestly, which further hops were theoretically possible but not pursued (scope, policy, or diminishing marginal evidence), rather than silently leaving value on the table or implying a chain that was never actually walked.

## References

- `agent/capability_chain.go`: the `capabilityKinds` verb list and `capabilityHops` graph this skill is built directly from.
- `agent/chain_perceptor.go`: the per-class `NextAction` suggestions (file read, SSRF, SQLi, IDOR, XSS, upload, AI surface) Step 3 is grounded in verbatim.
- `agent/tools.go`'s `capabilityGrantsSchema`: the exact `grants` field shape (`verb`/`object`/`holder`) Step 2 cites.
- `finding-evidence`, `report-writing` skills: the evidence and severity-framing discipline every hop in a chain still has to satisfy on its own.
