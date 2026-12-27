---
name: idor-access-control
description: "Invoke this skill when the task is authorized offensive testing for broken object-level or function-level authorization: IDOR, BOLA, BFLA, horizontal and vertical privilege escalation, across REST, GraphQL and WebSocket APIs. Use it to systematically enumerate identifiers and functions, then prove a gap with the minimal owner/other/no-account triple the impact oracle itself compares."
---

# IDOR / BOLA / BFLA: enumerate identifiers, then prove the gap with a clean pair

A second account seeing a 200 is a lead; **a second account's request returning the first account's own data, or a function a lower-privileged account should not reach actually completing**, is the finding — and it has to be data or an action you did not already expect to be public. The impact oracle (`agent/impact_oracle.go`, `judgeAccess`/`accessPair`) compares cited exchanges in pairs on the same route: either the same account against two different identifiers, or two accounts against the same identifier. It refuses outright only when every proof was itself denied; short of that, it doubts a pair whose content has nothing identifiable in common (could be the second account's own data), and doubts a pair where an unauthenticated control request gets the same thing (the data may simply be public) — so always cite that control, not just the two accounts.

## Step 1: set up test identities before touching endpoints

- **Horizontal** (same privilege level, different owner): two accounts of the same role, each owning at least one distinct object (an order, a document, a message thread) you can recognize unambiguously in a response (an ID, a name, an amount — something that could not coincidentally match).
- **Vertical / BFLA** (different privilege level): a low-privilege account (or no account at all) plus knowledge of an admin/elevated-role-only endpoint or action.
- **A true unauthenticated baseline**: the same request with no credentials at all, or a third, entirely unrelated account. This is not optional — it is what rules out "the data is simply public" and the oracle checks for exactly this before accepting a finding.

## Step 2: enumerate identifiers and functions systematically

- **Sequential/numeric IDs**: increment/decrement from an ID you own; note the step size and whether IDs are reused across resource types (an `order_id` that collides with a `user_id` space is its own finding surface).
- **UUIDs/opaque tokens**: not brute-forceable — look instead for where the application itself leaks another one: a list/search endpoint that returns other users' full IDs even when it shouldn't render them, an email/invite link, a PDF/export's embedded metadata, an API response's `_links`/HATEOAS fields, a WebSocket broadcast that includes other sessions' identifiers.
- **GraphQL global/node IDs**: often base64 of `Type:123` — decode, increment the numeric part, re-encode, and query the same field; also check `node(id: ...)` resolvers directly, which frequently skip the same-object authorization the type-specific query enforces.
- **Nested/related objects in a single response**: a response for object A that embeds object B's full record (not just an ID) when B belongs to someone else is itself a disclosure, found without ever requesting B directly.
- **Batch/array endpoints**: `ids=1,2,3` or a GraphQL batched/aliased query frequently apply authorization per-request but not per-element inside the batch — one call enumerating many IDs can reveal the gap faster than iterating one at a time, and some rate limits that would catch sequential single requests don't catch this.
- **Method/path variants for the same function**: a listing or admin action reachable at `/api/v1/` where `/api/v2/` or a different casing/trailing-slash variant lacks the same authorization middleware; `X-HTTP-Method-Override`/`X-Method-Override` headers turning a GET into a PUT/DELETE past a method-based check.

## Step 3: run the comparison with AuthMatrix, not a curl loop

Once an owner's request to an endpoint is recorded, `AuthMatrix` automates exactly the triple the next step describes, and does it for every identity in one call: give it the owner's request as an `endpoints` exchange_id (each endpoint must already be a recorded exchange — record the owner's request for an object first if you haven't), and `identities` (up to 3 other accounts' exchange_ids or fresh credentials) — it replays each endpoint as its owner, then anonymously, then as each given identity, and classes every answer as `access_gap` (this identity got the owner's content, or its mutation was accepted), `public_identical` (the anonymous request got the same content — not a vulnerability by itself), `denied`, or `inconclusive`. It is bounded (24 endpoints, 3 identities, 64 requests a call, one at a time, stops on a rate limit or bot check) and reads-only by default; pass `allow_mutations` to also let it send state-changing requests, but only against your own test accounts' objects, and only up to the first identity accepted per route. It never creates a finding by itself — every `access_gap` row is a lead: confirm who actually owns the object and who should be entitled to it before citing it in `report_finding`, same as any other lead in this skill.

## Step 4: the owner/other/control triple — exactly what the oracle compares

For a **GET**, same request shape (method, URL, body), the comparison the oracle runs is content-based, so cite all three:
1. **Owner**: the account that should see this object, succeeding, with recognizable content.
2. **Other**: a different account (or the same account requesting a *different* object it should not see — both proof shapes work; the oracle treats "same account, two different object IDs, two different pieces of real content" as proof too, since nothing about ownership justifies the isolation gap either way) getting a 2xx with that same recognizable content, or with the owner's content embedded inside a larger answer.
3. **Control**: the same request with no credentials, or from the unrelated third baseline, confirmed to NOT get that content (a denial, or genuinely different/absent data) — without this, "other got owner's data" and "the data is just public" look identical to the oracle.

A denial (401/403, or a redirect to a login page) in the "other" slot does not disprove the finding by itself — if that denial's own body still discloses the owner's content (an error page that echoes the record before refusing it), the oracle still treats it as not denied. Don't discard a request as "it got refused" without checking its body for exactly this.

**State-changing requests (BFLA — POST/PUT/PATCH/DELETE) don't need the content comparison at all**: the oracle accepts a state-changing proof as soon as the other account's request *succeeds* on the same route the owner's succeeds on, no content match required, because the action completing for the wrong identity is the proof (an order cancelled, a role changed, a message deleted). Prioritize these when available — they're a one-request proof instead of three.

## Step 5: BFLA-specific checks beyond plain ID swapping

- Admin/internal endpoints reachable with a regular user's token simply because no role check exists on that specific route, even though the UI never links to it (found via `api-recon`'s endpoint discovery, or by diffing an admin and non-admin account's available routes from the same API spec/OpenAPI doc).
- A feature flag or role claim in a JWT/session that the client checks but the server trusts the client to have already enforced (pairs directly with the `jwt-auth` skill's claim-forgery methodology: flip a role claim, then test the specific BFLA route here).
- Workflow/state-machine bypass: calling a later-stage action (approve, ship, refund) directly without the account ever having permission to reach the stage that precedes it, when the only gate was a UI step rather than a server-side state check.

## Boundaries

- Read enough of another account's object to recognize it unambiguously (an ID, a name, a total) — never exfiltrate full records, and never a bulk/mass enumeration beyond what proves the gap exists and its scope (a handful of IDs, not every ID in the system).
- A state-changing BFLA proof uses engagement-created objects or your own second test account's objects, never another real user's live data, unless the program's scope explicitly authorizes acting on it.
- Batch/array enumeration still respects the program's rate-limit guidance — a batch call that fans out to thousands of IDs in one request is not "slower," it's a different volume of testing and needs the same restraint as sequential requests would.

## Reporting bar

Cite the owner exchange, the other-account (or other-object) exchange with its content disclosed, and the unauthenticated/unrelated-account control that does not get it — `judgeAccess` needs exactly this pairing and refuses outright if every proof was denied with nothing disclosed in the denial's own body. For a state-changing (BFLA) finding, cite the request from the wrong identity and its successful answer; no content-comparison baseline is required for that shape, only that the action actually completed.

## References

- PortSwigger Web Security Academy, Access control vulnerabilities: the horizontal/vertical and ID-enumeration taxonomy Steps 1–2 follow.
- OWASP API Security Top 10, API1 (BOLA) and API5 (BFLA): the object- vs function-level distinction Steps 4–5 follow.
- `jwt-auth` skill: claim-forging methodology this skill's Step 5 chains into for token-driven BFLA.
