---
name: nosqli
description: "Invoke this skill when the task is authorized offensive testing for NoSQL injection: sending a query operator in place of a scalar value against MongoDB-style (and similar document-database) backends, auth bypass and blind data extraction, and proving the bypass with the exact baseline pairing the impact oracle requires."
---

# NoSQL injection: an operator instead of a value, proven next to a baseline that failed

A field that accepts a JSON object instead of a string is a lead; **an operator sent in place of a scalar value that *succeeds*, next to a baseline on the same route sending a plain value that was refused** is the finding. The impact oracle (`agent/impact_injection.go`, `judgeNoSQLi`) can't use the generic single-value diff the SQLi judge uses, because turning a field into an operator changes *which key is present* in the request, not just a value — so it instead looks for the operator proof directly and requires a same-route baseline that a plain value did not get past. Citing the operator bypass alone, with no plain-value baseline shown failing, gets a doubt, not a finding — a route with no auth check at all would make the operator bypass trivially true but uninteresting.

## Step 1: find where a scalar field reaches a document-database query

Login forms and any `find`/`findOne`-style lookup (a username/password check, an API key lookup, a password-reset token check) are the highest-value targets — MongoDB (and other document databases with similar query syntax) let a client-supplied JSON body or parsed bracket-form field become part of the query object itself when the backend doesn't enforce that the field is a plain string before use.

## Step 2: send an operator where a scalar value belongs

- **JSON body**: `{"username": "admin", "password": {"$ne": null}}` or `{"$gt": ""}` in place of the expected string — this works when the backend passes the parsed body's values straight into a query filter without a type check.
- **Bracket-encoded form field** (when the body is sent as a form, not JSON, but the framework still parses bracket notation into nested objects): `password[$ne]=1` or `username[$regex]=^adm`.
- Operators worth trying beyond `$ne`: `$gt`/`$gte`/`$lt`/`$lte` (range bypass), `$regex` (pattern-match bypass, and a powerful blind-extraction primitive — see Step 3), `$in`/`$nin` (array membership), `$exists` (field-presence check, useful for confirming a field name blind), `$where` (full JavaScript expression evaluation on some MongoDB configurations — treat this one as a potential path to RCE on the database server itself, not just an auth bypass, and escalate carefully).

## Step 3: blind extraction via `$regex`, when there's no error-based or auth-bypass signal

`$regex` lets you test a hypothesis about a field's value character-by-character without needing a visible error: `{"password": {"$regex": "^a"}}`, then `"^ab"`, and so on, reading success/failure (login succeeds vs. fails, or any other observable difference) as the oracle — the same bisection discipline as blind SQLi, just with a different operator shape. `$where` with a JavaScript boolean expression (`{"$where": "this.password.length == 8"}`) is an alternative blind channel on backends that still allow it.

## Step 4: cite the exact pair the oracle needs

1. **The operator proof**: the request sending `{"$ne": null}` (or another operator) in place of the scalar, and the answer showing it succeeded (a 2xx, a login session established, data returned).
2. **The baseline**: the *same route*, with a plain, wrong value in that field, that the target refused. Without this, "the operator got through" and "this route has no auth check at all" look identical to the oracle — the baseline is what shows the operator specifically is what defeated the check.

## Boundaries

- Use `$where` (arbitrary JavaScript evaluation) only as a detection/confirmation probe (a boolean length/pattern check) — never as a path to running code on the database server without the program's explicit authorization for that escalation.
- Blind `$regex` extraction of another user's actual password hash or token is a real compromise; extract only enough to prove the primitive (a few characters, or a length) rather than exfiltrating a full credential.

## Reporting bar

Cite the operator-bearing request and its successful answer, and a same-route baseline sending a plain value that the target refused. `judgeNoSQLi` doubts a report with no recognizable operator cited at all, refuses outright when every cited operator attempt was itself refused or empty, and doubts an operator bypass with no refused plain-value baseline on the same route — all three need fixing before the claim is credited.

## References

- PortSwigger Web Security Academy and HackTricks, NoSQL injection: the operator-substitution and `$regex`/`$where` blind-extraction techniques this skill follows directly.
- `sqli` skill: the same blind-bisection discipline, applied here to `$regex` instead of a boolean/time-based SQL condition.
