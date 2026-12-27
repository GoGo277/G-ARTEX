---
name: jwt-auth
description: "Invoke this skill when the task is authorized offensive testing of JWT-based authentication or authorization: algorithm confusion (RS256-to-HS256, alg:none), kid/jku/x5u header injection, embedded JWK, weak HMAC secrets, and the forged-token-accepted proof bar. Use it whenever a target issues or verifies a JSON Web Token, not only on a classic login flow — API keys, SSO assertions, password-reset links and WebSocket auth tickets are frequently JWTs too."
---

# JWT attacks: forge or recover the signature, then prove it was accepted

A token you can decode, or a secret you cracked, is a lead; **a request bearing a token you forged or modified, that the target treated as valid where an invalid one would have been refused**, is the finding. The impact oracle (`agent/impact_judges.go`, `judgeJWT`) checks this directly: it looks at every cited proof that carries a token, and calls the finding refused only if every one of them was denied exactly the way a baseline with no token, or an invalid one, was also denied on the same route. A 403 alone does not refuse it — the oracle treats a 403 whose body talks about privilege/role as the token having been accepted and evaluated, not rejected; only a 401/403 that reads like "invalid token" on both the proof and a same-route baseline counts against you.

## Step 1: read the token before touching it

Decode header and payload (base64url, no library needed: `header.payload.signature` split on `.`). Note: `alg`, `kid`, `jku`/`x5u`/`jwk` (any of these means the server fetches or embeds a key, not just uses a fixed one), `typ`, and every claim that looks like identity or authorization (`sub`, `role`, `scope`, `tenant`, `aud`, `exp`/`nbf`, any app-specific `is_admin`/`permissions`). A short or missing `kid` with multiple services sharing one token format is worth noting for Step 3.

## Step 2: algorithm confusion

1. **`alg: none`.** Set the header's `alg` to `none` (or a case/whitespace variant — `None`, `NONE`, `nOnE` — some libraries compare case-sensitively and some don't normalize), drop the signature segment entirely (token ends `.` with nothing after, or omit the final segment and trailing dot per library quirk), and re-submit with the claims you want (your own `sub`, an elevated `role`). Libraries built on old `jsonwebtoken`/`pyjwt` defaults or that trust a client-supplied `alg` are the classic target; most current defaults reject this, so a failure here is expected and not itself informative — only an acceptance is.
2. **RS256 → HS256 key confusion.** When the server signs with RS256 (asymmetric: a private key signs, the matching public key verifies) but the verification code calls a generic "verify with this key" function without pinning the algorithm, you can get it to verify an **HS256** token using the **public key's own bytes** as the HMAC secret. Obtain the public key (a `/jwks.json`/`/.well-known/jwks.json` endpoint, a certificate the TLS handshake or an API response exposes, or the public key embedded in a `jku`-fetched JWK Set), normalize its exact byte representation (PEM with/without headers and trailing newline, DER, or the raw modulus — try each, since the HMAC secret must match byte-for-byte), then forge a token with `alg: HS256`, your claims, and sign it with that key as the HMAC secret. This is strong, direct proof: nothing except the deliberate key confusion explains the target accepting a token you alone signed.

## Step 3: header-driven key injection

- **`kid` injection.** If `kid` selects which key verifies the token (a filename, a database key, a JNDI/LDAP lookup in older Java stacks), try: a path-traversal `kid` pointing at a predictable file with known content to use as the HMAC secret (`kid: "../../../../dev/null"` signed with an empty-string secret is the classic zero-byte case; any world-readable file with known bytes works the same way), SQL injection in `kid` if it feeds a lookup query (`kid: "nonexistent' UNION SELECT 'attacker-known-secret"` — confirm with the `sqli` skill's methodology first, then chain), or command injection if `kid` reaches a shell. Any of these ends the same way: sign with the key you forced the server to use.
- **`jku`/`x5u` redirection.** These headers tell the verifier to *fetch* the key set/certificate from a URL the token itself names. Point it at a JWK Set (or cert) you host, containing a key you generated, and sign the token with your own private key — if the server fetches and trusts whatever `jku`/`x5u` says without pinning it to an allowlisted host, this is a direct forgery. This is also an SSRF sink: apply the `ssrf` skill's Step 2–3 methodology to the fetch itself (internal-address redirection, DNS rebinding) if the host isn't attacker-hostable for the engagement.
- **Embedded `jwk`.** Some libraries accept a public key embedded directly in the unprotected header (`jwk` claim) and verify against it — generate your own keypair, embed the public key in the header, sign with the matching private key. If accepted, the server never checked that the embedded key is one it actually trusts.

## Step 4: weak or default secrets

HMAC (HS256/384/512) tokens are only as strong as the secret. Extract the signing input (`header.payload`) and the signature, then brute-force with a wordlist tool (`jwt_tool -C -d wordlist.txt`, hashcat mode 16500) — check common/default secrets first (`secret`, the app name, a value visible in a public repo or `.env.example`, a framework's documented default) before a full dictionary run. A cracked secret is strong proof on its own (regenerate the original token with a modified claim and show it verifies), but still cite the request where the forged token was accepted, not just the cracked secret.

## Step 5: claims worth forging once you can sign (or confuse) a token

Prefer a minimal, clearly-authorized change over maximum claims: flip a role/permission claim, change `sub` to another account's identifier (chains into IDOR — cite the resulting access the same way the access-control oracle expects: the owner's data appearing for the forged identity), or extend `exp` on an otherwise-expired or short-lived token (password reset, email verification, a WebSocket ticket) to test whether expiry is actually enforced server-side or only by the client. Don't forge claims beyond what proves the primitive — a role flip to "admin" that then immediately accesses one admin-only endpoint is the finding; using that access further is a separate authorization question requiring separate authorization.

## Boundaries

- Prove the forgery with the minimum claim change needed (role/sub/exp), on the fewest requests needed — repeated brute-force attempts against a login/verify endpoint should respect the program's rate-limit guidance.
- A secret recovered by cracking is reported as "a weak secret allowed forgery," never pasted in full into a public-facing report; state in evidence that it was recovered and regenerate the PoC token from it, consistent with not handing out working credentials in a write-up.
- `jku`/`x5u` SSRF chaining follows the `ssrf` skill's boundaries (engagement-scoped internal probing only).
- Don't pivot a successfully forged admin token into broader account/data access beyond what proves the class — that needs its own authorization, same rule the `ssrf` skill states for metadata credentials.

## Reporting bar

Cite the request carrying the forged/modified token and its answer, plus a same-route baseline (no token, or the original/invalid token) that the target denied differently — in status, in `Location`, or in content. `judgeJWT` checks exactly this pairing: a 403 whose body talks about privilege, or any outcome that differs from how an invalid token is denied on the same route, both count as accepted. A token that only got the *same* denial an obviously-invalid token gets proves nothing, however the forgery was constructed.

## References

- PortSwigger Web Security Academy, JWT attacks: the alg-confusion, kid-injection and jku/jwk taxonomy Steps 2–3 follow.
- OWASP JWT Cheat Sheet: secret-strength and claim-validation guidance behind Steps 4–5.
- `ssrf` skill: the fetch-confusion methodology this skill's Step 3 (jku/x5u) chains into.
