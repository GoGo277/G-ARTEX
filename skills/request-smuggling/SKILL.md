---
name: request-smuggling
description: "Invoke this skill when the task is authorized offensive testing for HTTP request smuggling / desync attacks: Content-Length/Transfer-Encoding disagreements between a front-end proxy and the back-end, response-queue poisoning, and cache/credential-capture escalation. Use ARTEX's RawHTTP desync_probe tool, never nc, a raw socket, or curl, which cannot hold a connection open across exactly the bytes a desync needs."
---

# Request smuggling: desync the connection, poison the next response, prove whose it was

A connection that behaves oddly on a probe is a lead; **a follower request's own answer differing from that same follower's clean baseline, on the connection where a carrier+smuggled pair was just sent ahead of it**, is the finding. The impact oracle (`agent/impact_judges.go`, `judgeSmuggling`) reads this straight from `RawHTTP`'s `desync_probe` tool, which already computes the comparison itself for every framing variant it tries (`BaselineMatch`/`StatusChanged`/`HeadersChanged`/`SkeletonChanged`) and records it against the follower exchange's own ID. Cite that follower exchange and the judge accepts the deviation already computed for it; it refuses only when every cited variant answered its follower exactly like that follower's clean baseline (the framing held), and it doubts a cited exchange that was never part of a registered `desync_probe` run at all (a manually hand-built `raw_wire` attempt, for which the comparison has to be made and argued explicitly instead).

## Step 1: find where a front-end and a back-end might disagree

Any target behind a reverse proxy, load balancer, CDN, or WAF in front of an application server — which is most production targets. The desync primitive exists because HTTP/1.1 defines two ways to say how long a request body is (`Content-Length` and `Transfer-Encoding: chunked`), and when a request carries both, RFC 7230 says reject it, but not every implementation does; if the front-end and the back-end disagree on which header wins, one of them reads past the end of what the other thought was the whole request, and the leftover bytes become the start of the *next* request on that same reused connection.

## Step 2: run `desync_probe`, don't hand-build sockets

```json
{"desync_probe": {
  "carrier":  {"method": "POST", "url": "https://target/", "headers": [...], "body": "..."},
  "smuggled": {"method": "GET",  "url": "https://target/smuggled-marker"},
  "follower": {"method": "GET",  "url": "https://target/"}
}}
```

The tool establishes a clean baseline for the follower on its own connection first, then compiles and tries the standard framing-disagreement variants (`cl_te`, `te_cl`, `te_obf_vtab`, `te_obf_tab`, `te_obf_space_colon`, `dual_cl`) in Go, sends carrier+smuggled then the follower on one shared keep-alive socket, and reports the deviation for each. Use `smuggled_host` to force a different `Host` header on the smuggled request alone (for probing an internal vhost behind the same front-end) while the socket itself stays pinned to the carrier's external origin — never change the pinned URL itself to an internal hostname, or the connection target changes along with it. Never emulate this with `nc`, a raw socket, or sequential `curl`: the whole primitive depends on the exact byte boundary between what's sent as the carrier and what's sent as the smuggled follow-on landing on one unbroken connection, which only a tool built for byte-exact framing can guarantee.

## Step 3: read the result and confirm ownership of the poisoned response

A deviation alone (the follower's status/headers/skeleton changed) is the lead. To turn it into a confirmed finding, show the poisoned response actually belongs to someone else's request, not just that it looks different:

- **Response-queue poisoning against another client**: if the target is used concurrently (a shared staging environment, or production with the program's explicit permission), a genuinely desynced connection can cause a different, real user's next request to receive your smuggled response, or your next request to receive theirs — evidenced by content (a session token, a different user's data) appearing somewhere it shouldn't, never by assumption.
- **Self-contained proof without touching another client**: smuggle a request whose answer carries an unambiguous marker (a distinctive path or querystring you chose) and show that marker's effect lands in the *follower*'s answer instead of being a separate, independent response — this is exactly what `desync_probe`'s own skeleton/status comparison is built to catch, and is the safer way to confirm the primitive without needing live victim traffic.
- **Escalation once the primitive is confirmed**: credential/session capture (smuggling a request that causes the next real user's cookie or `Authorization` header to be reflected into a response you control), cache poisoning (chain into the `cache_poisoning` oracle class by smuggling a request whose poisoned response then gets cached for the real path), and WAF/auth bypass (smuggling past a front-end's own request inspection, which only sees the carrier, into a back-end that executes the hidden second request). Treat each escalation as its own proof requirement — don't report "can poison the cache" from the desync primitive alone without actually showing the poisoned response get served to a second, independent request.

## Boundaries

- Never run a desync probe against a target with real concurrent user traffic unless the program's scope explicitly permits testing against production, and prefer a self-contained marker-based proof (Step 3's second bullet) over anything that risks touching another client's session.
- Stop at the first clean confirmation of the primitive — repeating every variant against every endpoint once one is confirmed just adds load without adding proof.
- A `dual_cl`/obfuscation variant that corrupts the connection pool (visible as a wave of unrelated errors on the target) is a sign to stop immediately and report what was seen, not to keep probing through it.

## Reporting bar

Cite the follower exchange ID that `desync_probe` recorded for the variant that deviated — the judge looks that exact exchange up in its own registry of what the tool computed for it. `judgeSmuggling` refuses only when every cited variant's follower matched its own clean baseline (the probe ran cleanly, the framing held), and doubts a cited exchange that was never part of a `desync_probe` run at all, which is not a contradiction, just a case the judge can't check mechanically — state the comparison explicitly in the report instead.

## References

- PortSwigger Web Security Academy, HTTP request smuggling: the CL.TE/TE.CL/TE.TE taxonomy and response-queue-poisoning confirmation methodology this skill follows directly.
- James Kettle, "HTTP Desync Attacks: Request Smuggling Reborn" and "Browser-Powered Desync Attacks": the obfuscated-TE variant catalog `desync_probe`'s variant set implements, and the client-side desync angle for browser-triggered smuggling beyond the server-to-server case this skill covers.
