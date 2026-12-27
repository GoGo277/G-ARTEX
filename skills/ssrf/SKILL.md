---
name: ssrf
description: "Invoke this skill when the task is authorized offensive testing for server-side request forgery: any parameter, webhook, URL importer, PDF/image renderer, or link-preview feature that makes the target fetch a URL you influence. Covers cloud metadata endpoints across AWS/GCP/Azure/Alibaba/DigitalOcean, URL-parser confusion and filter-bypass encodings, protocol smuggling (gopher/dict/file) for internal port probing, and blind SSRF via out-of-band callback."
---

# SSRF: find the fetch, confirm it reaches inside, prove what it reaches

A request that 200s differently for a reachable-looking host than an unreachable one is a lead; **cloud credentials, an internal service's banner, or a recorded out-of-band callback from the target's own IP** is the finding. The impact oracle (`agent/impact_oracle.go`, `judgeSSRF`) never refuses an SSRF claim outright — the answer's own status and body can simply be an internal service's own, so there is no "the target rejected it" counter-evidence to produce — but it never shows one either without a recognizable internal-service signature, a callback, or a boolean pair against a baseline that got nothing. Report only what the cited traffic actually contains.

## Step 1: find every fetch the target makes on your behalf

Not just an obvious `url=` parameter: webhook/callback URL registration, avatar or image import by URL, PDF/document generation that renders a remote URL or embedded `<iframe>`/`<img>`, link-preview/unfurl features (chat apps, "share" buttons), SSO/OAuth metadata or JWKS `jku`/`x5u` URLs, SAML `Issuer`/metadata URLs, XML `xi:include`/schema `xsi:schemaLocation` fetches alongside XXE, server-side PDF-to-image or screenshot services, import-from-URL in file upload, and any field that accepts a hostname, IP, or URL and the backend later connects to it (health checks, "test this webhook", DNS-over-HTTP proxies). A `codeaudit`/`gsc-sast` pass for `requests.get`, `http.Get`, `urllib`/`curl_exec`/`fetch(` fed by request-derived input finds these faster than black-box guessing on a large app.

## Step 2: confirm it reaches inside, cheapest signal first

1. **Direct cloud metadata, same request.** Point the parameter straight at the metadata service for the cloud the target's infrastructure clues (response headers, error pages, `codeaudit` findings) suggest, and read the body back in the same response:
   - AWS: `http://169.254.169.254/latest/meta-data/` (IMDSv1); if IMDSv2 is enforced the app itself must carry a `X-aws-ec2-metadata-token` it fetched server-side — you cannot add that header from outside, so IMDSv2-only targets need Step 4's protocol tricks or a genuinely blind proof instead.
   - GCP: `http://169.254.169.254/computeMetadata/v1/` or `http://metadata.google.internal/computeMetadata/v1/` — GCP requires the `Metadata-Flavor: Google` header, which again only a server-side fetcher can add; a target that lets you set arbitrary outbound headers on the fetch (some webhook/import features do) can carry it.
   - Azure: `http://169.254.169.254/metadata/instance?api-version=2021-02-01` (requires `Metadata: true` header, same caveat as GCP).
   - Alibaba Cloud: `http://100.100.100.200/latest/meta-data/`.
   - DigitalOcean: `http://169.254.169.254/metadata/v1/`.
   - Kubernetes: the API server, usually `https://kubernetes.default.svc` or the node at `:10250/pods`, and `kubelet`/`etcd` default ports.
   - A body matching the impact oracle's own metadata signature (a line-list answer starting `ami-id`) or AWS/GCP credential JSON (`AccessKeyId`/`SecretAccessKey`, a `ya29.` OAuth token) is accepted as shown with no further proof needed — see Reporting bar.
2. **Internal service banner, same request.** Where metadata needs a header you cannot add, pivot to a plain internal service that needs none: `http://127.0.0.1:6379/` (Redis — look for `redis_version:` or a `-ERR` reply), `http://127.0.0.1:9200/` (Elasticsearch — `"lucene_version"`), `http://127.0.0.1:2375/version` (exposed Docker socket — `"MinAPIVersion"`), `http://127.0.0.1:22/` (SSH banner `SSH-2.0-`), internal Kubernetes API list responses (`"kind":"PodList"` etc.), Memcached `STAT version`. Any of these appearing in the answer where a baseline URL (a public, reachable host) does not is accepted the same way as metadata.
3. **Boolean pair against a baseline, when nothing is echoed.** Request the same feature with an internal address vs. a clearly-unreachable one (a non-routable test address, a closed port on a public host) and compare: a different status, timing, or error message between "connects" and "doesn't" proves the server made the distinction even with no content reflected. Cite both requests plus an unmodified baseline, matching the SQLi skill's boolean-pair discipline.
4. **Out-of-band, when the response channel tells you nothing.** Allocate a `dnslog` canary, point the fetch at `http://<canary>.<dnslog>/`, and confirm the DNS lookup (and, for an HTTP-capable canary, the inbound connection with its source IP) arrived from the target's own infrastructure, not from a client-side preview service unrelated to it. This is the only proof path for a fully async fetch (queued webhook delivery, a background worker) — state the callback record as evidence; `traffic_ai_surface`-style verification doesn't apply here, this is server infrastructure, not model behavior.

## Step 3: when the target validates or filters the host first

Most SSRF-aware apps run an allowlist/denylist on the hostname *before* resolving or connecting — confusion between what the filter parses and what the actual HTTP client resolves is the bug:

- **Alternate IP encodings** the filter's regex doesn't recognize as "127.0.0.1" but the OS resolver still accepts: decimal (`http://2130706433/`), octal (`http://0177.0.0.1/` or fully `http://017700000001/`), hex (`http://0x7f.0x0.0x0.0x1/` or `http://0x7f000001/`), a shortened form (`http://127.1/`), IPv6 (`http://[::1]/`, `http://[::ffff:127.0.0.1]/`), or mixing notations per octet.
- **DNS rebinding / attacker-controlled domain**: register a domain (or use one already approved for the task) whose DNS answer you control, resolve it to a public IP on first lookup (passes an allowlist that resolves-and-checks once) and to `169.254.169.254` or `127.0.0.1` on a later lookup, exploiting a TOCTOU gap between the filter's check and the actual connection — only usable where you're authorized to run your own DNS for the engagement.
- **Credentials/userinfo and fragment confusion in the URL itself**: `http://expected-allowed-host@169.254.169.254/` (a parser that checks the host before `@` while the HTTP client connects to what's after it), `http://169.254.169.254#@expected-allowed-host/`.
- **Open redirect chaining**: if the allowlist is checked only on the URL you submit, and the target follows redirects, submit an allowed host that 302s (one you control, or an open redirect already found on the allowed host itself — see the impact oracle's `judgeRedirect`) to the real internal target.
- **A scheme the filter didn't expect**: `file:///etc/passwd` where local-file reads are reachable through the same fetcher, or a non-`http(s)` scheme the underlying library still honors even though the app "validated it's a URL".
- When none of these get past a WAF/filter specifically (403/406 on the probe, not a generic failure), use `RawHTTP`'s `waf_differential {benign_baseline, blocked_probe}` exactly as the `xss`/`sqli` skills do, rather than hand-iterating encodings.

## Step 4: protocol smuggling for internal reach beyond plain HTTP

Where the fetcher is a general-purpose HTTP client library (curl, many server-side `http.get` wrappers) rather than a hardened one, the URL scheme itself can reach non-HTTP services:

- `gopher://host:port/_<raw-bytes>` crafts an arbitrary TCP payload — the classic path to speaking Redis (`gopher://127.0.0.1:6379/_%2A1%0D%0A%248%0D%0AFLUSHALL...`), SMTP, or Memcached through an HTTP-only SSRF sink. Build the gopher payload for the specific protocol you're targeting; don't guess bytes.
- `dict://host:port/` is a lighter-weight port-scan/banner primitive than gopher for services that speak line-based text.
- `file://` for local file read where the library follows it (overlaps with LFI — report under whichever class the proof actually shows: file content via `file://` is LFI's proof shape, not SSRF's).
- Port-scan internal hosts by timing or status-code differential across a port range using the same URL-taking parameter, citing the boolean-pair proof from Step 2.3 for each open port claimed, not a single sweep with no comparison.

## Boundaries

- Metadata credentials retrieved as proof are the minimum needed to show the class exists (one key, the instance role name) — never use them to pivot further into the cloud account without separate, explicit authorization for that pivot.
- Internal network/port scanning through the SSRF primitive is proof-of-concept scoped (confirm reachability of a handful of representative ports/hosts), not a full internal network sweep.
- `dict`/`gopher` payloads that would alter internal service state (Redis `FLUSHALL`, a write command) are only ever sent against infrastructure stood up for the engagement, never a shared internal service, and only where the program's impact budget allows destructive proof — same rule the `sqli` skill states for stacked queries.
- OOB callbacks use the ARTEX `dnslog` tool, never a public callback service, matching the `ai-app-security` and `sqli` skills' policy.

## Reporting bar

Cite the exchange whose body matches the oracle's metadata signature or a recognizable internal-service banner (AWS/GCP/Azure credential JSON, Redis/Elasticsearch/Kubernetes/Memcached text), the `dnslog` callback record for a blind case, or the boolean pair (a request that reached an internal-looking address next to a baseline that didn't, both against the same feature) — `judgeSSRF` accepts any of these, and accepts a fresh internal-service signature even when the request's own encoding (decimal/octal/hex IP, a `gopher://` payload) isn't something it recognizes as "an internal address" on its own: the oracle only requires the *answer* show internal content it didn't already show, not that your bypass encoding matches a known pattern. What it will not accept is a 200 with ordinary page content and nothing recognizable in it, however confident the encoding trick felt.

## References

- PortSwigger Web Security Academy, Server-side request forgery (SSRF): the cloud-metadata and filter-bypass taxonomy Steps 2–3 follow.
- OWASP Testing Guide (WSTG-INPV-19 / SSRF cheat sheet): blind-SSRF and protocol-smuggling methodology in Steps 2.4 and 4.
- HackTricks, SSRF and Gopher: the gopher-payload construction referenced in Step 4.
