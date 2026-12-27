---
name: xss
description: "Invoke this skill when the task is authorized offensive testing for cross-site scripting: reflected, stored, and DOM-based XSS across HTML, attribute, JavaScript, URL, CSS and SVG/XML contexts, including filter/WAF bypass, CSP-aware exploitation, mutation XSS, and client-side sink auditing. Use it to craft a context-correct, minimal payload and to prove script execution, not merely reflection."
---

# Cross-site scripting: context-first payload crafting

A reflection is a lead; **script executing in a browser the operator controls** is the finding. Build the payload from the sink the response actually puts the input into, not from a generic list. Every accepted technique below assumes the standing finding-quality gates and the adversarial gate in your system prompt: report only what you triggered this run, with reproducible evidence.

## Step 1: identify the exact sink before writing a payload

A payload written for the wrong context fails and burns a request budget. Read the raw response around the reflection (view-source, never the rendered DOM, which a browser may have already normalized) and classify it:

| Sink | Tell | Minimal breakout |
|---|---|---|
| HTML body/text node | reflected between tags | `<svg onload=alert(1)>` or a new tag; no quote-breaking needed |
| HTML attribute, double-quoted | `value="INPUT"` | `"><svg onload=alert(1)>` or, to stay in-tag, `" onmouseover=alert(1) x="` |
| HTML attribute, unquoted | `value=INPUT` | a space breaks out: `x onmouseover=alert(1) x=` |
| HTML attribute, single-quoted | `value='INPUT'` | `'><svg onload=alert(1)>` |
| `<script>` block, string literal | inside JS string | close the string and the tag: `</script><svg onload=alert(1)>`, or stay in JS: `';alert(1);'` / `"-alert(1)-"` matched to the quote style |
| `<script>` block, not a string (template literal, JSON assigned to a var) | `var x = {...INPUT...}` | break the literal structure: `${alert(1)}` in a template literal, or close the JSON and append a statement |
| URL attribute (`href`, `src`, `action`, `formaction`) | input lands in the whole attribute value | `javascript:alert(1)` (only `a`/`area`/`form`-adjacent elements execute this scheme; an `img src` does not) |
| CSS value or `style=` attribute | input inside a style block/attribute | `expression()` is dead in all current engines; test `</style><svg onload=alert(1)>` to escape the block instead, or a CSS injection into `url()` for exfiltration, not execution |
| SVG/XML document served as `image/svg+xml` or inline `<svg>` | input inside SVG markup | SVG runs script: `<svg onload=alert(1)>`, `<animate onbegin=alert(1)>`, `xlink:href="javascript:alert(1)"` |
| JSON response later consumed by a client-side template/sink | `Content-Type: application/json` but a frontend route renders it unsanitized | this is DOM XSS (Step 3); the server-side payload is plain text, the sink is client-side |

**Do not default to `<script>alert(1)</script>` in an HTML-body context.** Most template engines and modern browsers (via `<script>` reparsing rules) make it among the least reliable breakouts; `<svg onload=...>`, `<img src=x onerror=...>` and `<details open ontoggle=...>` fire more consistently and some survive innerHTML-based stored sinks that `<script>` does not (a parser-inserted `<script>` via `innerHTML` never executes; `onload`/`onerror`/`ontoggle` attribute handlers do).

## Step 2: filter and WAF bypass — encode for the sink, not for the filter

A filter strips or encodes known-bad strings; it does not re-parse the DOM the way a browser does. Work from what the sink decodes, not from guessing the filter's blocklist:

- **Case and whitespace:** `<SvG OnLoad=alert(1)>`; a tab, newline or form-feed inside a tag name or before `=` (`<svg\tonload=alert(1)>`) passes many regex filters and is still valid HTML.
- **Attribute without quotes or spaces:** `<svg%0Aonload=alert(1)>` (newline in place of a space), `<svg/onload=alert(1)>` (slash in place of a space — valid between attributes).
- **Null-byte and encoding quirks:** a stray `%00` before a tag can break a naive string-match filter while browsers ignore it; test both literal and URL-decoded forms since some stacks decode twice.
- **HTML entity encoding inside an attribute value:** `&#x6a;avascript:alert(1)` in an `href` — browsers decode entities in attribute values before parsing the `javascript:` scheme, so entity-encoding one or more letters of `javascript:` survives a filter that only matches the literal string.
- **Alternative execution without parentheses** (bypasses a `(` /`)` blocklist): `onload=alert` won't fire without a call, but `<svg onload=alert?.()>`, backtick call syntax where the handler builds a `Function` from a string, or throwing via `onerror=throw onerror=alert,1` chains work around naive character blocklists.
- **Alternative to `alert`, when it is specifically blocklisted:** `print()`, `confirm()`, `top[8,8,8].find(alert)` (array destructure obfuscation), or constructing the call from `self['al'+'ert'](1)`.
- **Polyglot breakout** when the context is unknown or mixed (useful for the first probe on a new field): `"'><svg/onload=alert(1)>` or `javascript:/*--></title></style></textarea></script></xmp><svg/onload='+/"/+/onmouseover=1/+/[*/[]/+alert(1)//'>` style chains cover several contexts in one payload, at the cost of being loud and easy to WAF-fingerprint — prefer the minimal context-correct payload once the sink is known, and reserve a polyglot for a first blind probe.
- **When a WAF returns 403/406 on an otherwise-correct payload**, do not hand-guess encodings one at a time. Use `RawHTTP` with `waf_differential {benign_baseline, blocked_probe}`: it compiles bounded, RFC-legal variants (charset conversion, Content-Type parameter games, JSON `\uXXXX` escapes, chunked splitting, multipart boundary/Content-Disposition case and whitespace, HTTP parameter pollution ordering) and reports which ones the WAF lets through unchanged while the origin still processes them — turning the bypass search into recorded, reproducible evidence instead of trial and error.

## Step 3: DOM-based XSS — the payload never reaches the server

A source is a property the client reads: `location.hash`, `location.search`, `document.referrer`, `window.name`, `postMessage` data, a URL fragment read by client-side routing. A sink is where that value is written unsanitized: `innerHTML`, `outerHTML`, `document.write`, `eval`, `setTimeout`/`setInterval` with a string argument, `Function()`, `element.src`/`href` assignment, `insertAdjacentHTML`, a frontend template engine's unescaped interpolation (`v-html`, `[innerHTML]`, `dangerouslySetInnerHTML`), or `postMessage` data re-dispatched without an origin check.

- Pull the bundled JS (the `third-party-code-review` and `codeaudit` skills cover retrieval and deobfuscation) and grep for sink functions; trace backward to the source that reaches them.
- `location.hash`/`#`-fragment sinks never appear in server logs or captured HTTP traffic — the payload is client-only. Prove it with the browser tool: navigate to the crafted URL and capture the marker firing (a dialog or a console line), since there is no server response to bind as evidence.
- A `postMessage` handler missing an `event.origin` check is exploitable by a hosted attacker page that posts the payload; this is the chained case in Appendix: host the trigger page, confirm the handler's sink accepts it from an arbitrary origin, and prove with the browser tool.

## Step 4: CSP-aware exploitation

A reflected or stored breakout into markup does not execute if Content-Security-Policy blocks it. Read the response's `Content-Security-Policy` header (and any `<meta http-equiv="Content-Security-Policy">`) before assuming an inline-script payload will fire:

- **No `script-src` directive, or `unsafe-inline` present, or no CSP at all:** inline handlers and `<script>` work as above.
- **`script-src 'self'` with no `unsafe-inline`:** inline execution is blocked, but check for an **upload or write endpoint that serves attacker content from the same origin** (a JS file upload, an SVG upload served inline, a JSONP endpoint, an open redirect to a same-origin script path) — the bypass is hosting the payload at an allowed origin, not evading the policy's syntax.
- **A `script-src` allowlist includes a third-party host with a known JSONP/Angular/old-jQuery endpoint, or a wildcard subdomain the attacker can get a subdomain on:** CSP bypass via an allowlisted-but-abusable host is a distinct, higher-effort finding — treat it as its own PoC, not an assumption.
- **`nonce-` or `strict-dynamic` present:** a nonce is single-request; reusing a captured nonce value in a different response does not work. The finding here is usually elsewhere (nonce leaking into an inline script’s own markup, or a `base-uri` gap letting `<base href>` injection redirect relative script `src` loads), not a direct inline bypass.
- A CSP that blocks execution does not mean no finding: a confirmed breakout into markup that CSP merely blocks from running is still reportable as **CSP-dependent** — state the policy and that execution is currently blocked by it, which is still useful defense-in-depth information, but do not call it a confirmed XSS without execution. Report it via `record_fact`, not `report_finding`, unless you find a path that actually executes.

## Step 5: mutation XSS (mXSS) and sanitizer-specific gaps

mXSS occurs when a sanitizer parses input as one thing, outputs markup that looks clean, and the **browser's own re-parsing** of that output (on a second `innerHTML` round-trip, or because the sanitizer and the renderer use different parsers) produces something unsanitized. This matters most against known sanitizer libraries (DOMPurify, sanitize-html, a framework's built-in escaping) rather than custom regex filters:

- Test whether the sink does `sanitize(x)` once and the sanitized output is later re-inserted into the DOM a second time (e.g., saved to the backend, then rendered again through a different code path) — the second parse is where a crafted nested-tag structure that looked inert the first time can mutate.
- `<noscript>` content is parsed differently depending on whether scripting is enabled where the sanitizer runs (often Node, scripting "enabled" by default for parsing purposes) versus the browser (scripting enabled) — a payload hidden inside a `<noscript>`/`<template>` boundary can survive sanitization and still execute in the browser.
- Namespace confusion: content a sanitizer treats as inert SVG/MathML text can be reinterpreted as HTML once copied across a namespace boundary during serialization.
- This is a narrow, high-effort technique for a target you've confirmed uses a real sanitizer (check the response/bundle for `DOMPurify`, `sanitize-html`, or similar) — do not spend budget on it against a target with no sanitizer in evidence.

## Boundaries

- Every payload executes `alert(1)`, `confirm()`, a unique canary string, or a `dnslog` beacon — never a payload that exfiltrates real session data, modifies real records, or affects another user, unless a second test account you own is the one receiving it.
- A stored payload goes only into objects created for the engagement; never plant it where a real user or operator would trigger it. Clean up stored payloads you can delete once proven.
- Respect the program's scope and rate limits; a WAF-differential probe sends a small, bounded set of variants (the tool caps it at 24), never a brute-force sweep.

## Reporting bar

The finding needs proof of **execution**, not reflection: a browser-tool-confirmed dialog/console marker for stored or DOM XSS (text in the page does not count — see the `ai-app-security`/clean-room conventions on this), or, for a reflected case, the exact response showing the unescaped payload in a context that executes (`<script`, an `on\w+=` handler, or a `javascript:` scheme — see `impactScriptRe`/`impactCallRe` in the impact oracle, which checks this deterministically before a finding can be marked verified). Bind the exact traffic per `finding-evidence`. A CSP that blocks execution downgrades the report to a fact, not a finding, unless a working bypass is also demonstrated.

## References

- PortSwigger Web Security Academy, Cross-site scripting: the context taxonomy and cheat sheet this skill's Step 1 table follows.
- OWASP XSS Filter Evasion Cheat Sheet: encoding and polyglot techniques in Step 2.
- mizu / Masato Kinugawa's mutation XSS research (DOMPurify disclosures): the sanitizer-boundary technique in Step 5.
