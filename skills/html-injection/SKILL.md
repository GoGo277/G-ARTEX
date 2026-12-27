---
name: html-injection
description: "Invoke this skill when the task is authorized offensive testing for HTML injection: plain markup/content-spoofing injection with no script execution, and the much higher-value escalation where injected HTML reaches a server-side headless renderer (a PDF/image/screenshot export using wkhtmltopdf, WeasyPrint, Puppeteer, Playwright, Gotenberg, PrinceXML) — which can turn a client-side-looking bug into server-side file read or SSRF."
---

# HTML injection: content spoofing on its own, SSRF/LFI when a renderer touches it

Markup landing unescaped where only text was expected is a lead. On its own, with no script execution reachable, the finding is **content/UI spoofing** — real, but modest. The moment that same injection point feeds a **server-side renderer** (an "export to PDF," a thumbnail/screenshot generator, an emailed receipt rendered to an image), the finding changes category entirely: the renderer runs with server-side network and filesystem reach a victim's browser never had, and `file://`/internal-URL markup inside it becomes a local-file-read or SSRF primitive. ARTEX's own finding-chains logic (`agent/finding_chains.go`, the `headless_renderer` escalation row) recognizes this distinction explicitly — a report naming "server-side XSS," "SS-XSS," or any headless-renderer/PDF-generator product alongside "HTML injection" gets routed to that escalation's own follow-up action, rather than treated as plain content spoofing. This class has no automated impact-oracle judge (unlike `xss`/`ssrf`), so build the evidence manually and hold it to the same reproducibility bar `finding-evidence` sets for anything unjudged.

## Step 1: find a sink that renders markup but doesn't execute script

Anywhere user input lands unescaped inside an HTML response body but the context prevents `<script>`/event-handler execution (a strict CSP with no bypass found, a sink that strips `on\w+=`/`<script` specifically but not other tags, a context a browser won't execute script in at all): a username/bio/comment field rendered on a public-facing page, an email template, a PDF/receipt generator, a notification shown to another user. If script execution *is* reachable, that's `xss`, not this skill — check that skill's Step 1/4 (CSP) first.

## Step 2: plain HTML injection — content spoofing

Without script execution, injected markup can still:
- Overlay a fake login form or payment field styled to match the real page, to phish credentials from anyone who views the injected content (a comment, a shared document, a support ticket another agent opens).
- Redirect visual attention or links (`<a href="...">`) to an attacker-controlled destination while the URL bar still shows the legitimate site — pairs with `open-redirect` if the href itself can be made to actually navigate off-site.
- Deface or inject misleading content into another user's or an administrator's view (a dashboard, an admin-facing ticket queue) — report who would see it and what it could convince them to do, since "an attacker can add a `<h1>`" alone is not a reportable severity.

## Step 3: the real escalation — injection into a server-side renderer

Identify a feature that converts user-influenced HTML into a PDF, image, screenshot, or thumbnail server-side — these commonly use wkhtmltopdf, WeasyPrint, a headless Chromium/Firefox via Puppeteer/Playwright, Gotenberg, or PrinceXML. Signs: an "export"/"download as PDF" button, an emailed receipt or invoice, an automatically generated thumbnail of user content, a "print view."

Once injection into that render pipeline is confirmed, these renderers are full browser/document engines running **on the server**, with their own network and filesystem reach:

- **Local file read**: `<iframe src="file:///etc/passwd"></iframe>` or `<img src="file:///proc/self/cmdline">` — read `/proc/self/cmdline` and `/proc/self/cwd/<config file>` first (these reveal the exact command line and working directory the renderer runs with, often naming the application's own config path directly), then pivot to credentials/config once the path convention is known. When the output itself is an image or PDF rather than text, read the rendered page directly — the file's content appears visually in the exported output, no separate extraction step needed.
- **SSRF**: `<img src="http://169.254.169.254/latest/meta-data/">` or an internal service URL in an `<iframe>`/`<img>`/CSS `@import url(...)` — follow the `ssrf` skill's Step 2 methodology for cloud-metadata and internal-service signatures once the renderer fetches it.
- **Renderer-specific CVEs**: wkhtmltopdf and old WeasyPrint/PrinceXML builds have had real, specific local-file-read and SSRF CVEs beyond the generic `file://`/`@import` primitive above — check the renderer's exact version (often visible in a PDF's own metadata, or an error message) against known CVEs for that product before assuming only the generic primitive applies.
- **Loopback service probing**: if the renderer is Puppeteer/Playwright-driven, its own DevTools/WebDriver protocol port is sometimes reachable from inside the rendered page itself (`http://127.0.0.1:<devtools-port>/json`) — a confirmed hit here can mean full control over the headless browser instance, not just the one render job.

## Boundaries

- Read only enough of a local file or internal service response to identify it (a config path, a metadata field name) — same discipline as the `lfi`/`ssrf` skills.
- Don't actually use a spoofed-content PoC to phish a real person; demonstrate the overlay/redirect against your own test account's view only.
- A renderer CVE that could crash or destabilize the rendering service is tested once, carefully, not repeatedly — note the version and the specific CVE rather than fuzzing the renderer itself.

## Reporting bar

No automated oracle judge backs this class, so hold it to `finding-evidence`'s general bar: cite the exact injection request and the rendered output (the PDF/image/page) showing the local file's content or the internal service's response, not merely that the renderer accepted the markup. For plain content spoofing (Step 2), cite the response showing the unescaped markup actually rendering as intended — not just reflected in a context a browser wouldn't render as HTML at all.

## References

- `agent/finding_chains.go`'s `headless_renderer` escalation row: the exact wording (server-side XSS, SS-XSS, specific renderer product names) that routes a report to this escalation path, and its own one-line action hint (`/proc/self/cmdline` and `/proc/self/cwd/` first, then loopback/internal probing) that Step 3 expands on.
- PortSwigger Web Security Academy, "Exploiting XXE to perform SSRF attacks" and HackTricks' SSRF-via-PDF-generator page: the `file://`/`@import`/CVE methodology Step 3 follows.
- `ssrf` and `lfi` skills: the cloud-metadata/internal-service and file-identification methodology this skill's Step 3 hands off to directly.
