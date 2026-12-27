---
name: file-upload
description: "Invoke this skill when the task is authorized offensive testing of a file upload feature: extension, content-type, and magic-byte validation bypass toward stored XSS or remote code execution, path traversal in the stored filename, and polyglot files. For an upload that carries XXE (Office/ODF documents, SVG) or SSRF (import-from-URL), use the xxe/ssrf skills instead — this skill is the upload mechanism itself, not what rides inside an accepted file."
---

# File upload: get an executable extension past whatever is checking it

An upload that accepts a file is a lead; **a file whose extension, content, and storage location all line up to let the server execute it, or a browser render it as something it should not**, is the finding. Real disclosed reports confirm this is still a live, well-paid primitive: a Kafka Connect JDBC/HTTP sink upload chained to RCE ($5,000), a "create snippet" feature tricked into serving the wrong filetype leading to RCE on a real deployment ($1,500), and image-upload endpoints with no validation at all accepting PHP/APK/ZIP files outright ($750). The lower-paid end of the same class — unrestricted upload landing in stored XSS rather than RCE — is common and still reportable, just worth less; know which one you've actually proven before writing the title.

## Step 1: find where the uploaded content is served from, and in what role

This decides the entire attack: is the stored file served back **as a static file at a predictable or discoverable path** (the strongest case — direct RCE if the server will execute it there), **inline with a content-type the browser will render** (stored XSS, if it's HTML/SVG/JS and the response's `Content-Type` doesn't force a download), or **only ever processed server-side** (image resize, document conversion, antivirus scan, OCR — look for a processing-library CVE instead of a validation bypass). Confirm first where the file lands and how it comes back before choosing a payload class.

## Step 2: bypass the validation, in whichever layer it actually checks

Test each layer independently — most validations check only one or two of these, and a single gap beats the whole chain:

- **Extension**: double extension (`shell.php.jpg`, `shell.jpg.php` — depends which side of the dot the backend's `endswith`/regex checks), null-byte truncation in older stacks (`shell.php%00.jpg`), case variation (`shell.PHP`, `shell.pHp` on a case-insensitive web server config), an alternate executable extension the blocklist missed (`.phtml`, `.php5`, `.pht`, `.phar` for PHP; `.asa`/`.cer`/`.asp;.jpg` for legacy IIS; `.jspx`/`.jsw` for Java), a trailing dot or space (`shell.php.` — some filesystems/frameworks strip it after the check runs), and an uploaded `.htaccess`/`web.config` itself, if the upload directory allows it, to redefine which extensions the web server executes there.
- **Content-Type header**: the client-sent `Content-Type` in the multipart request is attacker-controlled and trivially lies (`Content-Type: image/jpeg` on a PHP payload) — always test whether the backend trusts this header instead of inspecting the actual bytes.
- **Magic bytes / file signature**: if the backend checks the file's actual leading bytes, prepend a valid image header before your payload (`GIF89a<?php system($_GET['c']); ?>` — a valid GIF8 signature followed by PHP; most image libraries ignore trailing garbage, and a PHP engine still executes the embedded tag anywhere in the file content regardless of what precedes it). This is a genuine **polyglot**: valid as an image to the validator, executable as code to the server.
- **Content re-encoding**: if the backend actually decodes and re-encodes the image (not just header-checks it), a raw magic-byte polyglot gets stripped — look instead for metadata fields the re-encoder preserves (EXIF comment fields have carried stored-XSS and, on vulnerable image-processing libraries, injection payloads) or pivot to a library-specific CVE (ImageMagick's historical `convert`-via-filename and delegate-based RCEs are the canonical example).
- **Filename path traversal**: `../../var/www/html/shell.php` as the filename itself, if the backend joins the client-supplied name onto a storage path without sanitizing it — this is the `file-write-traversal` skill's primitive specifically delivered via an upload field.

## Step 3: confirm execution or rendering, not just acceptance

A 200 on the upload request proves nothing by itself — this mirrors `file-write-traversal`'s own proof discipline. Confirm the actual consequence:
- **RCE**: request the stored file at its served path and show a harmless command's output (`id`, `whoami` — same discipline as `command-injection`'s Boundaries).
- **Stored XSS via upload**: confirm the file is served with a `Content-Type` a browser renders as HTML/SVG and that your script fires (browser-tool-confirmed, per the `xss` skill's Reporting bar), not merely that the raw bytes are stored.
- If the stored path is unpredictable (a random filename/UUID on upload), check whether the upload response, a listing endpoint, or another user's view of the uploaded content discloses the real path — an unguessable path with no disclosure channel caps the severity even if the bypass itself worked.

## Boundaries

- Upload only a harmless identifying payload (`id`/`whoami`, a canary string, `alert()`/`confirm()`) — never a payload that persists as a working webshell beyond the proof, and delete what you can once proven.
- Don't target a processing pipeline (antivirus, OCR, document conversion) with a payload crafted to crash or hang it — a CVE-backed PoC is tested once, carefully, as `html-injection`'s renderer-CVE guidance already states for the adjacent case.

## Reporting bar

No oracle judge is dedicated to this class by name; findings from a confirmed upload bypass are judged under whichever primitive the bypass actually reached — `judgeRCE` for command execution (cite the OS fingerprint/marker/callback exactly as that judge requires) or `judgeXSS`'s equivalent execution proof for stored XSS via upload. Cite the upload request showing the bypassed validation and the separate request/render that proves the consequence, matching that primitive's own evidence bar — an accepted upload with no proven execution or rendering is a fact, not a finding.

## References

- PortSwigger Web Security Academy, File upload vulnerabilities: the extension/content-type/magic-byte bypass catalog and polyglot construction Step 2 follows.
- `reddelexc/hackerone-reports`: the real paid examples (Kafka Connect JDBC/HTTP sink RCE $5,000, Slack snippet-filetype RCE $1,500) cited above, confirming this remains a live, paid primitive.
- `command-injection`, `xss`, `file-write-traversal` skills: the execution-proof, rendering-proof, and traversal-delivery disciplines this skill's Step 3 and Step 2 hand off to.
