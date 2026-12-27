---
name: lfi
description: "Invoke this skill when the task is authorized offensive testing for local file inclusion / path traversal: reading files outside the intended directory, PHP wrapper abuse (php://filter, php://input, phar://, zip://, data://) for source disclosure or escalation to code execution, log/session poisoning, and filter bypass. For a write/delete/zip-slip variant of path traversal, use the file_write_traversal class instead — this skill is about reads."
---

# LFI / path traversal: read outside the directory, then escalate if the stack allows it

A different error page for `../../x` than for `x` is a lead; **the recognizable content of a file you did not already know, or a file's own signature form in the answer**, is the finding. The impact oracle (`agent/impact_judges.go`, `judgeLFI`) accepts two proof shapes: an answer that *is* one of a small set of recognized files in its own right (`/etc/passwd`'s `root:x:0:0:` line shape, Windows `boot.ini`'s `[boot loader]` header, also recognized when base64-encoded), or fresh content matching a broader signature set (PHP source via `<?php`, a PEM private key, `.env`-style secrets `APP_KEY=`/`DB_PASSWORD=`/`SECRET_KEY=`/`AWS_SECRET_ACCESS_KEY=`, ASP.NET `<connectionStrings>`/`<system.web>`, `/proc/self/status`'s `Tgid:`/`PPid:`/`VmRSS:` lines, an ELF/class-file magic byte) next to a baseline for a path that does not exist. A plain 403/404 that is refused identically to a request for a made-up path proves nothing either way.

## Step 1: find the sink

File-download/export features (`?file=report.pdf`, `?doc=invoice`), template/theme selection, log viewers, image/avatar paths, include/require-style plugin or module loaders, and any parameter whose value looks like a filename or a relative path. A `codeaudit`/`gsc-sast` pass for `include`/`require`/`file_get_contents`/`open`/`readFile` fed by request-derived input finds these faster than guessing on a large app.

## Step 2: confirm with a known file, varying traversal depth

`../../../../etc/passwd` (Linux — try several depths, 2 through 8 `../`, since the base directory's actual depth is unknown; extra `../` past the root are simply absorbed on most systems, so over-traversing is safe) or `..\..\..\..\windows\win.ini` (Windows). An absolute path (`/etc/passwd`, `C:\windows\win.ini`) works directly when the sink doesn't prefix a base directory at all. Always cite, as a baseline, the identical request for a path that provably does not exist (`../../../../nonexistent-xyz123`) — the oracle needs that contrast to accept anything short of the file's own recognizable content.

## Step 3: PHP wrapper abuse (when the stack is PHP)

The same traversal sink often accepts a wrapper scheme instead of a plain path — the oracle recognizes all of these as "outside" the intended file the same way a `../` sequence is:

- **`php://filter`** for source disclosure without executing it: `php://filter/convert.base64-encode/resource=config.php` returns the file's own PHP source, base64-encoded, so it renders as text instead of running — the single most useful LFI-to-source-disclosure primitive, since reading a `.php` file directly usually just executes it and shows you its *output*, not its code.
- **`php://input`** for RCE, when `allow_url_include` is on (rare on current PHP by default, but found on older/misconfigured stacks) and the sink is an `include`, not a plain read: POST PHP code as the request body, point the LFI parameter at `php://input`.
- **`data://text/plain;base64,<base64-of-PHP-code>`** as an alternative RCE primitive when `php://input` isn't reachable but `allow_url_include`-style data-URI inclusion is.
- **`phar://path/to/uploaded.phar/internal-file`** to trigger PHP object deserialization (`__destruct`/`__wakeup` gadgets) just by the file being *stat*'d or *included* through the `phar://` wrapper — pair with an upload feature that accepts the archive under an allowed-looking extension (`.jpg`, `.zip`) first, since the wrapper doesn't care what extension the file has on disk.
- **`zip://path/to/uploaded.zip#internal/file.php`** to include a file from inside an uploaded archive, a direct LFI-to-RCE chain when the include sink will execute `.php` content from an attacker-controlled archive.

## Step 4: when filters interfere

- **Null byte / path truncation**: `file.php%00.jpg` or `file.php\0.jpg` truncates the appended extension on very old PHP (<5.3.4) or certain C-based string handling — essentially dead on current stacks, worth one quick check, not a time sink.
- **Double/mixed encoding**: `%252e%252e%252f` (double-encoded `../`) when a filter decodes once and checks, but the framework decodes again before use; mixing encoded and raw (`..%2f../`) when the filter's regex expects one consistent form.
- **Absolute path to skip a relative-traversal filter**: if `../` specifically is stripped or blocked but the sink still accepts an absolute path unmodified, `/etc/passwd` bypasses a traversal-only filter entirely.
- **Approved-prefix bypass**: when a filter requires the resolved path start with an allowed directory, a path like `/allowed/dir/../../../../etc/passwd` can still resolve outside it if the check runs on the string before normalization rather than the final resolved path.
- A WAF blocking specifically on the traversal payload (403/406, not a generic app-level refusal): use `RawHTTP`'s `waf_differential {benign_baseline, blocked_probe}`, same as the `xss`/`sqli`/`ssrf`/`command-injection` skills.

## Step 5: log and session poisoning for LFI-to-RCE

When direct wrapper-based RCE isn't reachable but a plain include of an attacker-influenced file is: plant PHP (or the stack's equivalent) in something the server logs or stores verbatim and that the LFI can then include — a `User-Agent`/`Referer` header containing `<?php system($_GET['c']); ?>` that lands in an access log, a session file (`/var/lib/php/sessions/sess_<id>`, when the session ID is known or guessable and session data is attacker-influenced), an uploaded image with PHP appended after valid image bytes (when the upload isn't re-encoded), or a mail/queue file the application writes with request-derived content. Confirm the log/session file's actual path and format before attempting this — a wrong guess just looks like a missing-file refusal.

## Boundaries

- Read only enough of a file to identify it unambiguously — the first recognizable lines of `/etc/passwd`, the header of `win.ini`, a config file's variable names without its full secret values pasted into the report (state that a secret was present and its variable name, not its value).
- Escalating to RCE via a wrapper or log-poisoning chain runs only identifying, non-destructive commands as proof, same rule as the `command-injection` skill.
- A `phar://`/`zip://` chain requires an upload feature already in scope; don't create new attack surface the program didn't ask you to test.

## Reporting bar

Cite the proof answer holding the file's own recognizable form or content, and a baseline — the identical request for a path that does not exist — showing a different (or absent) answer. `judgeLFI` refuses outright when every cited proof was either refused in a way indistinguishable from a missing-path request, or the request wrote/ran something instead of reading it (a POST, or an empty 2xx). A page that simply looks "different" with no recognizable file content is not enough; the content itself has to be identifiable.

## References

- PortSwigger Web Security Academy, Path traversal and File path traversal: the traversal-depth and filter-bypass methodology Steps 2 and 4 follow.
- PayloadsAllTheThings, File Inclusion: the PHP wrapper chain (`php://filter`, `phar://`, `zip://`) Step 3 draws from.
- `command-injection` skill: the non-destructive proof-command discipline reused in Step 5's escalation.
