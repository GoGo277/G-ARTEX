---
name: file-write-traversal
description: "Invoke this skill when the task is authorized offensive testing for zip slip, arbitrary file write/overwrite/delete, or an upload path traversal that writes outside the intended directory: planting a recognizable marker and proving it landed somewhere else, in a second, distinct request, the exact pairing the impact oracle requires. For a traversal that only reads, use the lfi skill instead."
---

# Arbitrary file write / zip slip: plant a marker, prove it landed somewhere else

A write request that accepts `../../` with no error is a lead; **a distinctive marker your request planted reappearing in a second, separate request's successful answer** is the finding. The impact oracle (`agent/impact_csv_write.go`, `judgeFileWriteTraversal`) explicitly rejects the write request's own 200 as sufficient proof by itself — a success status proves the server accepted the write, not where it actually landed — and instead requires the planted marker (the longest `[A-Za-z0-9_-]{10,64}` run in the request body, taken as the thing that would prove the write succeeded) to turn up again in a *different* cited exchange's content.

## Step 1: find a write/upload sink that takes a path or filename

- Direct upload endpoints that accept a filename parameter alongside the file content, especially ones that preserve the client-supplied name on disk rather than generating one server-side.
- **Zip slip**: any feature that accepts and extracts an archive (a "bulk import," a theme/plugin upload, a backup restore) — a zip entry whose name is `../../../etc/cron.d/evil` is extracted to that literal path if the extraction code joins the entry name onto the target directory without validating it stays inside.
- Any API that takes a `path`/`filename`/`destination` parameter for a write, rename, copy, or delete operation.

## Step 2: craft the traversal payload and a recognizable marker

Use the full traversal-encoding repertoire — literal `../`/`..\`, fully percent-encoded `%2e%2e%2f`/`%2e%2e%5c`, and the mixed form (literal dots, encoded slash) `..%2f`/`..%5c`, since different stacks normalize differently and only testing one form can miss a real vulnerability. For an archive-based zip-slip test, build the zip so its entry name itself contains the traversal sequence rather than relying on the upload endpoint's own filename parameter.

Plant a distinctive marker as the file's content: a random token of at least 10 characters (`artex-fwt-<random>`), long enough that its reappearance elsewhere can't be coincidence.

## Step 3: prove the marker landed outside the intended directory — in a second request

The write request's own 200 proves nothing by itself. Confirm the escape with a **second, distinct** request:
- If the traversal target is web-reachable (a path under the webroot, a static-file-serving directory), request that path directly and confirm the marker comes back.
- If it's not directly web-reachable, use any other read primitive the target offers on that path (a file-browser/admin feature, a log viewer, or — if nothing else works — chain into the `lfi` skill's traversal-read methodology against the same path) to confirm the content is there.
- For zip slip into a startup/cron/config location, the strongest proof is the marker (or its effect) appearing once the planted file would naturally be read or executed by the system — but even confirming the file's raw presence and content through any read path is enough to prove the primitive.

## Boundaries

- Write only a harmless, clearly-marked test file — never a payload that would actually execute as part of demonstrating this primitive (a cron job, a webshell) unless the program's scope explicitly calls for proving code execution, and even then escalate in its own deliberate step, not as the default proof.
- Never target a path that could disrupt the running application or its data (overwriting a real config file, a database file, another user's upload) — prove the write with a path and filename that collide with nothing already there.

## Reporting bar

Cite the write request (with the traversal payload and the marker in its body) and a second, distinct exchange whose successful, non-empty answer shows that same marker — the write's own 200 is explicitly not enough by itself. `judgeFileWriteTraversal` mirrors `cache-poisoning`'s "a second place it turns up" proof shape for exactly this reason: one request can claim anything about itself, but only a second, independent one shows where the write actually landed.

## References

- PortSwigger Web Security Academy, File path traversal (the write/delete/overwrite variant) and OWASP's Zip Slip advisory: the archive-extraction and marker-based confirmation methodology this skill follows.
- `lfi` and `cache-poisoning` skills: the read-side chain for confirming a non-web-reachable write, and the "second, independent request" proof shape this skill's Step 3 mirrors.
