# Keeping the pinned tools and templates current

Every binary and template set ARTEX bakes into its image is pinned: a version
tag plus either a sha256 digest (release-asset binaries) or a resolved commit
(git checkouts), checked at build time and failing the build on a mismatch
(see Dockerfile's `tools` and `nuclei templates` stages). This is deliberate -
it keeps a build reproducible and stops a moved upstream tag from silently
changing what ships - but a pin that is never revisited goes stale, and for
`nuclei-templates` that means the actual vulnerability-detection signature set
falls behind every new template upstream publishes. This page is the process
that keeps pins current without giving up the review step that makes them
worth having.

## What is and isn't covered already

[Dependabot](../.github/dependabot.yml) covers digest-pinned base images,
pinned GitHub Actions, Go modules and npm lockfiles - anything it can parse
mechanically from a manifest it understands. It does **not** understand:

- the checksum-pinned binaries `fetch()`'d by a raw `curl` in Dockerfile's
  `tools` stage: nuclei, httpx, subfinder, katana, ffuf, dalfox;
- the tag+commit-pinned git checkouts: `nuclei-templates` and `sqlmap`;
- the pinned community wordlist sources in
  [`wordlists/fetch-seclists.sh`](../wordlists/fetch-seclists.sh) (each pinned
  to a commit or gist revision with its own sha256, not run at image build
  time - see that script's own header);
- `ARG NODE_VERSION` (a manual `curl`+digest fetch, not a `FROM` Dependabot
  can bump).

Those are exactly the tools and signatures that affect findings, so they get
their own process below instead of staying permanently unmonitored.

## 1. Dockerfile-pinned binaries and nuclei-templates

[`scripts/check_pinned_versions.py`](../scripts/check_pinned_versions.py)
reads the current `ARG *_VERSION` / `*_SHA256_*` / `*_COMMIT` pins straight out
of Dockerfile, asks the GitHub API what the latest upstream tag is for each,
and - for the release-asset tools - downloads the new release's amd64 and
arm64 assets itself and computes their sha256 **locally**, the same way
Dockerfile's own `fetch()` function does. It never trusts an upstream
checksum manifest (see the `ARG NODE_SHA256_*` comment in Dockerfile for why:
a manifest can be swapped along with a compromised release; a digest computed
independently of the artifact's own publisher cannot). The same script also
covers `NODE_VERSION`: it checks nodejs.org/dist's own index for the newest
patch/minor release still on the pinned major line (never proposing an
unprompted major bump - that stays a separate, deliberate decision) and, with
`--verify`, downloads and hashes the real tarball itself rather than trusting
nodejs.org's own SHASUMS file, for the same reason.

```sh
# Report drift only (fast, no downloads):
python3 scripts/check_pinned_versions.py --no-verify

# Report drift and compute ready-to-paste ARG blocks for anything outdated:
python3 scripts/check_pinned_versions.py --output-md drift.md
```

Exit code `0` means nothing is outdated, `1` means at least one tool is
behind (see the printed Markdown for the new `ARG` lines), `2` means a lookup
failed and nothing was concluded either way.

**[`.github/workflows/pinned-versions.yml`](../.github/workflows/pinned-versions.yml)**
runs this weekly (also on-demand via `workflow_dispatch`) and, on drift, opens
or updates a single tracking issue with the report - including the verified
`ARG` block ready to paste. **It never edits Dockerfile and never opens a
pull request.** Updating a pin means a maintainer:

1. reads the issue, and for `nuclei-templates` in particular checks the
   release notes for anything that looks like a format or licensing change,
   not only new detections;
2. pastes the printed `ARG` block over the old one in Dockerfile;
3. rebuilds locally and confirms `docker compose build artex-worker` passes
   (the build asserts the digest/commit itself, so a typo or a bad download
   fails loudly rather than shipping);
4. opens a normal pull request, exactly as any other change here.

This keeps the review step. The workflow's job is only to make sure nobody
has to remember to go looking - a stale pin stops being an invisible default
and becomes a standing, dated issue until someone bumps it.

## 2. Community wordlists

`wordlists/fetch-seclists.sh --check` HEAD-checks every pinned upstream
wordlist URL without downloading anything - useful to confirm a pin is still
*reachable*, but it says nothing about whether a *newer* upstream revision
exists.

[`scripts/check_wordlist_versions.py`](../scripts/check_wordlist_versions.py)
answers that instead: it reads the pinned `*_REV` values straight out of
`fetch-seclists.sh` and asks the GitHub API for each source's latest commit
(SecLists, OneListForAll, n0kovo_subdomains, api_wordlist) or latest gist
revision (the two Jhaddix gists).

```sh
# Report drift only:
python3 scripts/check_wordlist_versions.py

# Report drift and write ready-to-paste VAR="..." lines for anything outdated:
python3 scripts/check_wordlist_versions.py --output-md drift.md
```

Exit code `0` means every checked source is current, `1` means at least one
is behind, `2` means a lookup failed. `ASSETNOTE_DATE` (the two Assetnote
`/data/manual` feeds) is a dated CDN file with no API to check against and is
not covered by this script - review it by hand on the same cadence.

**[`.github/workflows/wordlist-versions.yml`](../.github/workflows/wordlist-versions.yml)**
runs this weekly (also on-demand via `workflow_dispatch`, on a different day
than the tool-drift workflow above since the two are unrelated) and, on
drift, opens or updates its own tracking issue. It never edits
`fetch-seclists.sh` and never opens a pull request. When a source's pinned
commit or gist revision needs bumping, the script's own header comment
explains the full process: download the new revision, `sha256sum` it, edit
the pinned value in the tier table, and re-run the full
`--small`/`--medium`/`--full` fetch to confirm the merge and dedupe still
produce a sane `MANIFEST.txt`, then open a normal pull request.

The **bundled, committed** wordlists (`wordlists/common.txt`, `api.txt`,
`subdomains.txt`, `params.txt` - see [`wordlists/README.md`](../wordlists/README.md))
are curated in-house, not fetched from upstream, and are revisited by hand
when a new recon finding suggests a gap, not on this schedule.

## Why this is the lever for "always have the latest payloads"

ARTEX has no static XSS/SQLi payload database to keep fresh (see
[`skills/xss`](../skills/xss/SKILL.md) and [`skills/sqli`](../skills/sqli/SKILL.md)
for why: a worker crafts each payload live from the sink it observes). The
parts of the platform that genuinely go stale on a clock are the **pinned
detection signatures and wordlists** this page covers, and the **skill
technique catalogs** that teach a worker how to reason about a new bypass.
This process keeps the former from being silently forgotten; the skills
themselves are revisited as new technique classes are added, the same way
`skills/xss` and `skills/sqli` were.
