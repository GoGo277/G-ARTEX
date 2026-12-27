#!/usr/bin/env python3
"""Check wordlists/fetch-seclists.sh's pinned commit/gist revisions against
their latest upstream value.

Companion to check_pinned_versions.py (same report/exit-code shape, same
"never writes, never opens a PR" policy), for the other half of "always
have the latest payloads": fetch-seclists.sh pins each wordlist source to a
specific git commit or gist revision so a run gives the same bytes every
time, with no drift-detection mechanism of its own (--check only verifies
the pinned URLs are reachable, not that they are current). Dependabot does
not see a revision pinned inside a bash variable either way.

ASSETNOTE_DATE (the two Assetnote /data/manual feeds) is a dated CDN file
with no API to check it against, and is intentionally left out: see
docs/pinned-tool-refresh.md for the manual-review note on that source.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

API = "https://api.github.com"
USER_AGENT = "ARTEX-wordlist-drift-check/1.0"


@dataclass(frozen=True)
class RepoSource:
    name: str
    owner: str
    repo: str
    var: str  # the shell variable in fetch-seclists.sh holding the pinned commit


@dataclass(frozen=True)
class GistSource:
    name: str
    gist_id: str
    var: str


REPO_SOURCES = [
    RepoSource("SECLISTS", "danielmiessler", "SecLists", "SECLISTS_REV"),
    RepoSource("OLFA", "six2dez", "OneListForAll", "OLFA_REV"),
    RepoSource("N0KOVO", "n0kovo", "n0kovo_subdomains", "N0KOVO_REV"),
    RepoSource("APILIST", "chrislockard", "api_wordlist", "APILIST_REV"),
]

GIST_SOURCES = [
    GistSource("JHADDIX_DNS", "86a06c5dc309d08580a018c66354a056", "JHADDIX_DNS_REV"),
    GistSource("JHADDIX_CONTENT", "b80ea67d85c13206125806f0828f4d10", "JHADDIX_CONTENT_REV"),
]


def parse_shell_vars(text: str) -> dict[str, str]:
    """Extract VAR="value" assignments from a bash script, one per line."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r'^(\w+)="([^"]*)"\s*$', line.strip())
        if m:
            out[m.group(1)] = m.group(2)
    return out


def _api_get(path: str, token: str | None) -> object:
    req = urllib.request.Request(API + path, headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def latest_repo_commit(owner: str, repo: str, token: str | None) -> str:
    data = _api_get(f"/repos/{owner}/{repo}/commits?per_page=1", token)
    if not isinstance(data, list) or not data:
        raise RuntimeError(f"no commits returned for {owner}/{repo}")
    return data[0]["sha"]


def latest_gist_revision(gist_id: str, token: str | None) -> str:
    data = _api_get(f"/gists/{gist_id}", token)
    history = data.get("history") or []
    if not history:
        raise RuntimeError(f"no history returned for gist {gist_id}")
    return history[0]["version"]


@dataclass
class Result:
    name: str
    pinned: str
    latest: str
    var: str

    @property
    def outdated(self) -> bool:
        return self.pinned != self.latest


def check_sources(pinned: dict[str, str], token: str | None) -> tuple[list[Result], int]:
    results: list[Result] = []
    errors = 0
    for s in REPO_SOURCES:
        want = pinned.get(s.var)
        if want is None:
            print(f"error checking {s.name}: {s.var} not found in script", file=sys.stderr)
            errors += 1
            continue
        try:
            latest = latest_repo_commit(s.owner, s.repo, token)
        except (urllib.error.URLError, urllib.error.HTTPError, RuntimeError, KeyError) as e:
            print(f"error checking {s.name}: {e}", file=sys.stderr)
            errors += 1
            continue
        results.append(Result(s.name, want, latest, s.var))
    for s in GIST_SOURCES:
        want = pinned.get(s.var)
        if want is None:
            print(f"error checking {s.name}: {s.var} not found in script", file=sys.stderr)
            errors += 1
            continue
        try:
            latest = latest_gist_revision(s.gist_id, token)
        except (urllib.error.URLError, urllib.error.HTTPError, RuntimeError, KeyError) as e:
            print(f"error checking {s.name}: {e}", file=sys.stderr)
            errors += 1
            continue
        results.append(Result(s.name, want, latest, s.var))
    return results, errors


def render_report(results: list[Result], errors: int) -> str:
    lines = ["# Wordlist-source drift report", ""]
    outdated = [r for r in results if r.outdated]
    if not results:
        lines.append(f"No source could be checked ({errors} lookup error(s) above) - this says nothing about drift.")
        return "\n".join(lines) + "\n"
    if not outdated:
        suffix = f" ({errors} source(s) could not be checked above)" if errors else ""
        lines.append(f"Every checked wordlist source matches its latest upstream revision{suffix}.")
        return "\n".join(lines) + "\n"
    lines.append(f"{len(outdated)} of {len(results)} pinned wordlist sources are behind upstream.")
    lines.append("")
    lines.append("| Source | Pinned | Latest |")
    lines.append("|---|---|---|")
    for r in results:
        marker = "\u26a0\ufe0f " if r.outdated else ""
        lines.append(f"| {marker}{r.name} | `{r.pinned[:12]}` | `{r.latest[:12]}` |")
    lines.append("")
    for r in outdated:
        lines.append(f"## {r.name}")
        lines.append("")
        lines.append("```")
        lines.append(f'{r.var}="{r.latest}"')
        lines.append("```")
        lines.append("")
    lines.append("ASSETNOTE_DATE (the two Assetnote /data/manual feeds) has no API to check against and is not covered here - review it on its own schedule, see docs/pinned-tool-refresh.md.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--script", default=str(Path(__file__).resolve().parent.parent / "wordlists" / "fetch-seclists.sh"))
    p.add_argument("--token", default=os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
    p.add_argument("--output-md")
    p.add_argument("--output-json")
    args = p.parse_args(argv)

    text = Path(args.script).read_text(encoding="utf-8")
    pinned = parse_shell_vars(text)
    results, errors = check_sources(pinned, args.token)

    report = render_report(results, errors)
    print(report)
    if args.output_md:
        Path(args.output_md).write_text(report, encoding="utf-8")
    if args.output_json:
        Path(args.output_json).write_text(
            json.dumps([{"name": r.name, "pinned": r.pinned, "latest": r.latest, "outdated": r.outdated} for r in results], indent=2),
            encoding="utf-8",
        )

    if errors:
        return 2
    return 1 if any(r.outdated for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
