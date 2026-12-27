#!/usr/bin/env python3
"""Checks ARTEX's hand-pinned build-time tools and templates against upstream.

Dependabot already keeps the digest-pinned base images, GitHub Actions, Go
modules and npm lockfiles current (see .github/dependabot.yml). It does not
understand the checksum-pinned binaries fetched by a raw `curl` in
Dockerfile's `tools` stage (nuclei, httpx, subfinder, katana, ffuf, dalfox),
the tag+commit-pinned `nuclei-templates` and `sqlmap` git checkouts, or Node.
Those are the tools and signatures that actually find bugs, and they have no
freshness mechanism at all today - this script is that mechanism's read-only
half: it reports drift and, with --verify, recomputes the new sha256 digests
exactly as the Dockerfile's own `fetch()` does (never trusting an upstream
checksum manifest), so a human can paste a ready ARG block into Dockerfile.
It writes nothing and commits nothing: every pinned value in Dockerfile stays
a reviewed, deliberate choice (see docs/pinned-tool-refresh.md).

Pure Python 3 standard library; no third-party dependencies required.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request
from typing import Optional

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCKERFILE = REPO_ROOT / "Dockerfile"

GITHUB_API = "https://api.github.com"
USER_AGENT = "artex-check-pinned-versions/1.0"


@dataclasses.dataclass(frozen=True)
class ReleaseTool:
    """A tool fetched in Dockerfile from a GitHub release asset, pinned by an
    ARTEX_VERSION ARG and one ARTEX_SHA256_AMD64 / ARTEX_SHA256_ARM64 pair."""

    name: str  # matches the *_VERSION / *_SHA256_AMD64 / *_SHA256_ARM64 ARG prefix
    repo: str  # "owner/repo"
    asset: str  # asset filename template; {version} is the tag with a leading v stripped, {arch} is amd64/arm64


@dataclasses.dataclass(frozen=True)
class GitTool:
    """A tool Dockerfile clones and pins by tag + resolved commit."""

    name: str  # matches the *_VERSION / *_COMMIT ARG prefix
    repo: str  # "owner/repo"


# The GitHub-release-asset tools in Dockerfile's tools stage, in the order
# they appear there. ffuf and dalfox use a different asset-name template than
# the three projectdiscovery tools; both templates are expressed here so the
# script can compute the exact filename it will download.
RELEASE_TOOLS = (
    ReleaseTool("NUCLEI", "projectdiscovery/nuclei", "nuclei_{version}_linux_{arch}.zip"),
    ReleaseTool("HTTPX", "projectdiscovery/httpx", "httpx_{version}_linux_{arch}.zip"),
    ReleaseTool("SUBFINDER", "projectdiscovery/subfinder", "subfinder_{version}_linux_{arch}.zip"),
    ReleaseTool("KATANA", "projectdiscovery/katana", "katana_{version}_linux_{arch}.zip"),
    ReleaseTool("FFUF", "ffuf/ffuf", "ffuf_{version}_linux_{arch_ffuf}.tar.gz"),
    ReleaseTool("DALFOX", "hahwul/dalfox", "dalfox-{tag}-linux-{arch_dalfox}-musl.tar.gz"),
)

# git-clone-and-pin tools: nuclei-templates (the actual detection signatures -
# the highest-value one to keep current) and sqlmap.
GIT_TOOLS = (
    GitTool("NUCLEI_TEMPLATES", "projectdiscovery/nuclei-templates"),
    GitTool("SQLMAP", "sqlmapproject/sqlmap"),
)

NODE_DIST_INDEX = "https://nodejs.org/dist/index.json"

_ARG_RE = re.compile(r'^ARG\s+(\w+)\s*=\s*(\S+)\s*$', re.MULTILINE)


def parse_dockerfile_args(text: str) -> dict[str, str]:
    """Returns every `ARG NAME=value` in a Dockerfile as {NAME: value}. Pure
    string parsing, no Docker invoked - safe to run with no network and no
    Docker installed, and exercised directly by the offline unit tests."""
    return {m.group(1): m.group(2) for m in _ARG_RE.finditer(text)}


def http_json(url: str, token: Optional[str]) -> object:
    req = urllib.request.Request(url, headers=_headers(token, accept="application/vnd.github+json"))
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def http_bytes(url: str, token: Optional[str] = None) -> bytes:
    req = urllib.request.Request(url, headers=_headers(token))
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def _headers(token: Optional[str], accept: str = "*/*") -> dict[str, str]:
    h = {"User-Agent": USER_AGENT, "Accept": accept}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def latest_release_tag(repo: str, token: Optional[str]) -> str:
    data = http_json(f"{GITHUB_API}/repos/{repo}/releases/latest", token)
    return data["tag_name"]


def latest_tag_and_commit(repo: str, token: Optional[str]) -> tuple[str, str]:
    """Returns the most recent semver-looking tag and its commit, from the
    tags API (nuclei-templates and sqlmap are not always GitHub "releases",
    just tags) sorted by the repo's own recency ordering."""
    data = http_json(f"{GITHUB_API}/repos/{repo}/tags?per_page=30", token)
    tag_re = re.compile(r'^v?\d+(\.\d+)+$')
    for entry in data:
        if tag_re.match(entry["name"]):
            return entry["name"], entry["commit"]["sha"]
    raise RuntimeError(f"no semver-looking tag found for {repo}")


def asset_filename(tool: ReleaseTool, version: str, arch: str) -> str:
    version_nov = version[1:] if version.startswith("v") else version
    arch_ffuf = arch  # ffuf uses amd64/arm64 same as the projectdiscovery tools
    arch_dalfox = "x86_64" if arch == "amd64" else "aarch64"
    return tool.asset.format(version=version_nov, arch=arch, tag=version, arch_ffuf=arch_ffuf, arch_dalfox=arch_dalfox)


def download_sha256(url: str) -> str:
    return hashlib.sha256(http_bytes(url)).hexdigest()


def check_release_tool(tool: ReleaseTool, pinned: dict[str, str], token: Optional[str], verify: bool) -> dict:
    current_version = pinned.get(f"{tool.name}_VERSION", "")
    latest = latest_release_tag(tool.repo, token)
    out = {"name": tool.name, "repo": tool.repo, "pinned": current_version, "latest": latest, "outdated": current_version != latest}
    if out["outdated"] and verify:
        new_hashes = {}
        for arch in ("amd64", "arm64"):
            asset = asset_filename(tool, latest, arch)
            url = f"https://github.com/{tool.repo}/releases/download/{latest}/{asset}"
            new_hashes[arch] = download_sha256(url)
        out["new_sha256"] = new_hashes
        out["dockerfile_args"] = (
            f"ARG {tool.name}_VERSION={latest}\n"
            f"ARG {tool.name}_SHA256_AMD64={new_hashes['amd64']}\n"
            f"ARG {tool.name}_SHA256_ARM64={new_hashes['arm64']}"
        )
    return out


def check_git_tool(tool: GitTool, pinned: dict[str, str], token: Optional[str]) -> dict:
    current_version = pinned.get(f"{tool.name}_VERSION", "")
    current_commit = pinned.get(f"{tool.name}_COMMIT", "")
    latest_tag, latest_commit = latest_tag_and_commit(tool.repo, token)
    out = {
        "name": tool.name, "repo": tool.repo,
        "pinned": current_version, "latest": latest_tag,
        "outdated": current_version != latest_tag or current_commit != latest_commit,
    }
    if out["outdated"]:
        out["dockerfile_args"] = f"ARG {tool.name}_VERSION={latest_tag}\nARG {tool.name}_COMMIT={latest_commit}"
    return out


def latest_node_patch(major: str) -> str:
    """Returns the newest version:major.minor.patch (no leading v) still on
    nodejs.org/dist's index for the given major line (e.g. "22"), so a drift
    report proposes a patch/minor bump within the pinned major, never an
    unprompted jump to a newer major - that stays a deliberate, separate
    decision. Raises if the pinned major no longer appears in the index at
    all (it may have gone end-of-life)."""
    data = http_json(NODE_DIST_INDEX, None)
    prefix = f"v{major}."
    for entry in data:  # nodejs.org lists newest first
        if entry["version"].startswith(prefix):
            return entry["version"][1:]
    raise RuntimeError(f"node {major}.x is no longer listed at {NODE_DIST_INDEX} - it may be end-of-life; this is not a patch bump, review the major line by hand")


def check_node_tool(pinned: dict[str, str], verify: bool) -> dict:
    current_version = pinned.get("NODE_VERSION", "")
    major = current_version.split(".")[0] if current_version else ""
    if not major:
        raise RuntimeError("NODE_VERSION not found in Dockerfile")
    latest = latest_node_patch(major)
    out = {"name": "NODE", "repo": "nodejs.org/dist", "pinned": current_version, "latest": latest, "outdated": current_version != latest}
    if out["outdated"] and verify:
        new_hashes = {}
        for arch, node_arch in (("amd64", "x64"), ("arm64", "arm64")):
            url = f"https://nodejs.org/dist/v{latest}/node-v{latest}-linux-{node_arch}.tar.xz"
            new_hashes[arch] = download_sha256(url)
        out["new_sha256"] = new_hashes
        out["dockerfile_args"] = (
            f"ARG NODE_VERSION={latest}\n"
            f"ARG NODE_SHA256_AMD64={new_hashes['amd64']}\n"
            f"ARG NODE_SHA256_ARM64={new_hashes['arm64']}"
        )
    return out


def render_report(results: list[dict], errors: int = 0) -> str:
    lines = ["# Pinned-tool drift report", ""]
    if not results:
        lines.append(f"No tool could be checked ({errors} lookup error(s) above) - this says nothing about drift.")
        return "\n".join(lines)
    outdated = [r for r in results if r["outdated"]]
    if not outdated:
        suffix = f" ({errors} tool(s) could not be checked - see errors above)" if errors else ""
        lines.append(f"Every checked pinned tool matches its latest upstream tag.{suffix}")
        return "\n".join(lines)
    lines.append(f"{len(outdated)} of {len(results)} pinned tools are behind upstream.")
    lines.append("")
    lines.append("| Tool | Pinned | Latest |")
    lines.append("|---|---|---|")
    for r in results:
        mark = "⚠️ " if r["outdated"] else ""
        lines.append(f"| {mark}{r['name']} ({r['repo']}) | `{r['pinned']}` | `{r['latest']}` |")
    lines.append("")
    for r in outdated:
        if "dockerfile_args" in r:
            lines.append(f"## {r['name']}")
            lines.append("")
            lines.append("```")
            lines.append(r["dockerfile_args"])
            lines.append("```")
            lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dockerfile", default=str(DOCKERFILE), help="path to the Dockerfile to read pins from")
    ap.add_argument("--token", default=None, help="GitHub token (raises the unauthenticated rate limit); also reads GH_TOKEN/GITHUB_TOKEN env")
    ap.add_argument("--no-verify", action="store_true", help="report drift only; skip downloading and hashing new release assets")
    ap.add_argument("--output-json", default=None, help="write the raw per-tool results as JSON")
    ap.add_argument("--output-md", default=None, help="write the Markdown report")
    args = ap.parse_args(argv)

    import os
    token = args.token or os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")

    text = pathlib.Path(args.dockerfile).read_text(encoding="utf-8")
    pinned = parse_dockerfile_args(text)

    results = []
    errors = 0
    for tool in RELEASE_TOOLS:
        try:
            results.append(check_release_tool(tool, pinned, token, verify=not args.no_verify))
        except (urllib.error.URLError, urllib.error.HTTPError, KeyError, RuntimeError) as e:
            errors += 1
            print(f"error checking {tool.name}: {e}", file=sys.stderr)
    for tool in GIT_TOOLS:
        try:
            results.append(check_git_tool(tool, pinned, token))
        except (urllib.error.URLError, urllib.error.HTTPError, KeyError, RuntimeError) as e:
            errors += 1
            print(f"error checking {tool.name}: {e}", file=sys.stderr)
    try:
        results.append(check_node_tool(pinned, verify=not args.no_verify))
    except (urllib.error.URLError, urllib.error.HTTPError, KeyError, RuntimeError) as e:
        errors += 1
        print(f"error checking NODE: {e}", file=sys.stderr)

    report = render_report(results, errors)
    print(report)
    if args.output_json:
        pathlib.Path(args.output_json).write_text(json.dumps(results, indent=2), encoding="utf-8")
    if args.output_md:
        pathlib.Path(args.output_md).write_text(report, encoding="utf-8")

    if errors:
        return 2
    return 1 if any(r["outdated"] for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
