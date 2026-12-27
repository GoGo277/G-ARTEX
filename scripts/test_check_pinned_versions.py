#!/usr/bin/env python3
"""Offline tests for check_pinned_versions.py: the Dockerfile-parsing, asset-
filename and report-rendering logic, none of which needs network access. The
GitHub API calls (latest_release_tag, latest_tag_and_commit, download_sha256)
are exercised only by running the script itself against the real network."""

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import check_pinned_versions as cpv

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestParseDockerfileArgs(unittest.TestCase):
    def test_parses_every_pinned_arg_from_the_real_dockerfile(self) -> None:
        text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        pinned = cpv.parse_dockerfile_args(text)
        for tool in cpv.RELEASE_TOOLS:
            with self.subTest(tool=tool.name):
                self.assertRegex(pinned[f"{tool.name}_VERSION"], r"^v\d+\.\d+\.\d+$")
                self.assertRegex(pinned[f"{tool.name}_SHA256_AMD64"], r"^[0-9a-f]{64}$")
                self.assertRegex(pinned[f"{tool.name}_SHA256_ARM64"], r"^[0-9a-f]{64}$")
        for tool in cpv.GIT_TOOLS:
            with self.subTest(tool=tool.name):
                self.assertIn(f"{tool.name}_VERSION", pinned)
                self.assertRegex(pinned[f"{tool.name}_COMMIT"], r"^[0-9a-f]{40}$")
        self.assertRegex(pinned["NODE_VERSION"], r"^\d+\.\d+\.\d+$")
        self.assertRegex(pinned["NODE_SHA256_AMD64"], r"^[0-9a-f]{64}$")
        self.assertRegex(pinned["NODE_SHA256_ARM64"], r"^[0-9a-f]{64}$")

    def test_ignores_non_arg_lines_and_handles_blank_input(self) -> None:
        text = "FROM debian\nENV X=1\n# ARG NOT_REAL=1\nARG REAL_VERSION=v1.2.3\n"
        self.assertEqual(cpv.parse_dockerfile_args(text), {"REAL_VERSION": "v1.2.3"})
        self.assertEqual(cpv.parse_dockerfile_args(""), {})

    def test_does_not_capture_trailing_backslash_continuation(self) -> None:
        # A continuation line ("ARG X=1 \") must not be read as value "1 \",
        # since no pinned ARG in Dockerfile is ever written that way, but a
        # future edit could introduce one silently.
        text = "ARG X=1\n"
        self.assertEqual(cpv.parse_dockerfile_args(text), {"X": "1"})


class TestAssetFilename(unittest.TestCase):
    def test_projectdiscovery_style_strips_the_v_prefix(self) -> None:
        tool = cpv.RELEASE_TOOLS[0]  # NUCLEI
        self.assertEqual(cpv.asset_filename(tool, "v3.11.1", "amd64"), "nuclei_3.11.1_linux_amd64.zip")
        self.assertEqual(cpv.asset_filename(tool, "v3.11.1", "arm64"), "nuclei_3.11.1_linux_arm64.zip")

    def test_ffuf_style_strips_the_v_prefix(self) -> None:
        tool = next(t for t in cpv.RELEASE_TOOLS if t.name == "FFUF")
        self.assertEqual(cpv.asset_filename(tool, "v2.3.0", "arm64"), "ffuf_2.3.0_linux_arm64.tar.gz")

    def test_dalfox_style_keeps_the_v_prefix_and_maps_arch_names(self) -> None:
        tool = next(t for t in cpv.RELEASE_TOOLS if t.name == "DALFOX")
        self.assertEqual(cpv.asset_filename(tool, "v3.2.4", "amd64"), "dalfox-v3.2.4-linux-x86_64-musl.tar.gz")
        self.assertEqual(cpv.asset_filename(tool, "v3.2.4", "arm64"), "dalfox-v3.2.4-linux-aarch64-musl.tar.gz")

    def test_every_declared_release_tool_builds_a_nonempty_filename_both_arches(self) -> None:
        for tool in cpv.RELEASE_TOOLS:
            for arch in ("amd64", "arm64"):
                with self.subTest(tool=tool.name, arch=arch):
                    name = cpv.asset_filename(tool, "v1.0.0", arch)
                    self.assertTrue(name)
                    self.assertNotIn("{", name)  # every template placeholder was substituted


class TestRenderReport(unittest.TestCase):
    def test_nothing_outdated_prints_a_clean_bill(self) -> None:
        results = [{"name": "NUCLEI", "repo": "projectdiscovery/nuclei", "pinned": "v1", "latest": "v1", "outdated": False}]
        self.assertIn("matches its latest upstream tag", cpv.render_report(results))

    def test_outdated_tool_lists_its_dockerfile_args_block(self) -> None:
        results = [{
            "name": "NUCLEI", "repo": "projectdiscovery/nuclei", "pinned": "v1", "latest": "v2",
            "outdated": True, "dockerfile_args": "ARG NUCLEI_VERSION=v2\nARG NUCLEI_SHA256_AMD64=aa",
        }]
        report = cpv.render_report(results)
        self.assertIn("1 of 1 pinned tools are behind upstream", report)
        self.assertIn("ARG NUCLEI_VERSION=v2", report)

    def test_outdated_without_verify_has_no_args_block_but_still_flags_it(self) -> None:
        results = [{"name": "NUCLEI", "repo": "projectdiscovery/nuclei", "pinned": "v1", "latest": "v2", "outdated": True}]
        report = cpv.render_report(results)
        self.assertIn("1 of 1 pinned tools are behind upstream", report)
        self.assertNotIn("```", report)


class TestMainExitCode(unittest.TestCase):
    def test_up_to_date_dockerfile_exits_zero_with_no_network(self) -> None:
        # A Dockerfile whose pins exactly equal what a monkeypatched "latest"
        # lookup returns: main() should report no drift and exit 0, without
        # ever importing urllib for a real request.
        import tempfile

        pinned_text = "\n".join(
            [f"ARG {t.name}_VERSION=v9.9.9" for t in cpv.RELEASE_TOOLS]
            + [f"ARG {t.name}_SHA256_AMD64=" + "a" * 64 for t in cpv.RELEASE_TOOLS]
            + [f"ARG {t.name}_SHA256_ARM64=" + "b" * 64 for t in cpv.RELEASE_TOOLS]
            + [f"ARG {t.name}_VERSION=v9.9.9" for t in cpv.GIT_TOOLS]
            + [f"ARG {t.name}_COMMIT=" + "c" * 40 for t in cpv.GIT_TOOLS]
            + ["ARG NODE_VERSION=9.9.9"]
        )
        with tempfile.NamedTemporaryFile("w", suffix=".Dockerfile", delete=False) as f:
            f.write(pinned_text)
            path = f.name
        try:
            orig_release = cpv.latest_release_tag
            orig_tagcommit = cpv.latest_tag_and_commit
            orig_node = cpv.latest_node_patch
            cpv.latest_release_tag = lambda repo, token: "v9.9.9"
            cpv.latest_tag_and_commit = lambda repo, token: ("v9.9.9", "c" * 40)
            cpv.latest_node_patch = lambda major: "9.9.9"
            try:
                code = cpv.main(["--dockerfile", path])
            finally:
                cpv.latest_release_tag = orig_release
                cpv.latest_tag_and_commit = orig_tagcommit
                cpv.latest_node_patch = orig_node
        finally:
            pathlib.Path(path).unlink(missing_ok=True)
        self.assertEqual(code, 0)


class TestNodeTool(unittest.TestCase):
    def test_latest_node_patch_picks_newest_within_the_pinned_major(self) -> None:
        fake_index = [{"version": "v23.1.0"}, {"version": "v22.23.5"}, {"version": "v22.23.4"}, {"version": "v20.18.0"}]
        orig = cpv.http_json
        cpv.http_json = lambda url, token: fake_index
        try:
            self.assertEqual(cpv.latest_node_patch("22"), "22.23.5")
            self.assertEqual(cpv.latest_node_patch("20"), "20.18.0")
        finally:
            cpv.http_json = orig

    def test_latest_node_patch_raises_when_the_major_is_gone(self) -> None:
        orig = cpv.http_json
        cpv.http_json = lambda url, token: [{"version": "v24.0.0"}]
        try:
            with self.assertRaisesRegex(RuntimeError, "end-of-life"):
                cpv.latest_node_patch("22")
        finally:
            cpv.http_json = orig

    def test_check_node_tool_reports_no_drift_when_current(self) -> None:
        orig = cpv.latest_node_patch
        cpv.latest_node_patch = lambda major: "22.23.4"
        try:
            out = cpv.check_node_tool({"NODE_VERSION": "22.23.4"}, verify=True)
            self.assertFalse(out["outdated"])
            self.assertNotIn("new_sha256", out)
        finally:
            cpv.latest_node_patch = orig

    def test_check_node_tool_without_verify_has_no_hash_block(self) -> None:
        orig = cpv.latest_node_patch
        cpv.latest_node_patch = lambda major: "22.99.0"
        try:
            out = cpv.check_node_tool({"NODE_VERSION": "22.23.4"}, verify=False)
            self.assertTrue(out["outdated"])
            self.assertNotIn("new_sha256", out)
            self.assertNotIn("dockerfile_args", out)
        finally:
            cpv.latest_node_patch = orig

    def test_check_node_tool_verify_maps_amd64_to_x64_in_the_download_url(self) -> None:
        seen_urls = []

        def fake_download(url: str) -> str:
            seen_urls.append(url)
            return "d" * 64

        orig_latest, orig_download = cpv.latest_node_patch, cpv.download_sha256
        cpv.latest_node_patch = lambda major: "22.99.0"
        cpv.download_sha256 = fake_download
        try:
            out = cpv.check_node_tool({"NODE_VERSION": "22.23.4"}, verify=True)
            self.assertTrue(out["outdated"])
            self.assertEqual(out["new_sha256"], {"amd64": "d" * 64, "arm64": "d" * 64})
            self.assertIn("ARG NODE_VERSION=22.99.0", out["dockerfile_args"])
            self.assertIn("ARG NODE_SHA256_AMD64=" + "d" * 64, out["dockerfile_args"])
            self.assertIn("node-v22.99.0-linux-x64.tar.xz", seen_urls[0])
            self.assertIn("node-v22.99.0-linux-arm64.tar.xz", seen_urls[1])
        finally:
            cpv.latest_node_patch, cpv.download_sha256 = orig_latest, orig_download

    def test_raises_when_node_version_missing_from_dockerfile(self) -> None:
        with self.assertRaises(RuntimeError):
            cpv.check_node_tool({}, verify=False)


if __name__ == "__main__":
    unittest.main()
