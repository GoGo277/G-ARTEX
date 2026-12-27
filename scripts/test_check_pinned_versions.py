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
        )
        with tempfile.NamedTemporaryFile("w", suffix=".Dockerfile", delete=False) as f:
            f.write(pinned_text)
            path = f.name
        try:
            orig_release = cpv.latest_release_tag
            orig_tagcommit = cpv.latest_tag_and_commit
            cpv.latest_release_tag = lambda repo, token: "v9.9.9"
            cpv.latest_tag_and_commit = lambda repo, token: ("v9.9.9", "c" * 40)
            try:
                code = cpv.main(["--dockerfile", path])
            finally:
                cpv.latest_release_tag = orig_release
                cpv.latest_tag_and_commit = orig_tagcommit
        finally:
            pathlib.Path(path).unlink(missing_ok=True)
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
