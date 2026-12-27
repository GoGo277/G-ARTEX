#!/usr/bin/env python3
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_wordlist_versions as cwv  # noqa: E402


class TestParseShellVars(unittest.TestCase):
    def test_extracts_known_vars(self):
        text = (
            'SECLISTS_REV="081acf4308a0822a92d90fbb044f8393985f00ee"\n'
            'SECLISTS_RAW="https://raw.githubusercontent.com/danielmiessler/SecLists/$SECLISTS_REV"\n'
            'ASSETNOTE_DATE="2026_08_27"\n'
            "not_an_assignment just a comment\n"
        )
        got = cwv.parse_shell_vars(text)
        self.assertEqual(got["SECLISTS_REV"], "081acf4308a0822a92d90fbb044f8393985f00ee")
        self.assertEqual(got["ASSETNOTE_DATE"], "2026_08_27")
        self.assertNotIn("not_an_assignment", got)

    def test_against_the_real_script(self):
        script = Path(__file__).resolve().parent.parent / "wordlists" / "fetch-seclists.sh"
        pinned = cwv.parse_shell_vars(script.read_text(encoding="utf-8"))
        for s in cwv.REPO_SOURCES + cwv.GIST_SOURCES:
            self.assertIn(s.var, pinned, f"{s.var} missing from fetch-seclists.sh")
            self.assertRegex(pinned[s.var], r"^[0-9a-f]{32,40}$")


class TestRenderReport(unittest.TestCase):
    def test_all_current(self):
        results = [cwv.Result("SECLISTS", "abc123", "abc123", "SECLISTS_REV")]
        out = cwv.render_report(results, 0)
        self.assertIn("matches its latest upstream revision", out)
        self.assertNotIn("SECLISTS_REV=", out)

    def test_one_outdated(self):
        results = [
            cwv.Result("SECLISTS", "aaa111", "bbb222", "SECLISTS_REV"),
            cwv.Result("OLFA", "ccc333", "ccc333", "OLFA_REV"),
        ]
        out = cwv.render_report(results, 0)
        self.assertIn("1 of 2 pinned wordlist sources are behind upstream", out)
        self.assertIn('SECLISTS_REV="bbb222"', out)
        self.assertNotIn('OLFA_REV="ccc333"', out)  # only outdated sources get a replacement block
        self.assertIn("ASSETNOTE_DATE", out)

    def test_nothing_checkable(self):
        out = cwv.render_report([], 3)
        self.assertIn("No source could be checked", out)
        self.assertIn("3 lookup error", out)


class TestCheckSources(unittest.TestCase):
    def test_reports_errors_for_missing_vars(self):
        results, errors = cwv.check_sources({}, token=None)
        self.assertEqual(results, [])
        self.assertEqual(errors, len(cwv.REPO_SOURCES) + len(cwv.GIST_SOURCES))


class TestMainExitCodes(unittest.TestCase):
    def setUp(self):
        self.script = Path(__file__).resolve().parent.parent / "wordlists" / "fetch-seclists.sh"

    def _run(self, fake_results, fake_errors, monkeypatch_target="check_sources"):
        orig = getattr(cwv, monkeypatch_target)
        setattr(cwv, monkeypatch_target, lambda pinned, token: (fake_results, fake_errors))
        try:
            return cwv.main(["--script", str(self.script)])
        finally:
            setattr(cwv, monkeypatch_target, orig)

    def test_exit_0_when_current(self):
        code = self._run([cwv.Result("SECLISTS", "a", "a", "SECLISTS_REV")], 0)
        self.assertEqual(code, 0)

    def test_exit_1_when_outdated(self):
        code = self._run([cwv.Result("SECLISTS", "a", "b", "SECLISTS_REV")], 0)
        self.assertEqual(code, 1)

    def test_exit_2_on_errors(self):
        code = self._run([cwv.Result("SECLISTS", "a", "a", "SECLISTS_REV")], 1)
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
