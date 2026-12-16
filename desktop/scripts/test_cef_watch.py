"""Tests for cef_watch.py, against saved answers from the three sources.

    python3 -m unittest discover -s scripts -p 'test_*.py'

The samples in testdata/cef_watch were captured on 2026-11-22, when the newest
CEF builds were 156.0.31 and 158.0.3 and Chrome's Mac stable was 159. The pins
used here are made up for each test, not read from the repo, so bumping the
real pin changes nothing here.
"""

import datetime
import json
import pathlib
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, str(pathlib.Path(__file__).parent))

import cef_watch as watch  # noqa: E402

SAMPLES = pathlib.Path(__file__).parent / "testdata/cef_watch"
NOW = datetime.datetime(2026, 11, 22, 6, 0, tzinfo=datetime.timezone.utc)


def sample(name):
    return json.loads((SAMPLES / f"{name}.json").read_text())


def pin(crate="156.3.0+156.0.15", codecs="156.0.15"):
    return {"crate": crate, "cef": watch.crate_cef_version(crate), "codecs": codecs}


def all_sources():
    return {"index": sample("index"), "crate": sample("crate"), "chrome": sample("chrome")}


class FakeGitHub:
    def __init__(self, issue=None):
        self.issue = issue
        self.calls = []

    def open_issue(self):
        return self.issue

    def create(self, body):
        self.calls.append(("create", body))
        return "https://github.com/o/r/issues/7\n"

    def edit(self, number, body):
        self.calls.append(("edit", number, body))

    def comment(self, number, body):
        self.calls.append(("comment", number, body))


class PinTests(unittest.TestCase):
    def test_cargo_lock_gives_the_crate_and_its_cef(self):
        lock = (
            '[[package]]\nname = "cef-dll-sys"\nversion = "156.3.0+156.0.15"\n\n'
            '[[package]]\nname = "cef"\nversion = "156.9.0+156.0.40"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
        self.assertEqual(watch.cargo_lock_pin(lock), "156.9.0+156.0.40")
        self.assertEqual(watch.crate_cef_version("156.9.0+156.0.40"), "156.0.40")
        self.assertIsNone(watch.cargo_lock_pin('name = "cefx"\nversion = "1"\n'))

    def test_the_codecs_script_pin_is_read(self):
        text = "set -euo pipefail\n\nCEF_VERSION=156.0.40\nCEF_BRANCH=8078\n"
        self.assertEqual(watch.codecs_script_pin(text), "156.0.40")

    def test_the_repos_own_files_can_be_read(self):
        # Whatever they pin today: the format is what is being checked.
        current = watch.read_pin()
        self.assertTrue(watch.safe(current["crate"]), current)
        watch.numbers(current["cef"])
        if current["codecs"]:
            watch.numbers(current["codecs"])

    def test_the_older_of_the_two_pins_counts(self):
        self.assertEqual(watch.oldest_pinned_cef(pin(codecs="156.0.9")), "156.0.9")
        self.assertEqual(watch.oldest_pinned_cef(pin(codecs="156.0.31")), "156.0.15")
        self.assertEqual(watch.oldest_pinned_cef(pin(codecs=None)), "156.0.15")


class SourceTests(unittest.TestCase):
    def test_the_index_gives_stable_builds_for_apple_silicon_newest_first(self):
        builds = watch.stable_builds(sample("index"))
        self.assertEqual(builds[0], ("158.0.3", "158.0.8127.18"))
        self.assertIn(("156.0.15", "156.0.8078.80"), builds)
        self.assertNotIn("158.0.1", [cef for cef, _ in builds])  # beta only
        # The Intel list has a made-up 999 that must not leak in.
        self.assertFalse(any(cef.startswith("999") for cef, _ in builds))

    def test_the_pinned_builds_chromium_is_found(self):
        builds = watch.stable_builds(sample("index"))
        self.assertEqual(watch.chromium_of(builds, "156.0.15"), "156.0.8078.80")
        self.assertIsNone(watch.chromium_of(builds, "1.2.3"))

    def test_yanked_crates_do_not_count(self):
        crate = sample("crate")
        crate["versions"][0]["yanked"] = True
        self.assertEqual(watch.crate_versions(crate)[0], "156.6.0+156.0.30")

    def test_chrome_stable_is_read_and_junk_is_not(self):
        self.assertEqual(watch.chrome_stable(sample("chrome")), "159.0.8154.13")
        self.assertIsNone(watch.chrome_stable([{"version": "<b>1</b>"}]))
        self.assertIsNone(watch.chrome_stable({}))


class CompareTests(unittest.TestCase):
    def test_everything_newer_is_named(self):
        result = watch.compare(pin(), **all_sources())
        text = "\n".join(result["news"])
        self.assertIn("cef crate 156.7.0+156.0.31", text)
        self.assertIn("CEF 156.0.31", text)
        self.assertIn("CEF 158.0.3", text)
        self.assertIn("Chrome 159.0.8154.13", text)
        self.assertEqual(result["pinned_chromium"], "156.0.8078.80")
        self.assertEqual(
            result["state"],
            {
                "crate": "156.7.0+156.0.31",
                "cef": "156.0.31",
                "cef_major": "158.0.3",
                "chrome": "159.0.8154.13",
            },
        )

    def test_a_crate_that_binds_the_same_cef_is_not_news(self):
        result = watch.compare(pin(crate="156.7.0+156.0.31", codecs="156.0.31"),
                               crate=sample("crate"))
        self.assertEqual(result["news"], [])

    def test_up_to_date_means_no_news(self):
        index = sample("index")
        index["macosarm64"]["versions"] = [
            v for v in index["macosarm64"]["versions"] if v["cef_version"].startswith("156.")
        ]
        chrome = [{"version": "156.0.8078.100"}]
        result = watch.compare(pin(crate="156.7.0+156.0.31", codecs="156.0.31"),
                               index=index, crate=sample("crate"), chrome=chrome)
        self.assertEqual(result["news"], [])

    def test_a_lagging_codecs_script_holds_the_pin_back(self):
        result = watch.compare(pin(crate="156.7.0+156.0.31", codecs="156.0.15"),
                               crate=sample("crate"))
        self.assertEqual(result["pinned"], "156.0.15")
        self.assertIn("crate", result["state"])

    def test_chrome_alone_compares_majors_without_the_index(self):
        result = watch.compare(pin(), chrome=[{"version": "156.0.9999.1"}])
        self.assertEqual(result["news"], [])
        result = watch.compare(pin(), chrome=[{"version": "157.0.1.1"}])
        self.assertEqual(result["state"], {"chrome": "157.0.1.1"})


class ReportTests(unittest.TestCase):
    def test_behind_opens_an_issue_with_the_label_and_a_marker(self):
        github = FakeGitHub()
        said = watch.report(github, pin(), all_sources(), NOW)
        self.assertIn("opened", said)
        (kind, body), = github.calls
        self.assertEqual(kind, "create")
        self.assertIn("CEF 156.0.15 (Chromium 156.0.8078.80)", body)
        self.assertEqual(watch.state_in(body)["cef"], "156.0.31")

    def test_an_open_issue_is_left_alone_when_nothing_changed(self):
        first = FakeGitHub()
        watch.report(first, pin(), all_sources(), NOW)
        body = first.calls[0][1]
        github = FakeGitHub({"number": 7, "body": body})
        said = watch.report(github, pin(), all_sources(), NOW)
        self.assertEqual(github.calls, [])
        self.assertIn("#7", said)

    def test_an_open_issue_is_updated_and_commented_when_something_is_new(self):
        first = FakeGitHub()
        watch.report(first, pin(), all_sources(), NOW)
        github = FakeGitHub({"number": 7, "body": first.calls[0][1]})
        sources = all_sources()
        sources["chrome"] = [{"version": "159.0.8154.40"}]
        watch.report(github, pin(), sources, NOW)
        self.assertEqual([call[0] for call in github.calls], ["edit", "comment"])
        self.assertIn("159.0.8154.40", github.calls[1][2])

    def test_a_source_that_is_down_is_not_a_change(self):
        first = FakeGitHub()
        watch.report(first, pin(), all_sources(), NOW)
        github = FakeGitHub({"number": 7, "body": first.calls[0][1]})
        sources = all_sources()
        sources["chrome"] = None
        said = watch.report(github, pin(), sources, NOW)
        self.assertEqual(github.calls, [])
        self.assertIn("nothing new", said)

    def test_every_source_down_changes_nothing(self):
        github = FakeGitHub()
        said = watch.report(github, pin(), {"index": None, "crate": None, "chrome": None}, NOW)
        self.assertEqual(github.calls, [])
        self.assertIn("no source", said)

    def test_up_to_date_opens_nothing(self):
        github = FakeGitHub()
        sources = {"index": None, "crate": sample("crate"), "chrome": None}
        said = watch.report(github, pin(crate="156.7.0+156.0.31", codecs=None), sources, NOW)
        self.assertEqual(github.calls, [])
        self.assertIn("up to date", said)

    def test_a_dry_run_prints_the_body(self):
        said = watch.report(None, pin(), all_sources(), NOW)
        self.assertIn("**New:**", said)
        self.assertIn("2026-11-22 06:00 UTC", said)

    def test_a_marker_that_is_not_json_is_ignored(self):
        self.assertEqual(watch.state_in("<!-- cef-watch {nope} -->"), {})
        self.assertEqual(watch.state_in(None), {})


class FetchTests(unittest.TestCase):
    def test_an_unreachable_source_is_none_not_an_exception(self):
        error = OSError("down")
        with unittest.mock.patch("urllib.request.urlopen", side_effect=error), \
                unittest.mock.patch("sys.stderr"):
            self.assertIsNone(watch.fetch_json("https://example.invalid/x.json"))

    def test_an_answer_that_is_not_json_is_none(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self):
                return b"<html>maintenance</html>"

        with unittest.mock.patch("urllib.request.urlopen", return_value=Response()), \
                unittest.mock.patch("sys.stderr"):
            self.assertIsNone(watch.fetch_json("https://example.invalid/x.json"))

    def test_the_whole_run_survives_every_source_being_down(self):
        with tempfile.TemporaryDirectory() as root:
            root = pathlib.Path(root)
            (root / "scripts").mkdir()
            (root / "Cargo.lock").write_text('name = "cef"\nversion = "156.3.0+156.0.15"\n')
            with unittest.mock.patch.object(watch, "ROOT", root), \
                    unittest.mock.patch.object(watch, "fetch_json", return_value=None), \
                    unittest.mock.patch("builtins.print"):
                self.assertEqual(watch.main(["--dry-run"]), 0)


if __name__ == "__main__":
    unittest.main()
