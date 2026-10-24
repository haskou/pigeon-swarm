# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for check_card_ids.py. Run: python3 -m unittest discover -s tools/flows -v"""

import contextlib
import io
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

import check_card_ids

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "root_scope"


def run(root, *scope):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = check_card_ids.main(["--root", str(root)] + list(scope))
    return code, out.getvalue()


class CardIdCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        shutil.copytree(FIXTURES / "clean", self.root, dirs_exist_ok=True)

    def tearDown(self):
        for current, dirs, _ in os.walk(self.root):
            for name in dirs:
                os.chmod(Path(current) / name, 0o755)
        self._tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def plant(self, fixture, target):
        shutil.copy(FIXTURES / "negative" / fixture, self.root / target)


class DetectionCase(CardIdCase):
    def test_clean_fixture_tree_passes(self):
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)

    def test_card_id_in_a_title_fails(self):
        self.plant("card_id_guide.md", "docs/guide.md")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("docs/guide.md:3: PS-068", out)

    def test_card_id_in_security_prose_fails(self):
        self.plant("card_id_security.md", "SECURITY.md")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("SECURITY.md:5: PS-143", out)

    def test_every_scanned_place_is_checked(self):
        for place in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs/guide.md", "docs/other.md"):
            with self.subTest(place=place):
                self.write(place, "Done in PS-010.\n")
                code, out = run(self.root)
                self.assertEqual(code, 1, out)
                self.assertIn("%s:1: PS-010" % place, out)
                self.write(place, "Clean.\n")

    def test_code_spans_and_code_blocks_are_scanned(self):
        self.write("docs/guide.md", "Run `PS-010`.\n\n```\nPS-011\n```\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("docs/guide.md:1: PS-010", out)
        self.assertIn("docs/guide.md:4: PS-011", out)

    def test_every_card_on_a_line_is_reported(self):
        self.write("docs/guide.md", "See PS-001, PS-002 and PS-1234.\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("(3)", out)

    def test_words_that_only_look_like_card_ids_pass(self):
        self.write("docs/guide.md", "UPS-1 and ps-1 and PS-x and PS- and OPS-12 and the PS5 console.\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)


class ScopeCase(CardIdCase):
    def test_default_scope_is_the_root_documents_and_top_level_docs(self):
        self.assertEqual(check_card_ids.DEFAULT_SCOPE, ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs"))

    def test_decision_logs_are_out_of_scope(self):
        self.write("docs/adr/0001.md", "Decided in PS-001.\n")
        self.write("docs/architecture/v1-design.md", "Amended by PS-002.\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_non_markdown_files_in_docs_are_not_scanned(self):
        self.write("docs/flows.yaml", "card: PS-001\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_missing_scope_entry_is_usage_error(self):
        (self.root / "SECURITY.md").unlink()
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("scope entry not found: SECURITY.md", out)

    def test_empty_scope_is_usage_error(self):
        (self.root / "empty").mkdir()
        code, out = run(self.root, "empty")
        self.assertEqual(code, 2, out)
        self.assertIn("refusing to pass on nothing", out)

    def test_non_utf8_file_is_usage_error(self):
        (self.root / "docs" / "bad.md").write_bytes(b"\x89PNG\xff\xfe")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)

    def test_unreadable_directory_is_usage_error(self):
        locked = self.root / "locked"
        locked.mkdir()
        (locked / "a.md").write_text("Clean.\n", encoding="utf-8")
        os.chmod(locked, 0)
        if os.access(locked, os.R_OK):  # running as root: permissions do not apply
            self.skipTest("directory permissions are not enforced")
        code, out = run(self.root, "locked")
        self.assertEqual(code, 2, out)


class FixtureCoverageCase(unittest.TestCase):
    """Every negative fixture is planted by some test, and every planted name exists (checked in both directions)."""

    def test_negative_fixtures_and_planting_tests_match(self):
        planted = set()
        for test_file in sorted(Path(__file__).resolve().parent.glob("test_check_*.py")):
            planted.update(re.findall(r'self\.plant\("([^"/]+\.md)"', test_file.read_text(encoding="utf-8")))
        on_disk = {path.name for path in (FIXTURES / "negative").iterdir()}
        self.assertTrue(planted, "no planting test found: the pattern is stale")
        self.assertEqual(planted - on_disk, set(), "planted but missing from fixtures/root_scope/negative/")
        self.assertEqual(on_disk - planted, set(), "in fixtures/root_scope/negative/ but planted by no test")


if __name__ == "__main__":
    unittest.main()
