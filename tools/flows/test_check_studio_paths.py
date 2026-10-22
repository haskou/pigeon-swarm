# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for check_studio_paths.py. Run: python3 -m unittest discover -s tools/flows -v"""

import contextlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path

import check_studio_paths

CARD = '- {id: PS-001, t: "x", ac: ["%s"]}\n'
# The allowed cards, each naming an old path, as the real backlog does.
ALLOWED = "".join('- {id: %s, t: "x", ac: ["docs/spikes"]}\n' % card for card in check_studio_paths.ALLOWED_CARDS)


def run(root, *scope):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = check_studio_paths.main(["--root", str(root)] + list(scope))
    return code, out.getvalue()


class StudioPathsCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.write(".studio/rules.md", "See docs/architecture/v1-design.md and internal/spikes/.\n")
        self.write(".studio/roles/a.md", "Role.\n")
        self.write("planning/tasks.yaml", ALLOWED + CARD % "docs/architecture")
        self.write("CLAUDE.md", "Handbook.\n")
        self.write("AGENTS.md", "Agents.\n")
        self.write(".claude/agents/a.md", "Agent.\n")
        self.scope = (".studio", "planning/tasks.yaml", "CLAUDE.md", "AGENTS.md", ".claude/agents")

    def tearDown(self):
        for current, dirs, _ in os.walk(self.root):
            for name in dirs:
                os.chmod(Path(current) / name, 0o755)
        self._tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def run_check(self):
        return run(self.root, *self.scope)

    def test_clean_tree_passes(self):
        code, out = self.run_check()
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)

    def test_every_old_folder_is_flagged_in_every_scanned_place(self):
        places = [".studio/roles/a.md", "CLAUDE.md", "AGENTS.md", ".claude/agents/a.md"]
        for folder in check_studio_paths.OLD_FOLDERS:
            for place in places:
                with self.subTest(folder=folder, place=place):
                    self.write(place, "Read docs/%s/x.md first.\n" % folder)
                    code, out = self.run_check()
                    self.assertEqual(code, 1, out)
                    self.assertIn("%s:1" % place, out)
                    self.write(place, "Clean.\n")

    def test_old_folder_named_in_the_backlog_is_flagged(self):
        self.write("planning/tasks.yaml", ALLOWED + CARD % "docs/specs/v1.md")
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("planning/tasks.yaml:%d" % (len(check_studio_paths.ALLOWED_CARDS) + 1), out)

    def test_relative_absolute_and_wrapped_old_paths_are_flagged(self):
        for text in ("./docs/specs/x", "../docs/spikes/x", "/abs/docs/specs/x", "`docs/retros/x`",
                     "(docs/gates/x)", "[a](../docs/superpowers/plans)", "docs/specs"):
            with self.subTest(text=text):
                self.write("CLAUDE.md", "See %s now.\n" % text)
                code, out = self.run_check()
                self.assertEqual(code, 1, out)

    def test_comment_after_an_allowed_card_is_not_covered_by_it(self):
        self.write("planning/tasks.yaml", ALLOWED + "# see docs/spikes/x\n")
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("planning/tasks.yaml:%d" % (len(check_studio_paths.ALLOWED_CARDS) + 1), out)

    def test_backlog_item_in_another_format_cannot_run(self):
        self.write("planning/tasks.yaml", ALLOWED + "- id: PS-200\n  ac: docs/specs/y\n")
        code, out = self.run_check()
        self.assertEqual(code, 2, out)
        self.assertIn("card format", out)

    def test_new_locations_and_lookalikes_pass(self):
        self.write(".studio/rules.md", "internal/docs/spikes, old-docs/specs, docs/specs-archive, mydocs/specs, docs/architecture, internal/retros.\n")
        code, out = self.run_check()
        self.assertEqual(code, 0, out)

    def test_allowed_card_may_name_an_old_path_including_continuation_lines(self):
        self.write("planning/tasks.yaml", ALLOWED.replace('"docs/spikes"]}', '"x",\n   "docs/spikes gone"]}') + CARD % "docs/architecture")
        code, out = self.run_check()
        self.assertEqual(code, 0, out)

    def test_card_after_an_allowed_card_is_not_covered_by_it(self):
        self.write("planning/tasks.yaml", ALLOWED + CARD % "docs/gates/g.md")
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("planning/tasks.yaml:%d" % (len(check_studio_paths.ALLOWED_CARDS) + 1), out)

    def test_stale_allow_entry_fails(self):
        self.write("planning/tasks.yaml", ALLOWED.replace("docs/spikes", "fixed", 1))
        code, out = self.run_check()
        self.assertEqual(code, 1, out)
        self.assertIn("PS-133", out)

    def test_missing_scope_entry_cannot_run(self):
        os.remove(self.root / "AGENTS.md")
        code, out = self.run_check()
        self.assertEqual(code, 2, out)
        self.assertIn("not found: AGENTS.md", out)

    @unittest.skipUnless((check_studio_paths.ROOT / ".studio").exists(), "studio material is not in git (PS-150)")
    def test_every_default_scanned_entry_exists_in_the_real_studio_tree(self):
        for entry in check_studio_paths.DEFAULT_SCOPE:
            with self.subTest(entry=entry):
                self.assertTrue((check_studio_paths.ROOT / entry).exists(), entry)

    def test_renamed_directory_cannot_make_the_check_vacuous(self):
        (self.root / ".claude/agents/a.md").unlink()
        code, out = self.run_check()
        self.assertEqual(code, 2, out)
        self.assertIn("empty", out)

    def test_explicit_scope_with_nothing_present_cannot_run(self):
        with tempfile.TemporaryDirectory() as empty:
            code, out = run(empty, "CLAUDE.md")
        self.assertEqual(code, 2, out)

    def test_clean_clone_without_any_studio_material_skips_cleanly(self):
        with tempfile.TemporaryDirectory() as clone:
            (Path(clone) / "README.md").write_text("Product.\n", encoding="utf-8")
            code, out = run(clone)
        self.assertEqual(code, 0, out)
        self.assertIn("SKIP", out)

    def test_half_present_studio_still_fails_loudly(self):
        for entry in ("planning", "AGENTS.md", ".claude", ".studio"):
            path = self.root / entry
            shutil.rmtree(path) if path.is_dir() else path.unlink()
        code, out = run(self.root)  # default scope: only CLAUDE.md is left
        self.assertEqual(code, 2, out)
        self.assertIn("not found", out)

    def test_non_utf8_file_cannot_run(self):
        (self.root / "CLAUDE.md").write_bytes(b"\xff\xfe docs/specs")
        code, out = self.run_check()
        self.assertEqual(code, 2, out)
        self.assertIn("CLAUDE.md", out)

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "permission bits do not bind root")
    def test_unreadable_directory_cannot_run(self):
        os.chmod(self.root / ".studio/roles", 0o000)
        code, out = self.run_check()
        self.assertEqual(code, 2, out)


if __name__ == "__main__":
    unittest.main()
