# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for check_generated.py. Run: python3 -m unittest discover -s tools/flows -v"""

import contextlib
import io
import os
import re
import tempfile
import unittest
from pathlib import Path

import check_generated


def run(root):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = check_generated.main(["--root", str(root)])
    return code, out.getvalue()


class TreeCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "crates" / "core" / "src").mkdir(parents=True)
        (self.root / "crates" / "core" / "src" / "lib.rs").write_text("//\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def plant(self, rel, file_name="output.bin"):
        path = self.root / rel
        path.mkdir(parents=True, exist_ok=True)
        (path / file_name).write_text("x", encoding="utf-8")
        return path


class CleanTreeCase(TreeCase):
    def test_tree_without_output_passes(self):
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)

    def test_empty_mount_point_is_allowed_and_noted(self):
        (self.root / "crates" / "s2" / "target").mkdir(parents=True)
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("note: empty crates/s2/target", out)

    def test_similar_names_are_not_output(self):
        self.plant("crates/targets")
        self.plant("docs/node_modules_notes")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)


class PlantedOutputCase(TreeCase):
    """Negative controls: each generated name, at the top and deep in the tree, must fail."""

    def test_each_generated_name_fails_at_top_level(self):
        for name in check_generated.GENERATED_NAMES:
            with self.subTest(name=name):
                path = self.plant(name)
                code, out = run(self.root)
                self.assertEqual(code, 1, out)
                self.assertIn("FAIL generated output in the tree: %s" % name, out)
                (path / "output.bin").unlink()
                path.rmdir()

    def test_nested_output_fails(self):
        self.plant("crates/s5/web/node_modules/pkg")
        self.plant("e2e/flows/test-results")
        self.plant("crates/s2/target/debug")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("crates/s5/web/node_modules", out)
        self.assertIn("e2e/flows/test-results", out)
        self.assertIn("crates/s2/target", out)
        self.assertIn("FAIL (3)", out)

    def test_output_holding_only_an_empty_subdir_fails(self):
        (self.root / "apps" / "client" / "target" / "debug").mkdir(parents=True)
        code, out = run(self.root)
        self.assertEqual(code, 1, out)

    def test_hidden_file_counts_as_content(self):
        self.plant("apps/client/target", file_name=".rustc_info.json")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)

    def test_symlink_named_like_output_fails(self):
        elsewhere = self.plant("../outside-%s" % os.getpid())
        try:
            (self.root / "crates" / "target").symlink_to(elsewhere, target_is_directory=True)
            code, out = run(self.root)
            self.assertEqual(code, 1, out)
            self.assertIn("crates/target (symlink)", out)
        finally:
            (elsewhere / "output.bin").unlink()
            elsewhere.rmdir()

    def test_dangling_symlink_named_like_output_fails(self):
        (self.root / "node_modules").symlink_to(self.root / "does-not-exist", target_is_directory=True)
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("node_modules (symlink)", out)


class IgnoredPathsCase(TreeCase):
    def test_output_under_ignored_prefixes_passes(self):
        for prefix in check_generated.IGNORED_PREFIXES:
            self.plant(prefix + "/sub/node_modules")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_prefix_match_is_by_path_component(self):
        self.plant("planning-extra/target")  # not under `planning`
        self.plant("tools/guards/fixtures-new/node_modules")  # not under `tools/guards/fixtures`
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL (2)", out)

    def test_ignored_prefixes_are_clean_relative_paths(self):
        for prefix in check_generated.IGNORED_PREFIXES:
            self.assertFalse(prefix.startswith("/") or prefix.endswith("/") or "\\" in prefix, prefix)
            self.assertNotIn("..", prefix.split("/"), prefix)
        self.assertEqual(len(set(check_generated.IGNORED_PREFIXES)), len(check_generated.IGNORED_PREFIXES))


class UnreadableDirectoryCase(TreeCase):
    def tearDown(self):
        for current, dirs, _ in os.walk(self.root):
            for name in dirs:
                os.chmod(Path(current) / name, 0o755)
        super().tearDown()

    def test_unreadable_directory_hiding_output_is_usage_error(self):
        self.plant("crates/s9/node_modules/pkg")
        locked = self.root / "crates" / "s9"
        os.chmod(locked, 0)
        if os.access(locked, os.R_OK):
            self.skipTest("running as a user that ignores directory permissions (root)")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("cannot read", out)

    def test_unreadable_output_directory_is_usage_error(self):
        path = self.plant("apps/client/target")
        os.chmod(path, 0)
        if os.access(path, os.R_OK):
            self.skipTest("running as a user that ignores directory permissions (root)")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)


class ReuseLintSyncCase(unittest.TestCase):
    """IGNORED_PREFIXES stays in step with the exclusions of tools/guards/reuse-lint.sh."""

    LINT = Path(__file__).resolve().parents[1] / "guards" / "reuse-lint.sh"

    def bash_array(self, text, name):
        match = re.search(r"^%s=\((.*?)\)" % name, text, re.M | re.S)
        self.assertIsNotNone(match, "array %s not found in %s" % (name, self.LINT))
        words = [w for line in match.group(1).splitlines() for w in line.split("#", 1)[0].split()]
        self.assertTrue(words, "array %s is empty" % name)
        return words

    def test_ignored_prefixes_match_reuse_lint_exclusions(self):
        text = self.LINT.read_text(encoding="utf-8")
        lint = set(self.bash_array(text, "excluded_top"))
        lint |= {"tools/" + name for name in self.bash_array(text, "excluded_tools")}
        lint |= set(self.bash_array(text, "excluded_paths"))
        lint -= set(check_generated.GENERATED_NAMES)
        self.assertEqual(set(check_generated.REUSE_LINT_EXCLUSIONS), lint)
        self.assertEqual(set(check_generated.IGNORED_PREFIXES),
                         lint | set(check_generated.EXTRA_IGNORED))

    def test_generated_names_are_never_ignored_prefixes(self):
        for name in check_generated.GENERATED_NAMES:
            self.assertNotIn(name, check_generated.IGNORED_PREFIXES)


class UsageCase(unittest.TestCase):
    def test_missing_root_is_usage_error(self):
        code, out = run(Path(tempfile.gettempdir()) / "no-such-root-for-check-generated")
        self.assertEqual(code, 2, out)

    def test_empty_root_is_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out = run(Path(tmp))
        self.assertEqual(code, 2, out)
        self.assertIn("refusing to pass on nothing", out)

    def test_root_that_is_a_file_is_usage_error(self):
        with tempfile.NamedTemporaryFile() as handle:
            code, out = run(Path(handle.name))
        self.assertEqual(code, 2, out)


if __name__ == "__main__":
    unittest.main()
