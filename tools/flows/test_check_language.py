# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for check_language.py. Run: python3 -m unittest discover -s tools/flows -v"""

import contextlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path

import check_language

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "root_scope"

ALLOWED = next(iter(check_language.ALLOWED_FILES))


def run(root, *scope):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = check_language.main(["--root", str(root)] + list(scope))
    return code, out.getvalue()


class LanguageCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.write("README.md", "# Project\n\nA decentralized messenger.\n")
        self.write("docs/adr/0001.md", "The seed is shown once (see https://example.org/docs/en/la/).\n")
        for allowed in check_language.ALLOWED_FILES:
            self.write(allowed, "| ES | EN |\n| semilla | seed |\n")
        self.write("site/index.html", "<p>A decentralized messenger.</p>\n")
        self.write("CONTRIBUTING.md", "# Contributing\n\nRun the checks first.\n")
        self.write("SECURITY.md", "# Security\n\nReport a vulnerability privately.\n")
        self.write("design/notes.md", "# Design notes\n\nThe seed is shown once.\n")
        self.write("e2e/flows.yaml", 'title: "Create an identity"\n')
        self.write("e2e/README.md", "# e2e\n\nA table of flows.\n")

    def tearDown(self):
        for current, dirs, _ in os.walk(self.root):
            for name in dirs:
                os.chmod(Path(current) / name, 0o755)
        self._tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class PassingCase(LanguageCase):
    def test_english_tree_passes(self):
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)

    def test_english_words_close_to_spanish_ones_pass(self):
        self.write("docs/a.md", "Elsewhere, delays, Red row, solo, sin(x), con, enable, clavicle, Sonar, at the end\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)


ENGLISH_CORPUS = """His son made hay while the sun shone, and lo and behold, the clave rhythm returned.
See para 3: the sus verdict was a red herring. Code tokens appear as `el.textContent = label`, `<html lang="en">`, `el.dataset.la`,
`https://example.org/docs/en/`, `path/el/file`, `el_id`, `en-US` and `x.en`.
A node keeps its keys, ports and devices; the seed is shown once; mailboxes are padded.
"""


class EnglishCorpusCase(LanguageCase):
    def test_english_corpus_passes(self):
        self.assertEqual(check_language.findings(ENGLISH_CORPUS), [])

    def test_english_corpus_passes_through_main(self):
        self.write("docs/english.md", ENGLISH_CORPUS)
        code, out = run(self.root)
        self.assertEqual(code, 0, out)


class CodeTokenTradeOffCase(LanguageCase):
    def test_bare_code_token_spelling_a_listed_word_fails_loudly(self):
        # Documented trade-off (check_language.py, `_EDGE`): code is scanned on purpose, so a variable
        # named like a Spanish word with spaces around it (`const la = 1`) is flagged; rename it or allow
        # the file with a reason.
        self.write("docs/a.md", "`const la = 1;`\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)


class PlantedSpanishCase(LanguageCase):
    """Negative controls: each kind of Spanish marker must fail, wherever it sits."""

    def test_planted_word_fails(self):
        self.write("docs/a.md", "ok\nspec §4.4: \"cifrados con una clave derivada de la semilla\"\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("docs/a.md:2:", out)

    def test_word_inside_code_span_fails(self):
        self.write("internal/spikes/S2.md", "says `HKDF-SHA256(semilla, info=...)`\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("'semilla'", out)

    def test_spanish_punctuation_fails(self):
        self.write("docs/a.md", "¿Un puerto?\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)

    def test_capitalized_word_fails(self):
        self.write("docs/flows.yaml", 'title: "Crear una red privada"\n')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)

    def test_spanish_in_the_flow_registry_fails(self):
        self.write("e2e/flows.yaml", 'title: "Crear una red privada"\n')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("e2e/flows.yaml:1", out)

    def test_spanish_in_the_e2e_readme_fails(self):
        self.write("e2e/README.md", "# e2e\n\nLa semilla es secreta.\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("e2e/README.md:3", out)

    def test_default_scope_names_the_two_files_that_left_docs(self):
        for entry in ("e2e/flows.yaml", "e2e/README.md"):
            with self.subTest(entry=entry):
                self.assertIn(entry, check_language.DEFAULT_SCOPE)
                self.assertNotIn(entry, check_language.OPTIONAL_SCOPE)

    def test_the_real_e2e_files_pass_the_default_scope_entries(self):
        real = Path(__file__).resolve().parents[2]
        code, out = run(real, "e2e/flows.yaml", "e2e/README.md")
        self.assertEqual(code, 0, out)

    def test_every_listed_word_is_detected(self):
        for word in check_language.SPANISH_WORDS:
            with self.subTest(word=word):
                self.assertTrue(check_language.findings("x %s y" % word), word)


class AllowListCase(LanguageCase):
    def test_allowed_file_may_quote_spanish(self):
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_allowed_file_without_spanish_fails(self):
        self.write(ALLOWED, "English only now.\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("has none", out)

    def test_missing_allowed_file_fails(self):
        (self.root / ALLOWED).unlink()
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("does not exist", out)

    def test_allow_entries_are_relative_paths_with_reasons(self):
        for rel, reason in check_language.ALLOWED_FILES.items():
            self.assertFalse(rel.startswith("/") or ".." in rel.split("/"), rel)
            self.assertTrue(reason.strip(), rel)


class UsageCase(LanguageCase):
    def test_unreadable_directory_is_usage_error(self):
        hidden = self.root / "internal" / "locked"
        hidden.mkdir()
        (hidden / "a.md").write_text("una semilla\n", encoding="utf-8")
        os.chmod(hidden, 0)
        if os.access(hidden, os.R_OK):
            self.skipTest("running as a user that ignores directory permissions (root)")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("cannot read", out)

    def test_non_utf8_file_is_usage_error(self):
        (self.root / "docs" / "bad.md").write_bytes(b"\xff\xfe\x00")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)

    def test_non_utf8_markdown_file_still_exits_2(self):
        (self.root / "docs" / "bad.md").write_bytes(b"\x89PNG\xff\xfe")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)

    def test_planted_png_is_skipped_and_counted(self):
        (self.root / "docs" / "assets").mkdir()
        (self.root / "docs" / "assets" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\xff\xfe")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("1 non-text skipped", out)

    def test_file_of_unknown_type_fails(self):
        (self.root / "docs" / "notes.xyz").write_text("plain english\n", encoding="utf-8")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("docs/notes.xyz: unknown file type '.xyz'", out)

    def test_file_without_extension_fails(self):
        (self.root / "docs" / "NOTES").write_text("plain english\n", encoding="utf-8")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("docs/NOTES: unknown file type ''", out)

    def test_every_binary_extension_is_skipped_not_failed(self):
        for extension in check_language.BINARY_EXTENSIONS:
            with self.subTest(extension=extension):
                path = self.root / "docs" / ("image" + extension.upper())
                path.write_bytes(b"\xff\xfe")
                code, out = run(self.root)
                self.assertEqual(code, 0, out)
                path.unlink()

    def test_binary_and_text_extension_lists_do_not_overlap(self):
        self.assertFalse(set(check_language.TEXT_EXTENSIONS) & set(check_language.BINARY_EXTENSIONS))

    def test_absent_internal_folder_is_skipped_with_a_note(self):
        shutil.rmtree(self.root / "internal")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("internal/ absent", out)

    def test_absent_site_folder_is_a_usage_error_and_present_site_is_scanned(self):
        self.write("site/index.html", "<p>La semilla es secreta.</p>\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("site/index.html:1", out)
        shutil.rmtree(self.root / "site")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("scope entry not found: site", out)

    def test_site_is_not_an_optional_scope_entry(self):
        self.assertIn("site", check_language.DEFAULT_SCOPE)
        self.assertNotIn("site", check_language.OPTIONAL_SCOPE)

    def test_present_internal_folder_is_still_scanned(self):
        self.write("internal/plan.md", "La semilla es secreta.\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("internal/plan.md:1", out)

    def test_explicit_internal_scope_is_never_skipped(self):
        shutil.rmtree(self.root / "internal")
        code, out = run(self.root, "internal")
        self.assertEqual(code, 2, out)

    def test_missing_scope_entry_is_usage_error(self):
        code, out = run(self.root, "no-such-dir")
        self.assertEqual(code, 2, out)

    def test_empty_scope_is_usage_error(self):
        (self.root / "empty").mkdir()
        code, out = run(self.root, "empty")
        self.assertEqual(code, 2, out)



class RootDocumentsAndDesignCase(unittest.TestCase):
    """CONTRIBUTING.md, SECURITY.md and design/ are in the default scope (PS-204); fixtures: fixtures/root_scope/."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        shutil.copytree(FIXTURES / "clean", self.root, dirs_exist_ok=True)
        (self.root / "site").mkdir()
        (self.root / "site" / "index.html").write_text("<p>Hello</p>\n", encoding="utf-8")
        (self.root / "e2e").mkdir()
        (self.root / "e2e" / "flows.yaml").write_text('title: "Create an identity"\n', encoding="utf-8")
        (self.root / "e2e" / "README.md").write_text("# e2e\n", encoding="utf-8")
        for allowed in check_language.ALLOWED_FILES:  # a stale allow entry is itself a failure
            path = self.root / allowed
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("| ES | EN |\n| semilla | seed |\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def plant(self, fixture, target):
        shutil.copy(FIXTURES / "negative" / fixture, self.root / target)

    def test_default_scope_lists_the_root_documents_and_design(self):
        for entry in ("CONTRIBUTING.md", "SECURITY.md", "design"):
            with self.subTest(entry=entry):
                self.assertIn(entry, check_language.DEFAULT_SCOPE)
                self.assertNotIn(entry, check_language.OPTIONAL_SCOPE)

    def test_clean_fixture_tree_passes(self):
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_spanish_in_contributing_fails(self):
        self.plant("spanish_contributing.md", "CONTRIBUTING.md")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("CONTRIBUTING.md:5", out)

    def test_spanish_in_security_fails(self):
        self.plant("spanish_security.md", "SECURITY.md")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("SECURITY.md:5", out)

    def test_spanish_in_a_nested_docs_folder_fails(self):
        self.plant("spanish_nested_guide.md", "docs/guide/cli.md")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("docs/guide/cli.md:5", out)

    def test_spanish_in_every_depth_of_docs_fails(self):
        for place in ("docs/security/x.md", "docs/a/b/c/deep.md"):
            with self.subTest(place=place):
                path = self.root / place
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("La semilla es secreta.\n", encoding="utf-8")
                code, out = run(self.root)
                self.assertEqual(code, 1, out)
                self.assertIn("%s:1" % place, out)
                path.unlink()

    def test_spanish_in_a_markdown_extension_file_fails(self):
        for name in ("long.markdown", "upper.MD", "upper.MARKDOWN"):
            with self.subTest(name=name):
                path = self.root / "docs" / "guide" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("La semilla es secreta.\n", encoding="utf-8")
                code, out = run(self.root)
                self.assertEqual(code, 1, out)
                self.assertIn("docs/guide/%s:1" % name, out)
                path.unlink()

    def test_symlinked_folder_in_the_scope_is_usage_error(self):
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "x.md").write_text("La semilla es secreta.\n", encoding="utf-8")
        (self.root / "docs" / "linked").symlink_to(elsewhere, target_is_directory=True)
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("symlinked folder is not scanned: docs/linked", out)

    def test_spanish_text_in_design_fails(self):
        self.plant("spanish_design_notes.md", "design/notes.md")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("design/notes.md:5", out)

    def test_spanish_in_a_design_script_json_fails(self):
        (self.root / "design" / "card.script.json").write_text('{"title": "La semilla es secreta"}\n', encoding="utf-8")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("design/card.script.json:1", out)

    def test_figcraft_and_png_in_design_are_binary_and_counted(self):
        (self.root / "design" / "card.figcraft").write_bytes(b"PK\x03\x04\xff\xfe La semilla")
        (self.root / "design" / "render.PNG").write_bytes(b"\x89PNG\r\n\x1a\n\xff\xfe")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("2 non-text skipped", out)

    def test_ds_store_in_design_is_skipped_but_other_nameless_files_fail(self):
        (self.root / "design" / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1\xff")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        (self.root / "design" / "NOTES").write_text("plain english\n", encoding="utf-8")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("design/NOTES: unknown file type ''", out)

    def test_every_design_text_format_is_scanned(self):
        for extension in (".json", ".mjs", ".astro", ".lock", ".webmanifest", ".vectorcraft"):
            with self.subTest(extension=extension):
                path = self.root / "design" / ("planted" + extension)
                path.write_text("La semilla es secreta.\n", encoding="utf-8")
                code, out = run(self.root)
                self.assertEqual(code, 1, out)
                self.assertIn("design/planted" + extension + ":1", out)
                path.unlink()

    def test_missing_design_folder_is_usage_error(self):
        shutil.rmtree(self.root / "design")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("scope entry not found: design", out)


if __name__ == "__main__":
    unittest.main()
