# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for check_links.py. Run: python3 -m unittest discover -s tools/flows -v"""

import contextlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path

import check_links

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "root_scope"


def run(root, *scope):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = check_links.main(["--root", str(root)] + list(scope))
    return code, out.getvalue()


class LinkCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "docs" / "adr").mkdir(parents=True)
        (self.root / "internal").mkdir()
        (self.root / "site").mkdir()
        (self.root / "site" / "index.html").write_text('<a href="#top">top</a>\n', encoding="utf-8")
        (self.root / "docs" / "adr" / "0001.md").write_text("# ADR\n", encoding="utf-8")
        (self.root / "README.md").write_text("[adr](docs/adr/0001.md)\n", encoding="utf-8")
        (self.root / "CONTRIBUTING.md").write_text("[adr](docs/adr/0001.md)\n", encoding="utf-8")
        (self.root / "SECURITY.md").write_text("[adr](docs/adr/0001.md)\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class PassingCase(LinkCase):
    def test_resolving_links_pass(self):
        self.write("internal/README.md", "[spec](../docs/adr/0001.md#context) [dir](../docs/adr/) ![img](../README.md)\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("7 links: PASS", out)

    def test_urls_anchors_and_code_are_skipped(self):
        self.write("docs/a.md", "[web](https://example.org/x) [mail](mailto:a@b.c) [top](#top)\n"
                                "`[code](missing.md)`\n```\n[fenced](missing.md)\n```\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)


class BrokenCase(LinkCase):
    """Negative controls: each kind of broken link must fail."""

    def test_missing_file_fails(self):
        self.write("docs/a.md", "line one\nsee [old spec](specs/2026-10-22-pigeon-v1-design.md)\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL broken link: docs/a.md:2: specs/2026-10-22-pigeon-v1-design.md", out)

    def test_missing_file_with_anchor_fails(self):
        self.write("internal/a.md", "[x](../docs/spikes/S1.md#verdict)\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)

    def test_link_outside_the_repository_fails(self):
        self.write("docs/a.md", "[x](../../../../etc/hosts)\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("outside the repository", out)

    def test_angle_bracket_and_titled_links_are_checked(self):
        self.write("docs/a.md", "[x](<missing-one.md>) [y](missing-two.md \"title\")\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("missing-one.md", out)
        self.assertIn("missing-two.md", out)

    def test_nested_directory_is_scanned(self):
        self.write("internal/spikes/deep/a.md", "[x](nowhere.md)\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("internal/spikes/deep/a.md:1", out)


class ReferenceLinkCase(LinkCase):
    def test_resolving_reference_link_passes(self):
        self.write("internal/a.md", "See [the ADR][adr] and [adr][].\n\n[adr]: ../docs/adr/0001.md \"ADR\"\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_broken_reference_definition_fails(self):
        self.write("internal/a.md", "See [t][r].\n\n[r]: ../docs/nowhere.md\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("internal/a.md:3: ../docs/nowhere.md", out)

    def test_reference_without_definition_fails(self):
        self.write("docs/a.md", "See [t][missing].\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("[missing] (reference without a definition)", out)

    def test_reference_labels_are_case_insensitive(self):
        self.write("docs/a.md", "See [t][ADR One].\n\n[adr one]: adr/0001.md\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_references_in_code_are_skipped(self):
        self.write("docs/a.md", "`a[i][j]`\n```\n[r]: nowhere.md\nm[x][y]\n```\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)


class HtmlCase(LinkCase):
    """PS-153: href/src of site/*.html; each planted-bad page must fail, each good one must pass."""

    def page(self, body, name="site/index.html"):
        self.write(name, "<!doctype html><title>t</title>\n" + body + "\n")

    def test_resolving_html_references_pass(self):
        self.write("site/style.css", "")
        self.write("site/other.html", '<h2 id="deep">x</h2><a name="old"></a>\n')
        self.page('<link rel="stylesheet" href="style.css"><img src="../docs/adr/0001.md" alt="">\n'
                  '<a href="#main">m</a><main id="main"></main><a href="other.html#deep">d</a>'
                  '<a href="other.html#old">o</a><a href="#top">t</a><a href="#">h</a><a href="style.css?v=2">q</a>')
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_external_anchor_is_allowed_and_not_fetched(self):
        self.page('<a href="https://example.org/x#y">e</a><a href="mailto:a@b.c">m</a>')
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_missing_local_href_fails(self):
        self.page('<link rel="icon" href="missing.svg">')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL broken link: site/index.html:2: missing.svg", out)

    def test_missing_local_src_fails(self):
        self.page('<img src="nope.png" alt="">')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("site/index.html:2: nope.png", out)

    def test_unresolved_same_page_fragment_fails(self):
        self.page('<a href="#nowhere">x</a>')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("no element with id 'nowhere' in site/index.html", out)

    def test_unresolved_fragment_in_another_page_fails(self):
        self.write("site/other.html", '<h2 id="real">x</h2>\n')
        self.page('<a href="other.html#fake">x</a>')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("no element with id 'fake' in site/other.html", out)

    def test_fragment_is_case_sensitive(self):
        self.page('<a href="#Main">x</a><main id="main"></main>')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)

    def test_root_relative_and_protocol_relative_references_fail(self):
        self.page('<a href="/docs/adr/0001.md">a</a><img src="//cdn.example.org/x.png" alt="">')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertEqual(out.count("root-relative or protocol-relative"), 2, out)

    def test_html_reference_outside_the_repository_fails(self):
        self.page('<a href="../../../../etc/hosts">x</a>')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("outside the repository", out)

    def test_page_in_a_nested_site_folder_is_scanned(self):
        self.page('<a href="gone.html">x</a>', name="site/sub/page.html")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("site/sub/page.html:2: gone.html", out)

    def test_html_references_are_counted(self):
        self.page('<a href="#a">a</a><a id="a"></a>')
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("4 links: PASS", out)  # README, CONTRIBUTING and SECURITY 1 each + the one href of the rewritten index.html

    def test_missing_srcset_candidate_fails_and_resolving_ones_pass(self):
        self.write("site/a.png", "")
        self.page('<img srcset="a.png 1x, a2.png 2x" alt="">')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("site/index.html:2: a2.png", out)
        self.assertNotIn("a.png\n", out)
        self.page('<img srcset="a.png 1x, a.png 2x" alt="">')
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_unterminated_tag_at_end_of_file_is_a_scan_error(self):
        self.write("site/index.html", '<p>x</p>\n<a href="missing.html"')
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("unterminated tag", out)

    def test_xlink_href_is_checked(self):
        self.page('<svg><use xlink:href="sprite.svg#icon"/></svg>')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("sprite.svg#icon", out)

    def test_first_duplicate_attribute_wins(self):
        self.page('<a href="#top" href="missing.html">x</a>')
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.page('<a href="missing.html" href="#top">x</a>')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)

    def test_base_href_is_a_scan_error(self):
        self.page('<base href="sub/"><a href="#top">x</a>')
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("<base href>", out)

    def test_absent_site_folder_is_a_usage_error(self):
        import shutil
        shutil.rmtree(self.root / "site")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("scope entry not found: site", out)

    def test_site_is_not_an_optional_scope_entry(self):
        self.assertIn("site", check_links.DEFAULT_SCOPE)
        self.assertNotIn("site", check_links.OPTIONAL_SCOPE)


class UnreadableCase(LinkCase):
    def tearDown(self):
        for current, dirs, _ in os.walk(self.root):
            for name in dirs:
                os.chmod(Path(current) / name, 0o755)
        super().tearDown()

    def test_unreadable_directory_is_usage_error(self):
        self.write("internal/locked/a.md", "[x](nowhere.md)\n")
        locked = self.root / "internal" / "locked"
        os.chmod(locked, 0)
        if os.access(locked, os.R_OK):
            self.skipTest("running as a user that ignores directory permissions (root)")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("cannot read", out)

    def test_unreadable_file_is_usage_error(self):
        self.write("docs/locked.md", "[x](nowhere.md)\n")
        os.chmod(self.root / "docs" / "locked.md", 0)
        if os.access(self.root / "docs" / "locked.md", os.R_OK):
            self.skipTest("running as a user that ignores file permissions (root)")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)


class OptionalInternalCase(LinkCase):
    def test_absent_internal_folder_is_skipped_with_a_note(self):
        (self.root / "internal").rmdir()
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("internal/ absent", out)

    def test_present_internal_folder_is_still_checked(self):
        self.write("internal/plan.md", "[gone](missing.md)\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("internal/plan.md", out)

    def test_explicit_internal_scope_is_never_skipped(self):
        (self.root / "internal").rmdir()
        code, out = run(self.root, "internal")
        self.assertEqual(code, 2, out)


class UsageCase(LinkCase):
    def test_missing_scope_entry_is_usage_error(self):
        code, out = run(self.root, "no-such-dir")
        self.assertEqual(code, 2, out)

    def test_scope_without_markdown_is_usage_error(self):
        (self.root / "empty").mkdir()
        code, out = run(self.root, "empty")
        self.assertEqual(code, 2, out)
        self.assertIn("refusing to pass on nothing", out)



class RootDocumentsCase(unittest.TestCase):
    """CONTRIBUTING.md and SECURITY.md are in the default scope (PS-204); fixtures: fixtures/root_scope/."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        shutil.copytree(FIXTURES / "clean", self.root, dirs_exist_ok=True)
        (self.root / "site").mkdir()
        (self.root / "site" / "index.html").write_text("<p>Hello</p>\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def plant(self, fixture, target):
        shutil.copy(FIXTURES / "negative" / fixture, self.root / target)

    def test_default_scope_lists_both_root_documents(self):
        self.assertIn("CONTRIBUTING.md", check_links.DEFAULT_SCOPE)
        self.assertIn("SECURITY.md", check_links.DEFAULT_SCOPE)
        self.assertFalse(set(("CONTRIBUTING.md", "SECURITY.md")) & set(check_links.OPTIONAL_SCOPE))

    def test_clean_fixture_tree_passes(self):
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_broken_link_in_contributing_fails(self):
        self.plant("broken_link_contributing.md", "CONTRIBUTING.md")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("CONTRIBUTING.md:5: docs/no-such-guide.md", out)

    def test_broken_link_in_security_fails(self):
        self.plant("broken_link_security.md", "SECURITY.md")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("SECURITY.md:5: docs/no-such-policy.md", out)

    def test_missing_root_document_is_usage_error(self):
        for name in ("CONTRIBUTING.md", "SECURITY.md"):
            with self.subTest(name=name):
                (self.root / name).rename(self.root / (name + ".moved"))
                code, out = run(self.root)
                self.assertEqual(code, 2, out)
                self.assertIn("scope entry not found: " + name, out)
                (self.root / (name + ".moved")).rename(self.root / name)


if __name__ == "__main__":
    unittest.main()
