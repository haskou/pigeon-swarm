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
import markdown_anchors

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "root_scope"
ANCHORS = Path(__file__).resolve().parent / "fixtures" / "anchors"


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
        self.write("internal/README.md", "[spec](../docs/adr/0001.md#adr) [dir](../docs/adr/) ![img](../README.md)\n")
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


class SlugCase(unittest.TestCase):
    """GitHub heading anchors: one behaviour per row; the expected values are what github.com generates."""

    ROWS = (
        ("# Plain title", "plain-title"),
        ("## 2.12 Strings registered by this ADR (ADR 0001 addendum [A14])", "212-strings-registered-by-this-adr-adr-0001-addendum-a14"),
        ("### 3.6.4 Binding to the `AccountId` and publication per network", "364-binding-to-the-accountid-and-publication-per-network"),
        ("# ADR 0014 \u2014 Transport", "adr-0014--transport"),
        ("## Spec \u00a74.5, a/b: c?", "spec-45-ab-c"),
        ("## Snake_case_name", "snake_case_name"),
        ("## _Slanted_ and **bold** and __bold__", "slanted-and-bold-and-bold"),
        ("## Caf\u00e9 \u00fcn\u00efcode", "caf\u00e9-\u00fcn\u00efcode"),
        ("## [Link](x.md) and ![alt](y.png) and [ref][r]", "link-and-alt-and-ref"),
        ("## Tom &amp; Jerry <kbd>Ctrl</kbd>", "tom--jerry-ctrl"),
        ("## Closed ##", "closed"),
        ("## Hash # inside", "hash--inside"),
        ("   ### Indented three spaces", "indented-three-spaces"),
        ("Setext\n======", "setext"),
        ("Two line\nsetext\n------", "two-line-setext"),
        ("## Escaped \\_underscore\\_ and \\*star\\*", "escaped-_underscore_-and-star"),
        ("## 2fa", "2fa"),
    )

    def test_slug_of_each_heading(self):
        for markdown, expected in self.ROWS:
            with self.subTest(markdown=markdown):
                self.assertEqual(markdown_anchors.heading_slugs(markdown), {expected})

    def test_duplicate_headings_get_numeric_suffixes(self):
        self.assertEqual(markdown_anchors.heading_slugs("# A\n# A\n# A\n"), {"a", "a-1", "a-2"})

    def test_a_suffix_that_is_already_a_heading_is_skipped(self):
        self.assertEqual(markdown_anchors.heading_slugs("# A\n# A-1\n# A\n"), {"a", "a-1", "a-2"})

    def test_lookalikes_that_are_not_headings_yield_nothing(self):
        for markdown in ("    # indented code\n", "#nospace\n", "```\n# fenced\n```\n", "~~~\n# tilde\n~~~\n",
                         "- item\n---\n", "| a |\n|---|\n", "####### seven\n", "---\ntitle: x\n---\n# Real\n"):
            with self.subTest(markdown=markdown):
                self.assertLessEqual(markdown_anchors.heading_slugs(markdown), {"real"})

    def test_text_after_a_closed_fence_is_scanned_again(self):
        self.assertEqual(markdown_anchors.heading_slugs("```\n# in\n```\n# out\n"), {"out"})

    def test_a_shorter_fence_does_not_close_a_longer_one(self):
        self.assertEqual(markdown_anchors.heading_slugs("````\n```\n# still in\n````\n# out\n"), {"out"})

    def test_anchor_values_come_from_real_attributes_only(self):
        for tag in ('<a href="https://x.org/?id=five">', '<a data-id="six">', '<a title="name=seven">', '<a href="#id=eight">',
                    '<span id="nine">', "<a>id=ten"):
            with self.subTest(tag=tag):
                self.assertEqual(markdown_anchors.explicit_anchors(tag + "x</a>\n"), set())

    def test_first_duplicate_attribute_wins_for_anchors(self):
        self.assertEqual(markdown_anchors.explicit_anchors('<a id="one" id="two" name="three"></a>'), {"one", "three"})

    def test_a_shorter_fence_line_does_not_close_a_longer_fence_for_anchors_and_links(self):
        text = '````\n```\n<a id="inside"></a>\n````\n<a id="after"></a>\n'
        self.assertEqual(markdown_anchors.explicit_anchors(text), {"after"})
        self.assertEqual(list(check_links.links("````\n```\n[x](in.md)\n````\n[y](out.md)\n")), [(5, "out.md")])

    def test_a_fence_closes_only_on_its_own_character(self):
        self.assertEqual(markdown_anchors.heading_slugs("```\n~~~\n# in\n```\n# out\n"), {"out"})

    def test_explicit_anchors_count_but_not_in_code(self):
        text = '<a id="one"></a> <a name=two></a> <a class="c" id=\'three\'></a>\n`<a id="four"></a>`\n```\n<a id="five"></a>\n```\n<div id="six"></div>\n'
        self.assertEqual(markdown_anchors.explicit_anchors(text), {"one", "two", "three"})


class AnchorCase(LinkCase):
    """PS-329: the `#fragment` of a relative Markdown link must match a heading slug or an explicit anchor."""

    def test_same_file_fragment_resolves(self):
        self.write("docs/a.md", "# Title\n\n[x](#title)\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_same_file_fragment_that_matches_nothing_fails(self):
        self.write("docs/a.md", "# Title\n\n[x](#other)\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL broken link: docs/a.md:3: #other (no heading or anchor 'other' in docs/a.md)", out)

    def test_fragment_in_another_file_that_matches_nothing_fails(self):
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.write("docs/a.md", "[x](adr/0001.md#adr) [y](adr/0001.md#nope)\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("docs/a.md:1: adr/0001.md#nope (no heading or anchor 'nope' in docs/adr/0001.md)", out)
        self.assertEqual(out.count("FAIL"), 2, out)  # one FAIL line for `nope` plus the summary line; `#adr` resolves

    def test_missing_file_is_reported_without_an_anchor_message(self):
        self.write("docs/a.md", "[x](missing.md#nope)\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertNotIn("no heading", out)

    def test_top_and_empty_fragments_always_resolve(self):
        self.write("docs/a.md", "[x](#top) [y](adr/0001.md#TOP) [z](#) [w](adr/0001.md#)\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_fragment_is_case_sensitive_and_percent_decoded(self):
        self.write("docs/a.md", "# Caf\u00e9\n\n[ok](#caf%C3%A9)\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.write("docs/a.md", "# Caf\u00e9\n\n[bad](#Caf%C3%A9)\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)

    def test_fragment_into_a_non_markdown_target_is_skipped(self):
        self.write("docs/page.html", "<p>x</p>\n")
        self.write("docs/code.rs", "fn main() {}\n")
        self.write("docs/a.md", "[h](page.html#nowhere) [s](code.rs#L10) [d](adr/#nowhere) [d](adr#nowhere)\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_extension_match_is_case_insensitive(self):
        self.write("docs/Upper.MD", "# Title\n")
        self.write("docs/a.md", "[x](Upper.MD#nope)\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)

    def test_explicit_anchor_tag_resolves(self):
        self.write("docs/b.md", '# B\n<a id="legacy"></a>\n')
        self.write("docs/a.md", "[x](b.md#legacy)\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_unreadable_target_is_a_usage_error(self):
        self.write("docs/locked.md", "# Title\n")
        self.write("docs/a.md", "[x](locked.md#title)\n")
        os.chmod(self.root / "docs" / "locked.md", 0)
        try:
            if os.access(self.root / "docs" / "locked.md", os.R_OK):
                self.skipTest("running as a user that ignores file permissions (root)")
            code, out = run(self.root, "docs/a.md")
        finally:
            os.chmod(self.root / "docs" / "locked.md", 0o644)
        self.assertEqual(code, 2, out)
        self.assertIn("cannot read docs/locked.md", out)

    def test_target_that_is_not_utf8_is_a_usage_error(self):
        (self.root / "docs" / "binary.md").write_bytes(b"# T\n\xff\xfe\n")
        self.write("docs/a.md", "[x](binary.md#t)\n")
        code, out = run(self.root, "docs/a.md")
        self.assertEqual(code, 2, out)
        self.assertIn("cannot read docs/binary.md", out)

    def test_byte_order_mark_does_not_hide_the_first_heading(self):
        (self.root / "docs" / "bom.md").write_bytes("\ufeff# First\n\n## Second\n".encode("utf-8"))
        self.write("docs/a.md", "[x](bom.md#first) [y](bom.md#second)\n")
        code, out = run(self.root, "docs/a.md")
        self.assertEqual(code, 0, out)

    def test_link_without_a_fragment_never_reads_the_target(self):
        (self.root / "docs" / "binary.md").write_bytes(b"\xff\xfe")
        self.write("docs/a.md", "[x](binary.md)\n")
        code, out = run(self.root, "docs/a.md")
        self.assertEqual(code, 0, out)

    def test_fragment_link_outside_the_repository_is_still_outside(self):
        self.write("docs/a.md", "[x](../../x.md#t)\n")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("outside the repository", out)


class AnchorCorpusCase(unittest.TestCase):
    """Fixture corpus fixtures/anchors/: `valid/` must pass as a whole, each file of `broken/` must fail with its own message."""

    EXPECTED_BROKEN = {
        "anchor_inside_long_fence.md": "no heading or anchor 'inside-long-fence' in docs/headings.md",
        "anchor_inside_code_span.md": "no heading or anchor 'in-code' in docs/anchor_inside_code_span.md",
        "attribute_text_is_not_an_anchor.md": "no heading or anchor 'seven' in docs/attribute_text_is_not_an_anchor.md",
        "cross_file_missing.md": "headings.md#no-such-heading (no heading or anchor 'no-such-heading' in docs/headings.md)",
        "data_attribute_is_not_an_anchor.md": "no heading or anchor 'six' in docs/data_attribute_is_not_an_anchor.md",
        "dotted_number_slug.md": "no heading or anchor '2.12-strings-registered-by-this-adr' in docs/headings.md",
        "duplicate_suffix_too_high.md": "no heading or anchor 'notes-3' in docs/headings.md",
        "heading_inside_fence.md": "no heading or anchor 'not-a-heading-inside-a-fence' in docs/headings.md",
        "href_query_is_not_an_anchor.md": "no heading or anchor 'five' in docs/href_query_is_not_an_anchor.md",
        "percent_encoded_space.md": "no heading or anchor 'setext title' in docs/headings.md",
        "reference_definition.md": "docs/reference_definition.md:4: headings.md#no-such-heading",
        "same_file_missing.md": "no heading or anchor 'no-such-heading' in docs/same_file_missing.md",
        "wrong_case.md": "no heading or anchor 'Notes' in docs/headings.md",
    }

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        shutil.copytree(ANCHORS / "valid", self.root / "docs")
        (self.root / "README.md").write_text("[docs](docs/headings.md)\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def test_valid_corpus_passes(self):
        code, out = run(self.root, "README.md", "docs")
        self.assertEqual(code, 0, out)

    def test_every_valid_heading_is_linked_somewhere(self):
        text = (ANCHORS / "valid" / "headings.md").read_text(encoding="utf-8")
        self.assertGreaterEqual(len(markdown_anchors.heading_slugs(text)), 18)
        self.assertGreaterEqual(len(markdown_anchors.explicit_anchors(text)), 3)

    def test_broken_fixture_list_matches_the_directory(self):
        self.assertEqual(sorted(path.name for path in (ANCHORS / "broken").iterdir()), sorted(self.EXPECTED_BROKEN))

    def test_each_broken_fixture_fails_with_its_message(self):
        for name, message in sorted(self.EXPECTED_BROKEN.items()):
            with self.subTest(fixture=name):
                shutil.copy(ANCHORS / "broken" / name, self.root / "docs" / name)
                code, out = run(self.root, "docs/" + name)
                (self.root / "docs" / name).unlink()
                self.assertEqual(code, 1, out)
                self.assertIn(message, out)
                self.assertIn("FAIL (1)", out)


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
