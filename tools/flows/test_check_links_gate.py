# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for links_gate.py: a negative control for every rule of `lychee.toml` and of the wrapper (needs `lychee` on the PATH).

Run: python3 -m unittest discover -s tools/flows -v
"""

import contextlib
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import links_gate

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "root_scope"
ANCHORS = Path(__file__).resolve().parent / "fixtures" / "anchors"
LYCHEE_VERSION = "0.24.2"  # the pin of tools/dev/Dockerfile; lychee.toml and the report fields are the ones of this version


def run(root, *scope):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = links_gate.main(["--root", str(root)] + list(scope))
    return code, out.getvalue()


class LinkCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.write("docs/adr/0001.md", "# ADR\n")
        self.write("internal/index.md", "# Internal\n")
        self.write("design/landing/index.html", '<a href="#top">top</a>\n')
        for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md"):
            self.write(name, "[adr](docs/adr/0001.md)\n")

    def tearDown(self):
        for current, dirs, _ in os.walk(self.root):
            for name in dirs:
                os.chmod(Path(current) / name, 0o755)
        self._tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def fails(self, expected_line):
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn(expected_line, out)
        return out


class ToolCase(unittest.TestCase):
    def test_lychee_is_the_pinned_version(self):
        version = subprocess.run(["lychee", "--version"], stdout=subprocess.PIPE, text=True, check=True).stdout
        self.assertEqual(version.strip(), "lychee " + LYCHEE_VERSION)


class ConfigRuleCase(LinkCase):
    """Rules of lychee.toml: each case fails when its key is removed or the planted link is not reported."""

    def test_resolving_links_pass(self):
        self.write("internal/a.md", "[spec](../docs/adr/0001.md#adr) [dir](../docs/adr/) ![img](../README.md)\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)

    def test_remote_links_are_not_fetched(self):  # offline = true: nothing listens on port 9 of localhost, a fetch would fail
        self.write("docs/a.md", "[web](http://127.0.0.1:9/x) [mail](mailto:a@b.c)\n")
        self.write("design/landing/index.html", '<a href="http://127.0.0.1:9/y">e</a>\n')
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_code_is_not_scanned(self):
        self.write("docs/a.md", "`[code](missing.md)`\n```\n[fenced](missing.md)\n```\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_missing_file_fails_with_its_line(self):
        self.write("docs/a.md", "line one\nsee [old spec](specs/old.md) and [x](<angle.md>) [y](titled.md \"t\")\n")
        out = self.fails("docs/a.md:2: file://")
        for name in ("specs/old.md", "angle.md", "titled.md"):
            self.assertIn(name, out)

    def test_missing_reference_definition_target_fails(self):
        self.write("docs/a.md", "See [t][r].\n\n[r]: nowhere.md\n")
        self.fails("docs/a.md:1: file://")  # the line of the use, not of the definition

    def test_missing_html_reference_fails(self):
        self.write("design/landing/index.html", '<link rel="icon" href="missing.svg"><img src="nope.png" alt="">\n')
        out = self.fails("design/landing/index.html:1: file://")
        self.assertIn("missing.svg", out)
        self.assertIn("nope.png", out)

    def test_markdown_fragment_must_match_a_heading_or_anchor(self):
        self.write("docs/a.md", "# Title\n\n[ok](#title) [ok2](adr/0001.md#adr) [anchor](b.md#legacy) [bad](#other)\n[bad2](adr/0001.md#nope)\n")
        self.write("docs/b.md", '<a id="legacy"></a>\n')
        out = self.fails("docs/a.md:3: file://")
        self.assertIn("#other", out)
        self.assertIn("#nope", out)
        self.assertEqual(out.count("FAIL broken link"), 2, out)

    def test_html_fragment_must_match_an_id(self):
        self.write("design/landing/other.html", '<h2 id="real">x</h2><a name="old"></a>\n')
        self.write("design/landing/index.html", '<a href="other.html#real">a</a><a href="other.html#old">b</a><a href="#main">c</a><main id="main"></main>\n')
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.write("design/landing/index.html", '<a href="other.html#fake">a</a><a href="#nowhere">b</a>\n')
        out = self.fails("#fake")
        self.assertIn("#nowhere", out)

    def test_every_file_of_the_scope_is_read_including_hidden_and_nested_folders(self):
        self.write("internal/spikes/deep/a.md", "[x](nowhere.md)\n")
        self.write("docs/.hidden/b.md", "[x](nowhere.md)\n")
        self.write(".gitignore", "docs/ignored.md\n")
        self.write("docs/ignored.md", "[x](nowhere.md)\n")
        out = self.fails("internal/spikes/deep/a.md:1")
        self.assertIn("docs/.hidden/b.md:1", out)
        self.assertIn("docs/ignored.md:1", out)


class UndefinedLabelCase(LinkCase):
    def test_reference_without_a_definition_fails(self):
        self.write("docs/a.md", "See [t][missing] and [collapsed][].\n")
        out = self.fails("docs/a.md:1: [missing] (reference without a definition)")
        self.assertIn("[collapsed] (reference without a definition)", out)

    def test_defined_labels_pass_case_insensitively(self):
        self.write("docs/a.md", "See [t][adr  one] and [Adr One][].\n\n[ADR One]: adr/0001.md \"ADR\"\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_references_in_code_are_skipped_and_the_text_after_a_fence_is_scanned_again(self):
        self.write("docs/a.md", "`a[i][j]`\n```\nm[x][y]\n```\nafter [t][late]\n````\n```\nm[z][w]\n````\n")
        out = self.fails("docs/a.md:5: [late] (reference without a definition)")
        self.assertEqual(out.count("reference without a definition"), 1, out)

    def test_undefined_labels_returns_line_and_label(self):
        self.assertEqual(links_gate.undefined_labels("[a][b]\n[b]: x.md\n[c][]\n"), [(3, "c")])

    def test_definition_without_a_destination_is_not_a_definition(self):
        self.write("docs/a.md", "See [t][r] and [s][q].\n\n[r]:\n[q]: \n")
        out = self.fails("docs/a.md:1: [r] (reference without a definition)")
        self.assertIn("[q] (reference without a definition)", out)

    def test_unused_definition_with_a_broken_target_fails(self):  # lychee reads a definition only when it is used
        self.write("docs/a.md", "Text.\n\n[r]: nowhere.md\n")
        out = self.fails("docs/a.md:3: [r] (reference definition never used)")
        self.assertEqual(out.count("FAIL broken link"), 1, out)

    def test_unused_definition_with_a_valid_target_fails_too(self):
        self.write("docs/a.md", "Text.\n\n[r]: adr/0001.md\n")
        self.fails("docs/a.md:3: [r] (reference definition never used)")

    def test_definitions_used_in_any_form_pass_and_footnotes_are_not_definitions(self):
        self.write("docs/a.md", "Full [t][a], collapsed [B][], shortcut [c], note[^1].\n\n[A]: adr/0001.md\n[b]: adr/0001.md\n[C]: adr/0001.md\n[^1]: A note.\n[^2]: An orphan note, no link.\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_used_definition_with_a_broken_target_still_fails_on_the_use(self):
        self.write("docs/a.md", "Shortcut [r].\n\n[r]: nowhere.md\n")
        out = self.fails("docs/a.md:1: file://")
        self.assertNotIn("never used", out)


class ScopeCase(LinkCase):
    def test_scope_without_files_is_refused(self):
        (self.root / "empty").mkdir()
        code, out = run(self.root, "empty")
        self.assertEqual(code, 2, out)
        self.assertIn("refusing to pass on nothing", out)

    def test_missing_scope_entry_is_refused(self):
        code, out = run(self.root, "no-such-dir")
        self.assertEqual(code, 2, out)
        self.assertIn("scope entry not found: no-such-dir", out)

    def test_default_scope_names_the_landing_and_no_site_entry(self):
        self.assertIn("design/landing", links_gate.DEFAULT_SCOPE)
        self.assertNotIn("site", links_gate.DEFAULT_SCOPE)

    def test_every_required_default_entry_is_refused_when_absent(self):
        for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs", "design/landing"):
            with self.subTest(name=name):
                moved = self.root / (name + ".moved")
                (self.root / name).rename(moved)
                code, out = run(self.root)
                moved.rename(self.root / name)
                self.assertEqual(code, 2, out)
                self.assertIn("scope entry not found: " + name, out)

    def test_absent_internal_folder_is_skipped_with_a_note_but_an_explicit_scope_is_refused(self):
        shutil.rmtree(self.root / "internal")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("internal/ absent", out)
        code, out = run(self.root, "internal")
        self.assertEqual(code, 2, out)

    def test_file_that_is_not_utf8_is_refused(self):
        for name in ("docs/binary.md", "design/landing/binary.html"):
            with self.subTest(name=name):
                path = self.root / name
                path.write_bytes(b"# T\n\xff\xfe\n")
                code, out = run(self.root)
                path.unlink()
                self.assertEqual(code, 2, out)
                self.assertIn("cannot read " + name, out)

    def test_path_with_glob_characters_in_any_part_is_refused(self):  # lychee tests the whole input string, not the file name
        for name in ("a[1].md", "a{b}.md", "a*.md", "a?.md", "a[1]/b.md", "a?/b.md", "a{b}/c/d.md", "a*/b.md"):
            with self.subTest(name=name):
                self.write("docs/" + name, "[x](nowhere.md)\n")
                code, out = run(self.root)
                planted = self.root / "docs" / name.split("/")[0]
                if planted.is_dir():
                    shutil.rmtree(planted)
                else:
                    planted.unlink()
                self.assertEqual(code, 2, out)
                self.assertIn("as a glob", out)

    def test_glob_characters_in_the_path_of_the_root_are_refused(self):  # lychee gets the absolute path, and would skip every file
        parent = self.root / "root[1]"
        parent.mkdir()
        shutil.copytree(self.root / "docs", parent / "docs")
        for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md"):
            shutil.copy(self.root / name, parent / name)
        shutil.copytree(self.root / "design", parent / "design")
        code, out = run(parent)
        self.assertEqual(code, 2, out)
        self.assertIn("as a glob", out)

    def test_base_element_is_refused_in_html_and_in_markdown(self):
        planted = {
            "design/landing/index.html": '<base href="https://cdn.example/">\n',
            "design/landing/page.html": "<BASE\n HREF='https://cdn.example/'>\n",
            "design/landing/self.html": "<base/>\n",
            "docs/a.md": "Text\n\n<base href=\"https://cdn.example/\">\n",
        }
        for name, text in planted.items():
            with self.subTest(name=name):
                path = self.root / name
                original = path.read_text(encoding="utf-8") if path.exists() else None
                self.write(name, text)
                code, out = run(self.root)
                if original is None:
                    path.unlink()
                else:
                    path.write_text(original, encoding="utf-8")
                self.assertEqual(code, 2, out)
                self.assertIn(name + ": a <base> element", out)

    def test_base_in_code_and_other_elements_are_not_refused(self):
        self.write("docs/a.md", "The `<base href=\"x\">` element.\n```html\n<base href=\"x\">\n```\n")
        self.write("design/landing/index.html", "<baseline></baseline><basefont></basefont><base-x></base-x><database></database>\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_unreadable_directory_is_refused(self):  # skipped only for root, which reads every directory; the walk error is also tested below
        self.write("docs/locked/a.md", "[x](nowhere.md)\n")
        locked = self.root / "docs" / "locked"
        os.chmod(locked, 0)
        if os.access(locked, os.R_OK):
            self.skipTest("running as a user that ignores directory permissions (root)")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("cannot read", out)

    def test_error_of_the_directory_walk_is_refused(self):  # same rule as above without file permissions, so it runs as root too
        def failing_walk(top, onerror):
            onerror(PermissionError(13, "Permission denied", str(top)))
            return iter(())
        with mock.patch.object(links_gate.os, "walk", failing_walk):
            code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("cannot read", out)
        self.assertIn("Permission denied", out)

    def run_with_fake_lychee(self, script):
        fake = self.root / "bin"
        fake.mkdir()
        (fake / "lychee").write_text("#!/bin/sh\n" + script, encoding="utf-8")
        (fake / "lychee").chmod(0o755)
        path = os.environ.get("PATH", "")
        os.environ["PATH"] = str(fake)
        try:
            return run(self.root)
        finally:
            os.environ["PATH"] = path

    def test_lychee_failure_other_than_broken_links_is_refused(self):
        code, out = self.run_with_fake_lychee("echo 'config error' >&2\nexit 3\n")
        self.assertEqual(code, 2, out)
        self.assertIn("lychee failed with exit code 3", out)

    def test_exit_code_2_with_an_empty_report_is_refused(self):
        code, out = self.run_with_fake_lychee("echo '{\"total\":1,\"error_map\":{}}'\nexit 2\n")
        self.assertEqual(code, 2, out)
        self.assertIn("exit code 2 and its report (0 files with errors) disagree", out)

    def test_exit_code_0_with_errors_in_the_report_is_refused(self):
        report = '{"total":1,"error_map":{"docs/a.md":[{"url":"file:///x","span":{"line":1},"status":{"text":"Cannot find file"}}]}}'
        code, out = self.run_with_fake_lychee("echo '%s'\nexit 0\n" % report)
        self.assertEqual(code, 2, out)
        self.assertIn("exit code 0 and its report (1 files with errors) disagree", out)

    def test_missing_lychee_is_refused(self):
        path = os.environ.get("PATH", "")
        os.environ["PATH"] = str(self.root)
        try:
            code, out = run(self.root)
        finally:
            os.environ["PATH"] = path
        self.assertEqual(code, 2, out)
        self.assertIn("cannot run lychee", out)


class LycheeIgnoreCase(LinkCase):
    """lychee reads `.lycheeignore` from its working directory, also with `--config`."""

    def test_lycheeignore_in_the_root_is_refused(self):
        self.write(".lycheeignore", ".*\n")
        self.write("docs/a.md", "[x](nowhere.md)\n")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn(".lycheeignore in the repository root", out)

    def test_dangling_lycheeignore_symlink_is_refused(self):
        (self.root / ".lycheeignore").symlink_to("no-such-file")
        code, out = run(self.root)
        self.assertEqual(code, 2, out)

    def test_lychee_does_not_run_in_the_repository_root(self):  # the refusal above is not the only line: the working directory is empty
        self.write(".lycheeignore", ".*\n")
        self.write("docs/a.md", "[x](nowhere.md)\n")
        _, found = links_gate.problems(self.root, links_gate.scope_files(self.root, ["docs"]))
        self.assertEqual(len(found), 1, found)
        self.assertIn("nowhere.md", found[0])


class SkippedHtmlLinkCase(LinkCase):
    """lychee drops these links of an HTML file without a word; they are not in its `--dump` either, so the gate counts them itself."""

    SKIPPED = {
        "script": '<script src="missing.js"></script>',
        "noscript": '<noscript><img src="missing.png"></noscript>',
        "pre": '<pre><a href="missing.html">x</a></pre>',
        "code": '<code><a href="missing.html">x</a></code>',
        "rel nofollow": '<a rel="nofollow" href="missing.html">x</a>',
        "rel preconnect": '<link rel="preconnect" href="missing.html">',
        "rel dns-prefetch": '<link rel="dns-prefetch" href="missing.html">',
        "prefix attribute": '<a prefix="og: x" href="missing.html">x</a>',
        "disabled stylesheet": '<link rel="stylesheet" href="missing.css" disabled>',
        "script root-relative": '<script src="/missing.js"></script>',
        "script outside": '<script src="%s"></script>',
    }

    def test_every_skipped_class_is_reported(self):
        outside = self.root.parent / "outside-of-the-repository.js"
        outside.write_text("//\n", encoding="utf-8")
        for name, markup in self.SKIPPED.items():
            with self.subTest(name=name):
                if "%s" in markup:
                    markup = markup % os.path.relpath(outside, self.root / "design" / "landing")
                self.write("design/landing/index.html", "<p>ok</p>\n" + markup + "\n")
                code, out = run(self.root)
                self.assertEqual(code, 1, out)
                self.assertIn("design/landing/index.html:2: ", out)
                self.assertIn("(lychee did not check this link)", out)
        outside.unlink()

    def test_a_skipped_link_is_not_covered_by_a_checked_link_to_the_same_target(self):
        self.write("design/landing/app.js", "//\n")
        self.write("design/landing/index.html", '<script src="app.js"></script>\n<a href="app.js">js</a>\n')
        out = self.fails("design/landing/index.html:1: app.js (lychee did not check this link)")
        self.assertEqual(out.count("did not check"), 2, out)  # both occurrences of the target are reported

    def test_a_checked_link_to_the_path_does_not_cover_a_skipped_link_with_a_fragment(self):  # cite is read by lychee, the <a> is not
        self.write("design/landing/guide.html", "<p>guide</p>\n")
        self.write("design/landing/index.html", '<pre><a href="guide.html#gone">x</a></pre><blockquote cite="guide.html">q</blockquote>\n')
        self.fails("design/landing/index.html:1: guide.html#gone (lychee did not check this link)")

    def test_a_checked_style_reference_does_not_cover_a_skipped_fragment_link(self):  # lychee reads url(#g) of a <style>
        self.write("design/landing/index.html", '<code><a href="#gone">x</a></code><style>svg{fill:url(#g)}</style><svg id="g"></svg>\n')
        self.fails("design/landing/index.html:1: #gone (lychee did not check this link)")

    def test_a_skipped_link_with_the_same_path_and_fragment_as_a_checked_one_is_still_counted(self):
        self.write("design/landing/guide.html", '<h2 id="real">g</h2>\n')
        self.write("design/landing/index.html", '<pre><a href="guide.html#real">x</a></pre><a href="guide.html#real">y</a>\n')
        self.fails("design/landing/index.html:1: guide.html#real (lychee did not check this link)")

    def test_xlink_href_is_reported_because_lychee_never_reads_it(self):
        self.write("design/landing/index.html", '<svg><use xlink:href="missing.svg#x"/></svg>\n')
        self.fails("design/landing/index.html:1: missing.svg#x (lychee did not check this link)")

    def test_file_scheme_reference_in_a_skipped_element_is_counted(self):
        self.write("design/landing/index.html", '<script src="file:///etc/hostname"></script>\n')
        self.fails("design/landing/index.html:1: file:///etc/hostname (lychee did not check this link)")

    def test_checked_references_of_every_kind_pass(self):
        for name in ("a.png", "b.png", "v.mp4", "my file.html", "other.html"):
            self.write("design/landing/" + name, '<h2 id="real">x</h2>\n')
        self.write("design/landing/index.html", (
            '<a href="#top">1</a><a href="#">2</a><a href="?q=1">3</a><a href="">4</a><a href="other.html#real">5</a>\n'
            '<img srcset="a.png 1x, b.png 2x" src="a.png"><video poster="v.mp4"></video><object data="a.png"></object>\n'
            '<a href="sub/../other.html">6</a><a href="my%20file.html">7</a><a href="mailto:a@b.c">8</a><a href="data:text/plain,x">9</a>\n'
            '<a href="https://example.org/x">10</a><div data="not-a-link.png" poster="not-a-link.png"></div>\n'
            '<A HREF=other.html>12</A><!-- <a href="commented.html"> --><script>var s = "<a href=\'in-script.html\'>";</script>\n'))
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_duplicated_attribute_is_loud(self):  # stated gap: lychee joins the values (file `a.pngdup.png`), the gate sees the first
        self.write("design/landing/a.png", "x\n")
        self.write("design/landing/index.html", '<a href="a.png" href="dup.png">x</a>\n')
        code, out = run(self.root)
        self.assertEqual(code, 1, out)

    def test_protocol_relative_reference_is_reported_as_leaving_the_repository(self):  # lychee reads //host/x as a file URL with a host
        self.write("design/landing/index.html", '<a href="//example.org/y">x</a>\n')
        self.fails("design/landing/index.html: file://example.org/y (outside the repository)")

    def test_markup_that_lychee_cannot_parse_is_not_a_silent_pass(self):
        self.write("design/landing/index.html", '<a href="http://[::1">x</a>\n')
        code, out = run(self.root)
        self.assertEqual(code, 2, out)
        self.assertIn("cannot parse the reference", out)


class ReferenceKindCase(LinkCase):
    """Controls of reference kinds that lychee.toml must keep failing (r1 review of PS-1278)."""

    def test_missing_file_with_a_fragment_fails(self):
        self.write("docs/a.md", "[x](missing.md#frag)\n")
        self.fails("docs/a.md:1: file://")

    def test_html_fragment_is_case_sensitive(self):  # lychee lowercases the fragments of Markdown only
        self.write("design/landing/other.html", '<h2 id="real">x</h2>\n')
        self.write("design/landing/index.html", '<a href="other.html#Real">x</a>\n')
        self.fails("design/landing/index.html:1: file://")

    def test_srcset_candidate_is_checked(self):
        self.write("design/landing/a.png", "x\n")
        self.write("design/landing/index.html", '<img srcset="a.png 1x, missing.png 2x" alt="">\n')
        self.fails("design/landing/index.html:1: file://")

    def test_root_relative_link_fails(self):
        self.write("docs/a.md", "[x](/docs/adr/0001.md)\n")
        self.write("design/landing/index.html", '<a href="/docs/adr/0001.md">x</a>\n')
        out = self.fails("docs/a.md:1: ")
        self.assertIn("design/landing/index.html:1: ", out)
        self.assertEqual(out.count("root-relative"), 2, out)


class OutsideRepositoryCase(LinkCase):
    def setUp(self):
        super().setUp()
        self._outer = tempfile.TemporaryDirectory()
        self.outside = Path(self._outer.name) / "outside.md"
        self.outside.write_text("# Outside\n", encoding="utf-8")

    def tearDown(self):
        self._outer.cleanup()
        super().tearDown()

    def relative_target(self):
        return os.path.relpath(self.outside, self.root / "docs")

    def test_markdown_link_to_an_existing_file_outside_fails(self):
        self.write("docs/a.md", "[x](%s) [y](%s#outside)\n" % (self.relative_target(), self.relative_target()))
        out = self.fails("docs/a.md: file://")
        self.assertEqual(out.count("(outside the repository)"), 2, out)  # one line per target, with and without the fragment

    def test_html_reference_to_an_existing_file_outside_fails(self):
        self.write("design/landing/index.html", '<a href="%s">x</a>\n' % os.path.relpath(self.outside, self.root / "design" / "landing"))
        self.fails("design/landing/index.html: file://")

    def test_symlink_inside_the_repository_that_points_outside_fails(self):
        (self.root / "docs" / "link.md").symlink_to(self.outside)
        self.write("docs/a.md", "[x](link.md)\n")
        self.fails("docs/a.md: file://")

    def test_links_inside_the_repository_are_not_flagged(self):
        self.write("docs/a.md", "[x](../README.md) [y](adr/0001.md) [z](../docs)\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)


class AnchorCorpusCase(unittest.TestCase):
    """Fixture corpus fixtures/anchors/: `valid/` must pass as a whole, each file of `broken/` must fail with its own message."""

    EXPECTED_BROKEN = {
        "anchor_inside_long_fence.md": "#inside-long-fence",
        "anchor_inside_code_span.md": "#in-code",
        "attribute_text_is_not_an_anchor.md": "#seven",
        "cross_file_missing.md": "headings.md#no-such-heading",
        "data_attribute_is_not_an_anchor.md": "#six",
        "dotted_number_slug.md": "#2.12-strings-registered-by-this-adr",
        "duplicate_suffix_too_high.md": "headings.md#notes-3",
        "heading_inside_fence.md": "#not-a-heading-inside-a-fence",
        "href_query_is_not_an_anchor.md": "#five",
        "html_fragment_missing.md": "page.html#nothing",
        "percent_encoded_space.md": "#setext%20title",
        "reference_definition.md": "docs/reference_definition.md:2: file://",  # the line of the use, not of the definition
        "same_file_missing.md": "#no-such-heading",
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


class RootDocumentsCase(unittest.TestCase):
    """CONTRIBUTING.md and SECURITY.md are in the default scope (PS-204); fixtures: fixtures/root_scope/."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        shutil.copytree(FIXTURES / "clean", self.root, dirs_exist_ok=True)
        (self.root / "design" / "landing").mkdir(parents=True)
        (self.root / "design" / "landing" / "index.html").write_text("<p>Hello</p>\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def plant(self, fixture, target):
        shutil.copy(FIXTURES / "negative" / fixture, self.root / target)

    def test_clean_fixture_tree_passes(self):
        code, out = run(self.root)
        self.assertEqual(code, 0, out)

    def test_broken_link_in_contributing_fails(self):
        self.plant("broken_link_contributing.md", "CONTRIBUTING.md")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("CONTRIBUTING.md:5: file://", out)
        self.assertIn("docs/no-such-guide.md", out)

    def test_broken_link_in_security_fails(self):
        self.plant("broken_link_security.md", "SECURITY.md")
        code, out = run(self.root)
        self.assertEqual(code, 1, out)
        self.assertIn("SECURITY.md:5: file://", out)
        self.assertIn("docs/no-such-policy.md", out)


if __name__ == "__main__":
    unittest.main()
