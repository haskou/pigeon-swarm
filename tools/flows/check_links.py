#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Checks that every relative link in README.md, CONTRIBUTING.md, SECURITY.md, docs/, site/ and internal/ points at an existing path.

Scope (`internal/` is skipped when absent, see OPTIONAL_SCOPE; `site/` is required): Markdown files and HTML files.
HTML (PS-153): every `href`/`src`/`poster`/`data` of every element; a local target must exist and a `#fragment` must match an
`id` (or `<a name>`) of the target HTML file (`#` and `#top` always resolve, per the HTML standard); a root-relative
`/path` or a `//host` reference fails (not checkable / external load). External `<a href="https://...">` links are
allowed and never fetched; that external resources are not *loaded* is `site/check_site.py`'s job.

Markdown anchors (PS-329): the `#fragment` of a relative link (and of a same-file `#fragment` link) must match a heading
slug of the target Markdown file, by the GitHub rules, or an explicit `<a id="...">` / `<a name="...">` anchor of that
file (both in `markdown_anchors.py`, which also lists the limits: raw HTML headings and blockquote or list headings are
not recognised, and a heading-looking line inside an HTML comment is counted). Matching is exact and case-sensitive on
the percent-decoded fragment. `#` and `#top` always resolve (HTML standard). Skipped by rule: a fragment into a target
that is not a `.md` file (HTML, source, a directory) is not validated here. An unreadable or non-UTF-8 target is a usage
error (exit 2).

Markdown links: inline links `[text](target)`, images `![alt](target)` and reference-style links (the target of
every definition `[label]: target`, and every use `[text][label]` / `[label][]` must have a definition),
outside code spans and fenced code blocks. Unreadable directories or files are a usage error (exit 2), so
a link cannot hide behind a permission problem. Skipped: absolute URLs (`scheme:`) and autolinks. A target is resolved
against the directory of the file that contains it and must stay inside the repository.

Python 3.9+, standard library only. Exit codes: 0 = pass, 1 = broken links, 2 = usage or read error.
Run: `./dev python3 -B tools/flows/check_links.py`.
"""

import argparse
import os
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

from markdown_anchors import explicit_anchors, heading_slugs, prose_lines

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCOPE = ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs", "site", "internal")
# Default-scope entries that exist only in the studio checkout (`internal/` is not in git, PS-150). When the
# default scope is used and such a folder is absent, it is skipped and the skip is printed. A folder that is
# present is scanned in full, and an explicit scope is never relaxed. `site/` is versioned and required (PS-153).
OPTIONAL_SCOPE = ("internal",)

LINK = re.compile(r"!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REF_DEFINITION = re.compile(r"^[ ]{0,3}\[([^\]]+)\]:[ \t]*<?([^\s>]+)>?")
REF_USE = re.compile(r"(?<!\\)\[([^\]]*)\]\[([^\]]*)\]")
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
# Attributes whose value is a single URL reference; `srcset` is a candidate list (see `_srcset_urls`).
HTML_URL_ATTRIBUTES = ("href", "src", "poster", "data", "xlink:href")
# A tag that is still open at the end of the file: HTMLParser drops it silently, so it is a scan error instead.
UNTERMINATED_TAG = re.compile(r"<[A-Za-z/!?][^>]*\Z")
HTML_EXTENSIONS = (".html", ".htm")
MARKDOWN_EXTENSION = ".md"
TOP_FRAGMENT = "top"  # HTML standard: always resolves, whatever the page offers


class ScanError(Exception):
    """Input that cannot be scanned (missing scope entry, unreadable or non-UTF-8 file): exit code 2, never a silent pass."""


def _label(raw):
    return " ".join(raw.split()).lower()


def links(text):
    """Yield (line number, target) for every inline link and every reference definition outside code."""
    for number, line in prose_lines(text):
        definition = REF_DEFINITION.match(line)
        if definition:
            yield number, definition.group(2)
            continue
        for match in LINK.finditer(line):
            yield number, match.group(1)


def undefined_references(text):
    """Return (line number, label) for every `[text][label]` or `[label][]` whose label has no definition."""
    defined = set()
    uses = []
    for number, line in prose_lines(text):
        definition = REF_DEFINITION.match(line)
        if definition:
            defined.add(_label(definition.group(1)))
            continue
        for match in REF_USE.finditer(line):
            uses.append((number, _label(match.group(2) or match.group(1))))
    return [(number, label) for number, label in uses if label not in defined]


def _srcset_urls(value):
    """URLs of a `srcset` value: the first token of each comma-separated candidate (`data:` URIs are skipped)."""
    urls = []
    for candidate in value.split(","):
        tokens = candidate.split()
        if tokens and not tokens[0].lower().startswith("data:"):
            urls.append(tokens[0])
    return urls


class _HtmlReferences(HTMLParser):
    """Collects (line, url) references and the fragment targets (`id`, `<a name>`) of one HTML page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.references = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        values = {}
        for name, value in attrs:
            values.setdefault(name, value or "")  # the first duplicate wins, as in browsers
        if tag == "base" and "href" in values:
            raise ScanError("<base href> changes how every link resolves and is not supported: remove it")
        if values.get("id"):
            self.ids.add(values["id"])
        if tag == "a" and values.get("name"):
            self.ids.add(values["name"])
        for name in HTML_URL_ATTRIBUTES:
            if name in values:
                self.references.append((self.getpos()[0], values[name].strip()))
        for url in _srcset_urls(values.get("srcset", "")):
            self.references.append((self.getpos()[0], url))


def _parse_html(path, rel_file):
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ScanError("cannot read %s: %s" % (rel_file, exc))
    return _parse_html_text(text, rel_file)


def _parse_html_text(text, rel_file):
    if UNTERMINATED_TAG.search(text):
        raise ScanError("%s: unterminated tag at the end of the file" % rel_file)
    parser = _HtmlReferences()
    try:
        parser.feed(text)
        parser.close()
    except ScanError as exc:
        raise ScanError("%s: %s" % (rel_file, exc))
    return parser


def html_links(text):
    """Yield (line number, url) for every URL attribute of an HTML page."""
    return _parse_html_text(text, "<html>").references


def _html_problem(page, rel_file, number, url, root):
    """Return the failure text for one HTML reference, or None when it resolves."""
    if url.startswith("//") or url.startswith("/"):
        return "%s:%d: %s (root-relative or protocol-relative reference)" % (rel_file, number, url)
    if SCHEME.match(url):
        return None
    path_part, _, fragment = url.partition("#")
    path_part = unquote(path_part.split("?", 1)[0])
    fragment = unquote(fragment)
    if path_part:
        resolved = (page.parent / path_part).resolve()
        if resolved != root and root not in resolved.parents:
            return "%s:%d: %s (outside the repository)" % (rel_file, number, url)
        if not resolved.exists():
            return "%s:%d: %s" % (rel_file, number, url)
    else:
        resolved = page
    if not fragment or fragment.lower() == "top" or not resolved.is_file() or resolved.suffix.lower() not in HTML_EXTENSIONS:
        return None
    target_rel = resolved.relative_to(root).as_posix()
    if fragment not in _parse_html(resolved, target_rel).ids:
        return "%s:%d: %s (no element with id %r in %s)" % (rel_file, number, url, fragment, target_rel)
    return None


def broken_html_links(path, root):
    """Return 'file:line: target' strings for the HTML references of one page that do not resolve."""
    rel_file = path.relative_to(root).as_posix()
    parsed = _parse_html(path, rel_file)
    problems = [_html_problem(path, rel_file, number, url, root) for number, url in parsed.references if url]
    return [problem for problem in problems if problem]


class AnchorIndex:
    """The fragments each Markdown file offers, read once per file; an unreadable or non-UTF-8 file raises ScanError."""

    def __init__(self, root):
        self._root = root
        self._by_file = {}

    def missing_fragment(self, target_file, fragment):
        """Return the target's repository path when `fragment` matches nothing in it, else None.

        Fragments into anything but a `.md` file are not validated, and `#` and `#top` always resolve.
        """
        if not fragment or fragment.lower() == TOP_FRAGMENT:
            return None
        if target_file.suffix.lower() != MARKDOWN_EXTENSION or not target_file.is_file():
            return None
        if target_file not in self._by_file:
            self._by_file[target_file] = self._read(target_file)
        if fragment in self._by_file[target_file]:
            return None
        return target_file.relative_to(self._root).as_posix()

    def _read(self, target_file):
        try:
            text = target_file.read_text(encoding="utf-8-sig")  # a byte order mark must not hide the first heading
        except (OSError, UnicodeDecodeError) as exc:
            raise ScanError("cannot read %s: %s" % (target_file.relative_to(self._root).as_posix(), exc))
        return heading_slugs(text) | explicit_anchors(text)


def broken_links(path, root, anchors=None):
    """Return 'file:line: target' strings for the relative links of one file that do not resolve."""
    anchors = AnchorIndex(root) if anchors is None else anchors
    if path.suffix.lower() in HTML_EXTENSIONS:
        return broken_html_links(path, root)
    problems = []
    rel_file = path.relative_to(root).as_posix()
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ScanError("cannot read %s: %s" % (rel_file, exc))
    for number, label in undefined_references(text):
        problems.append("%s:%d: [%s] (reference without a definition)" % (rel_file, number, label))
    for number, target in links(text):
        if SCHEME.match(target):
            continue
        target_path, _, fragment = target.partition("#")
        resolved = (path.parent / target_path).resolve() if target_path else path
        if resolved != root and root not in resolved.parents:
            problems.append("%s:%d: %s (outside the repository)" % (rel_file, number, target))
        elif not resolved.exists():
            problems.append("%s:%d: %s" % (rel_file, number, target))
        else:
            fragment = unquote(fragment)
            unmatched_in = anchors.missing_fragment(resolved, fragment)
            if unmatched_in:
                problems.append("%s:%d: %s (no heading or anchor %r in %s)" % (rel_file, number, target, fragment, unmatched_in))
    return problems


def markdown_files(root, scope):
    """Markdown and HTML files of the scope; a missing entry or an unreadable directory raises ScanError."""
    def fail(error):
        raise ScanError("cannot read %s: %s" % (error.filename, error.strerror))

    files = []
    for entry in scope:
        path = root / entry
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            for current, dirs, names in os.walk(path, onerror=fail):
                dirs.sort()
                files.extend(Path(current) / name for name in sorted(names) if name.endswith((".md",) + HTML_EXTENSIONS))
        else:
            raise ScanError("scope entry not found: %s" % entry)
    return files


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=ROOT, help="repository root (default: %(default)s)")
    ap.add_argument("scope", nargs="*", default=list(DEFAULT_SCOPE),
                    help="files or directories relative to the root (default: %s)" % " ".join(DEFAULT_SCOPE))
    args = ap.parse_args(argv)
    root = args.root.resolve()
    scope = list(args.scope)
    if scope == list(DEFAULT_SCOPE):
        for entry in OPTIONAL_SCOPE:
            if not (root / entry).exists():
                print("links: %s/ absent (studio-only folder, not in git): skipped" % entry)
                scope.remove(entry)
    try:
        files = markdown_files(root, scope)
        if not files:
            print("links: no Markdown or HTML files in scope, refusing to pass on nothing", file=sys.stderr)
            return 2
        problems = []
        count = 0
        anchors = AnchorIndex(root)
        for path in files:
            problems.extend(broken_links(path, root, anchors))
            text = path.read_text(encoding="utf-8")
            count += sum(1 for _ in (html_links(text) if path.suffix.lower() in HTML_EXTENSIONS else links(text)))
    except ScanError as exc:
        print("links: %s" % exc, file=sys.stderr)
        return 2
    for problem in problems:
        print("FAIL broken link: " + problem)
    print("links: %d files, %d links: %s" % (len(files), count, "FAIL (%d)" % len(problems) if problems else "PASS"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
