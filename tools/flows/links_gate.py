#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Link gate of the docs: runs lychee over README.md, CONTRIBUTING.md, SECURITY.md, docs/, design/landing/ and internal/ and adds the
rules that lychee 0.24.2 applies fail-open (measured on PS-1278 with a planted case; `test_check_links_gate.py` keeps the controls).

Why this file is own tooling (AGENTS.md, "Standard tools only"): lychee is the standard checker and does the whole link work
(files, directories, Markdown and HTML references, `#fragment` against GitHub heading slugs and `id`/`name` anchors) with
`lychee.toml`; no standard tool applies these rules:
  1. a `[text][label]` or `[label][]` whose label has no `[label]: target` definition (outside code) passes in lychee;
  2. an empty scope passes ("0 Total", exit 0), and an absent scope entry is not noticed;
  3. a file that is not UTF-8 is skipped with a warning and exit 0;
  4. a link whose target leaves the repository (`../../etc/hosts`, or through a symlink) passes when the target exists;
  5. an input path with glob characters in any part (`docs/a[1]/b.md`, `docs/a[1].md`) is read as a glob that matches nothing and is
     skipped with a warning (lychee tests the whole input string, so the whole absolute path is tested here);
  6. a `<base>` element changes where the browser loads every relative reference from and lychee does not model it;
  7. lychee exits 2 with no broken link in its report (or 0 with one): the exit code and the report must agree;
  8. a reference definition `[r]: target` is read by lychee only when it is used, so a broken target of an unused one passes;
  9. lychee reads `.lycheeignore` from its working directory even with `--config`, and a pattern in it excludes any link: the gate
     runs lychee from an empty directory (absolute paths) and refuses a `.lycheeignore` in the repository root (exclusions belong in
     `lychee.toml`, a reviewed gate file);
 10. in an HTML file lychee drops the links of verbatim elements (`script`, `noscript`, `pre`, `code`, `textarea`, ...), of
     `rel=nofollow|preconnect|dns-prefetch`, of an element with a `prefix` attribute and of a disabled stylesheet, and they are also
     absent from `--dump`: every local `href`, `xlink:href` (lychee never reads it: always reported), `src`, `srcset`, `poster` and
     `data` value of the file is counted and must be matched by one target of the dump of that file, with the same path and the same fragment (a root-relative value by an error of lychee), else the link is reported unchecked.
`internal/` is skipped when absent (studio-only folder, not in git); every other entry is required; an explicit scope is never relaxed.

Stated gaps, accepted by the producer (PS-1278, option A), all loud or docs-only; the replaced scripts did these differently:
  - an unused reference definition is refused whatever its target (it renders no link and the old script only checked the target);
    a definition must have its destination on the same line as `[label]:` (the replaced script needed it too);
  - lychee also checks a `#fragment` into an `.html` file, a directory and a raw `<a href="#x">` inside Markdown (stricter);
  - lychee matches a Markdown fragment case-insensitively (the replaced script was exact) and counts a front-matter `title:` as a heading;
  - GitHub slug edge cases fail loudly: a byte order mark before the first heading, a two-line setext heading, the skip of an
    already-taken `-N` duplicate suffix;
  - not caught: a non-UTF-8 or unreadable fragment target outside the scope (lychee skips its fragment check and reports success); an
    HTML tag left open at the end of a file (lychee drops it); the verbatim, `rel` and `prefix` skips of rule 10 inside raw HTML of a Markdown file (only `.html`
    files are cross-checked); a Markdown file that holds `<base` in an indented code block is refused (loud);
  - loud, not silent: lychee concatenates the values of a duplicated HTML attribute (`<a href="a" href="b">`, the file `ab`), so rule 10
    reports the first value as unchecked.

Python 3.9+, standard library only. Exit codes: 0 = pass, 1 = broken links, 2 = usage, read or lychee error.
Run: `./dev python3 -B tools/flows/links_gate.py [--root DIR] [scope...]`.
"""

import argparse
import json
import os
import re
import posixpath
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
CONFIG = Path(__file__).with_name("lychee.toml")
DEFAULT_SCOPE = ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs", "design/landing", "internal")
OPTIONAL_SCOPE = ("internal",)
EXTENSIONS = (".md", ".html", ".htm")
GLOB_CHARACTERS = frozenset("[]{}*?")

FENCE_OPEN = re.compile(r"^[ \t]*(`{3,}|~{3,})")
FENCE_CLOSE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*$")
CODE_SPAN = re.compile(r"(`+)(.+?)(?<!`)\1(?!`)")
DEFINITION = re.compile(r"^ {0,3}\[([^\]]+)\]:[ \t]*<?[^\s>]")  # a definition without a destination is no definition
USE = re.compile(r"(?<!\\)\[([^\]]*)\]\[([^\]]*)\]")
BRACKETS = re.compile(r"(?<!\\)\[([^\]]+)\]")  # every `[label]`: a shortcut reference is a use too
BASE_ELEMENT = re.compile(r"<base(?=[\s/>]|$)", re.IGNORECASE)
DUMP_LINE = re.compile(r"^(\S+) \((.*)\)(?: \[excluded\])?$")  # "<url> (<file>)" of `lychee --dump -v`
LYCHEE_IGNORE = ".lycheeignore"
HTML_LINK_ATTRIBUTES = {"href": None, "xlink:href": None, "src": None, "srcset": ("img", "source"), "poster": ("video",), "data": ("object",)}  # None = any tag


class Refusal(Exception):
    """Input or tool failure that must never pass silently: exit code 2."""


def scope_files(root, scope):
    """The Markdown and HTML files of the scope; an absent entry, an unreadable directory or an empty scope is a Refusal."""
    def fail(error):
        raise Refusal("cannot read %s: %s" % (error.filename, error.strerror))

    files = []
    for entry in scope:
        path = root / entry
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            for current, dirs, names in os.walk(path, onerror=fail):
                dirs.sort()
                files.extend(Path(current) / name for name in sorted(names) if name.lower().endswith(EXTENSIONS))
        else:
            raise Refusal("scope entry not found: %s" % entry)
    for path in files:
        if GLOB_CHARACTERS.intersection(str(path)):  # lychee gets this string and tests all of it, not only the file name
            raise Refusal("%s: lychee reads a path with %s as a glob and skips the file: rename it" % (path, "".join(sorted(GLOB_CHARACTERS))))
    if not files:
        raise Refusal("no Markdown or HTML files in scope, refusing to pass on nothing")
    return files


def prose_lines(text):
    """Yield (line number, line without code spans) for every line outside fenced code blocks."""
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        if fence:
            closing = FENCE_CLOSE.match(line)
            if closing and closing.group(1)[0] == fence[0] and len(closing.group(1)) >= len(fence):
                fence = None
        elif FENCE_OPEN.match(line):
            fence = FENCE_OPEN.match(line).group(1)
        else:
            yield number, CODE_SPAN.sub("", line)


def normal_label(raw):
    return " ".join(raw.split()).lower()


def reference_labels(text):
    """(definitions {label: line}, uses [(line, label)], mentioned {label}) of the prose of one Markdown text, labels case-insensitive."""
    definitions, uses, mentioned = {}, [], set()
    for number, line in prose_lines(text):
        definition = DEFINITION.match(line)
        if definition:
            definitions.setdefault(normal_label(definition.group(1)), number)
            continue
        uses.extend((number, normal_label(m.group(2) or m.group(1))) for m in USE.finditer(line))
        mentioned.update(normal_label(m.group(1)) for m in BRACKETS.finditer(line))
    return definitions, uses, mentioned


def undefined_labels(text):
    """(line number, label) of every `[text][label]` or `[label][]` use without a definition."""
    definitions, uses, _ = reference_labels(text)
    return [(number, label) for number, label in uses if label not in definitions]


def unused_definitions(text):
    """(line number, label) of every `[label]: target` that no `[label]` in the prose uses (footnotes `[^x]:` are not references)."""
    definitions, _, mentioned = reference_labels(text)
    return [(number, label) for label, number in definitions.items() if label not in mentioned and not label.startswith("^")]


def read_text(root, path):
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise Refusal("cannot read %s: %s" % (path.relative_to(root).as_posix(), exc))


def refuse_base_element(root, path, text):
    """A `<base>` element (any case, any attributes, in HTML or in the raw HTML of Markdown outside code) is a Refusal."""
    if path.suffix.lower() == ".md":
        text = "\n".join(line for _, line in prose_lines(text))
    if BASE_ELEMENT.search(text):
        raise Refusal("%s: a <base> element changes where every relative reference loads from and is not modelled: remove it" % path.relative_to(root).as_posix())


def run_lychee(root, files, *options):
    """Run lychee offline over the files with the project config; returns (exit code, stdout); exit 0 = all links resolve, 2 = broken links."""
    command = ["lychee", "--config", str(CONFIG), *options] + [str(f) for f in files]
    try:
        with tempfile.TemporaryDirectory() as empty:  # lychee reads `.lycheeignore` from its working directory: an empty one has none
            done = subprocess.run(command, cwd=empty, stdout=subprocess.PIPE, text=True)
    except OSError as exc:
        raise Refusal("cannot run lychee: %s" % exc)
    if done.returncode not in (0, 2):
        raise Refusal("lychee failed with exit code %d (its message is above)" % done.returncode)
    return done.returncode, done.stdout


def target_outside(root, url):
    """True when a `file:` URL of lychee points outside the repository (symlinks resolved)."""
    parts = urlsplit(url)
    if parts.scheme != "file":
        return False
    target = Path(os.path.realpath(unquote(parts.path)))
    return target != root and root not in target.parents


def display(root, name):
    """A path of lychee's output relative to the root."""
    prefix = str(root) + os.sep
    return name[len(prefix):] if name.startswith(prefix) else name


class HtmlReferences(HTMLParser):
    """(line, value) of every `href`, `src`, `srcset` candidate, `poster` and `data` of every start tag; the first duplicate attribute wins."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.references = []

    def handle_starttag(self, tag, attrs):
        values = {}
        for name, value in attrs:
            values.setdefault(name, value or "")
        for name, tags in HTML_LINK_ATTRIBUTES.items():
            if name in values and (tags is None or tag in tags):
                candidates = [c.split()[0] for c in values[name].split(",") if c.split()] if name == "srcset" else [values[name].strip()]
                self.references.extend((self.getpos()[0], value) for value in candidates)


def unchecked_html_links(path, text, dumped, error_texts):
    """(line, value) of every local reference of an HTML file that lychee did not report: counted per (path, fragment) against the dump of the file."""
    parser = HtmlReferences()
    parser.feed(text)
    parser.close()
    by_target, root_relative = defaultdict(list), defaultdict(list)
    for line, value in parser.references:
        if not value:
            continue
        try:
            parts = urlsplit(value)
        except ValueError as exc:
            raise Refusal("%s:%d: cannot parse the reference %r: %s" % (path, line, value, exc))
        if parts.scheme == "file":
            target = posixpath.normpath(unquote(parts.path))  # rule 4 (outside the repository) applies to its dump entry
        elif parts.scheme or parts.netloc:
            continue  # external, `mailto:`, `data:`, `//host`
        elif value.startswith("/"):
            root_relative[value].append(line)
            continue
        else:
            target = posixpath.normpath(posixpath.join(posixpath.dirname(str(path)), unquote(parts.path))) if parts.path else str(path)
        by_target[(target, unquote(parts.fragment))].append((line, value))  # a checked link to the path alone must not cover a fragment
    missing = [pair for target, pairs in by_target.items() if len(pairs) > dumped[target] for pair in pairs]
    for value, lines in root_relative.items():
        if sum('"%s"' % value in text for text in error_texts) < len(lines):
            missing += [(line, value) for line in lines]
    return sorted(missing)


def problems(root, files):
    """(link count, FAIL lines): what lychee rejected or skipped, links leaving the repository and undefined reference labels."""
    code, output = run_lychee(root, files, "--format", "json")
    try:
        report = json.loads(output)
    except ValueError as exc:
        raise Refusal("lychee wrote no JSON report: %s" % exc)
    if (code == 2) != bool(report["error_map"]):
        raise Refusal("lychee exit code %d and its report (%d files with errors) disagree" % (code, len(report["error_map"])))
    found = []
    for name, entries in report["error_map"].items():
        found += ["%s:%d: %s (%s)" % (display(root, name), e["span"]["line"], e["url"], e["status"]["text"]) for e in entries]
    dumped = defaultdict(Counter)  # file -> (target path, fragment) -> count, from "<url> (<file>)" lines
    for line in run_lychee(root, files, "--dump", "-v")[1].splitlines():
        entry = DUMP_LINE.match(line)
        if entry is None:
            continue  # a warning of lychee
        url, name = entry.groups()
        if target_outside(root, url):
            found.append("%s: %s (outside the repository)" % (display(root, name), url))
        if urlsplit(url).scheme == "file":
            dumped[name][(posixpath.normpath(unquote(urlsplit(url).path)), unquote(urlsplit(url).fragment))] += 1
    for path in files:
        name = path.relative_to(root).as_posix()
        if path.suffix.lower() in (".html", ".htm"):
            error_texts = [entry["status"]["text"] for entry in report["error_map"].get(str(path), [])]
            found += ["%s:%d: %s (lychee did not check this link)" % (name, line, value)
                      for line, value in unchecked_html_links(path, read_text(root, path), dumped[str(path)], error_texts)]
        if path.suffix.lower() == ".md":
            text = read_text(root, path)
            found += ["%s:%d: [%s] (reference without a definition)" % (name, number, label) for number, label in undefined_labels(text)]
            found += ["%s:%d: [%s] (reference definition never used)" % (name, number, label) for number, label in unused_definitions(text)]
    return report["total"], found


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
        if os.path.lexists(root / LYCHEE_IGNORE):
            raise Refusal("%s in the repository root excludes links from the check: put exclusions in tools/flows/lychee.toml" % LYCHEE_IGNORE)
        files = scope_files(root, scope)
        for path in files:
            refuse_base_element(root, path, read_text(root, path))  # lychee skips a file that is not UTF-8 with a warning
        total, found = problems(root, files)
    except Refusal as exc:
        print("links: %s" % exc, file=sys.stderr)
        return 2
    for line in found:
        print("FAIL broken link: " + line)
    print("links: %d files, %d links: %s" % (len(files), total, "FAIL (%d)" % len(found) if found else "PASS"))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
