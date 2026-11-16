#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Prints the non-test lines of every Rust file and flags the files over the limit (PS-138).

Handbook rule: a file that passes ~400 lines of non-test code is split by responsibility. This tool
makes that number visible before and after a refactor.

What is counted. A line counts when it is not blank and is not part of test code. Comment and doc
lines count (documentation is mandatory, so the stricter number is the useful one). Test code is:
- an item under `#[cfg(test)]` or `#[cfg(all(test, ...))]` (attribute through the closing brace or `;`),
  including `#[cfg(test)] mod name;`: the file that declaration points to (`name.rs`, `name/mod.rs`,
  and for a non-`mod.rs` file `<stem>/name.rs`) is test code in full and is not listed;
- every file under a directory named `tests`, `benches` or `target`.
`#[cfg(not(test))]` and any other attribute mentioning `test` is NOT test code.

Why this is own tooling. The handbook allows own tooling only when no standard tool can do the job,
and then it must stay minimal and be justified beside the code. The rule here is "non-test lines",
and a standard line counter cannot apply it: cloc has no `cfg` handling, so it cannot strip an inline
`#[cfg(test)]` item, and no module resolution, so it cannot find the file that a `#[cfg(test)] mod
name;` declares. Measured with cloc 1.96 on `crates` and `apps` (PS-1277): this tool counts 111 569
lines and flags 0 files over 400; cloc counts 134 164 lines over the same files (the inline test code
is in) and 213 270 over every file outside a `tests` directory (the 266 declared test files are in
too); a plain cloc check at 400 fails 113 files (51 with inline tests, 62 declared test files) where
this tool fails none. Moving to cloc would change what the 400 limit means. The only thing this tool
adds to a plain count is the `cfg(test)` scan; the non-blank count itself is the standard one. It
stays minimal: one file, standard library only, and its negative controls are in
`tools/refactor/test_loc.py` (run by `just flows`; an over-limit file under `--strict` must exit 1).

Failing loudly. Unbalanced braces or an unterminated string/comment in a file, a missing root, or a
root with no Rust file at all is an error (exit 2), never a silent zero: a scanner that counts nothing
would pass every file.

Exit codes: 0 = report printed (and, with --strict, no file over the limit), 1 = --strict and a file is
over the limit, 2 = usage or parse error. Python 3.9+, standard library only.
Run: `python3 -B tools/refactor/loc.py [--limit N] [--strict] [ROOT ...]` (default roots: crates apps).
"""

import argparse
import re
import sys
from pathlib import Path

DEFAULT_LIMIT = 400
DEFAULT_ROOTS = ("crates", "apps")
SKIPPED_DIRS = ("tests", "benches", "target", "node_modules")
_CFG_TEST = re.compile(r"cfg\s*\(\s*(?:all\s*\(\s*)?test\s*[,)]")


class ParseError(Exception):
    """The source could not be scanned reliably."""


def _blank_non_code(src):
    """Return `src` with comments, string and char literals replaced by spaces (newlines kept).

    Braces and `#[...]` in those places must not confuse the item scanner. Literal bodies become
    spaces, but the quotes are kept so `""` stays visible; line structure is preserved.
    """
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        two = src[i:i + 2]
        if two == "//":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif two == "/*":
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            if depth:
                raise ParseError("unterminated block comment")
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
        elif c == "r" and re.match(r"r#*\"", src[i:i + 40]) and not _ident_before(src, i):
            hashes = len(re.match(r"r(#*)\"", src[i:]).group(1))
            end = src.find('"' + "#" * hashes, i + 2 + hashes)
            if end < 0:
                raise ParseError("unterminated raw string")
            j = end + 1 + hashes
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            if j >= n:
                raise ParseError("unterminated string")
            out.append(re.sub(r"[^\n]", " ", src[i:j + 1]))
            i = j + 1
        elif c == "'":
            m = re.match(r"'(?:\\.[^']*|[^\\'])'", src[i:i + 12])
            if m:
                out.append(" " * len(m.group(0)))
                i += len(m.group(0))
            else:  # a lifetime such as 'a or 'static
                out.append(c)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _ident_before(src, i):
    return i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")


def _item_end(code, start):
    """Index just past the item that begins at `start` (after its attributes): `{...}` or `;`."""
    depth = 0
    i = start
    while i < len(code):
        c = code[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
            if depth < 0:
                raise ParseError("unbalanced closing brace")
        elif c == ";" and depth == 0:
            return i + 1
        i += 1
    raise ParseError("unbalanced braces: item runs past the end of the file")


def _skip_attributes(code, i):
    """Skip whitespace and further `#[...]` attributes starting at `i`."""
    while True:
        m = re.compile(r"\s*").match(code, i)
        i = m.end()
        if code.startswith("#[", i) or code.startswith("#![", i):
            depth, j = 0, code.index("[", i)
            while j < len(code):
                depth += {"[": 1, "]": -1}.get(code[j], 0)
                j += 1
                if depth == 0:
                    break
            else:
                raise ParseError("unterminated attribute")
            i = j
        else:
            return i


def scan_source(src):
    """Return (non_test_line_count, out_of_line_test_modules) for one file's text."""
    code = _blank_non_code(src)
    lines = src.split("\n")
    test_lines = set()
    external = []
    line_starts = [0]
    for ln in lines:
        line_starts.append(line_starts[-1] + len(ln) + 1)

    def line_of(pos):
        lo, hi = 0, len(line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo

    for m in re.finditer(r"#\s*\[([^\]]*)\]", code):
        if not _CFG_TEST.search(m.group(1)):
            continue
        start = m.start()
        body = _skip_attributes(code, m.end())
        end = _item_end(code, body)
        for ln in range(line_of(start), line_of(end - 1) + 1):
            test_lines.add(ln)
        decl = code[body:end]
        mod = re.match(r"(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+(\w+)\s*;", decl)
        if mod:
            external.append(mod.group(1))
    if code.count("{") != code.count("}"):
        raise ParseError("unbalanced braces")
    count = sum(1 for i, ln in enumerate(lines) if ln.strip() and i not in test_lines)
    return count, external


def _rust_files(root):
    files = []
    for path in sorted(root.rglob("*.rs")):
        rel = path.relative_to(root).parts[:-1]
        if any(part in SKIPPED_DIRS for part in rel):
            continue
        files.append(path)
    return files


def _module_files(path, name):
    """Candidate files a `mod name;` declared in `path` can point to."""
    base = path.parent if path.name in ("mod.rs", "lib.rs", "main.rs") else path.parent / path.stem
    return [base / f"{name}.rs", base / name / "mod.rs"]


def count_tree(root):
    """Return {path: non_test_lines} for every counted Rust file under `root`."""
    if not root.is_dir():
        raise ParseError(f"{root}: not a directory")
    files = _rust_files(root)
    if not files:
        raise ParseError(f"{root}: no Rust file found (refusing to report an empty scan)")
    counts, test_files = {}, set()
    for path in files:
        try:
            counts[path], external = scan_source(path.read_text(encoding="utf-8"))
        except (ParseError, UnicodeDecodeError, OSError) as err:
            raise ParseError(f"{path}: {err}") from err
        for name in external:
            test_files.update(_module_files(path, name))
    return {p: c for p, c in counts.items() if p not in test_files}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("roots", nargs="*", help="directories to scan")
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT, help="flag files with more lines (default 400)")
    parser.add_argument("--strict", action="store_true", help="exit 1 when a file is over the limit")
    parser.add_argument("--base", default=".", help="directory the roots are relative to")
    args = parser.parse_args(argv)
    if args.limit < 1:
        print("loc: --limit must be at least 1", file=sys.stderr)
        return 2
    base = Path(args.base)
    try:
        counts = {}
        for root in args.roots or DEFAULT_ROOTS:
            counts.update(count_tree(base / root))
    except ParseError as err:
        print(f"loc: {err}", file=sys.stderr)
        return 2
    over = 0
    for path, count in sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0]))):
        flag = ""
        if count > args.limit:
            flag, over = f"  OVER {args.limit}", over + 1
        print(f"{count:6d}  {path.relative_to(base)}{flag}")
    print(f"{len(counts)} files, {over} over {args.limit} non-test lines")
    return 1 if (over and args.strict) else 0


if __name__ == "__main__":
    sys.exit(main())
