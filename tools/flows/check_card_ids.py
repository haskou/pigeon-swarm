#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: ripgrep or gitleaks match patterns, but neither reads the tracked file list with a reviewed per-path exception table that fails when it goes stale.
"""Fails when a tracked text file carries private project vocabulary.

Source, documents and tooling read like ordinary software for an outside reader. Two kinds of text
only make sense inside the private workflow and are refused everywhere:

  * a task-tracker card id, case-sensitive, in the spellings the tooling's own names produce: the letters
    `P` `S` with a hyphen or underscore and digits, or with two or more digits, and `ps` with an optional
    hyphen or underscore and three or more digits (container names, scratch paths, snake_case
    identifiers);
  * a closed phrase list, case-insensitive and matched as whole words, in six kinds: approval or
    delegation wording about the project's user and owner (`phrase`), the hyphenated names of the
    maintainers' roles, also in the plural and inside a longer hyphenated word (`role`), the board tool's command path
    (`board`), the paths of the private folders under `internal/` (`private`) and the names of the private
    rule files and tooling folders (`tooling`), and the maintainers' own workflow words (`workflow`): the name of their tooling suite, of its task board
    and of the combined test run.

Plain words such as "producer", "owner", "reviewer" or "internal" are ordinary code words and pass; the
corpus in `fixtures/card_ids/corpus.md` holds the lines that must keep passing.

Scope: every file `git ls-files` lists, from the top of the work tree (`--root` must be that top),
decided by content: a file with a NUL byte in its first 8 KiB is binary and skipped (git's own rule),
and so is a file with a binary extension whose bytes are not UTF-8. Every other file must be UTF-8
text, or the run fails; there is no skip of folders or file names. A tracked symlink is scanned as its
link text and never followed. A tracked file that is missing or unreadable, a file name that is not
UTF-8, a root outside a work tree, git failing and an empty scope are errors, so the check cannot pass
on nothing.

Matching: a phrase matches across spaces, tabs and one line break followed by an optional comment
leader (`//`, `///`, `//!`, `#`, `*`, `--`, `;`, `>`, where `#` and `;` may repeat), so a prose wrap
does not hide it, and a role name also matches when it is wrapped at its hyphen; the hit is reported at
its first line. Approval wording followed by a
possessive ("the user's key") is product language and passes. Card ids are not read inside Markdown link
destinations (a heading anchor is forced by the heading it points at); the private-folder paths are read
there too, because a link into the private tree breaks for every outside reader.

Exceptions: EXCEPTIONS is a closed list of `(exact path, kinds, reason)` triples for the files where a
mechanism needs a match (a grammar that names the card, a test that plants each pattern). `kinds` is a
non-empty tuple of `card`, `phrase`, `role`, `board`, `private`, `tooling` and `workflow`: only those kinds pass in that file,
and a hit of any other kind still fails. Each path must be a tracked text file, spelled exactly as git
lists it; a duplicate, an unknown or empty kind, an empty reason or a kind with no hit left in its file
is an error, so the list cannot go stale. The role list is closed and kept here; the pattern definitions
are built from parts so that this file needs no entry.

Python 3.9+, standard library only. Exit codes: 0 = pass, 1 = a hit, 2 = usage or read error.
Run: `./dev python3 -B tools/flows/check_card_ids.py`.
"""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BINARY_PROBE_BYTES = 8192
# Skipped only when the bytes are not UTF-8; a text file renamed to one of these is scanned.
BINARY_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".db", ".wrap", ".zst", ".gz", ".figcraft")

KINDS = ("card", "phrase", "role", "board", "private", "tooling", "workflow")

# Files where a mechanism needs a match: (exact tracked path, the kinds that may match there, reason).
EXCEPTIONS = (
    ("e2e/flows.yaml", ("card",), "the flow registry grammar names the card that closes each flow"),
    ("tools/dev/mutants.toml", ("card",), "the reason grammar of a mutant exclusion ends with the card id"),
    ("tools/dev/mutants-scope-selftest.sh", ("card",), "self-test of that reason grammar"),
    ("tools/dev/ci-submit-selftest.sh", ("card",), "self-test of the card arguments of the submit script"),
    ("tools/dev/dev-worktree-selftest.sh", ("card", "tooling"), "self-test of the worktree naming and of the linked paths"),
    ("tools/dev/dev-worktree.sh", ("tooling", "workflow"), "the list of untracked paths a linked worktree mounts"),
    ("tools/dev/shell-pipes.sh", ("tooling",), "also scans the scripts of an untracked folder when it is there"),
    ("tools/dev/shell-pipes-selftest.sh", ("tooling", "workflow"), "self-test of that optional folder"),
    ("tools/dev/shell_pipes.py", ("tooling",), "an option names that optional folder"),
    ("tools/dev/shellcheck-selftest.sh", ("tooling",), "plants a script in each folder the lint skips"),
    ("tools/guards/reuse-lint.sh", ("tooling", "workflow"), "the list of untracked paths the licence lint skips"),
    ("tools/flows/check_generated.py", ("tooling", "workflow"), "the list of untracked paths the scan skips"),
    (".gitignore", ("tooling", "workflow"), "ignores the untracked paths by name"),
    ("tools/dev/guards-select-selftest.sh", ("card", "private"), "self-test fixtures with card ids and private paths"),
    ("tools/flows/check_studio_paths.py", ("card", "tooling"), "scans the untracked rule files; its allow-list is keyed by card id"),
    ("tools/flows/test_check_studio_paths.py", ("card", "private", "tooling"), "self-test fixtures of that scan"),
    ("tools/flows/test_check_flows.py", ("card",), "self-test of the flow registry card grammar"),
    ("tools/flows/test_check_card_ids.py", KINDS, "this check's own tests: they plant every pattern"),
    ("tools/flows/fixtures/flows_base.yaml", ("card",), "flow registry fixture with card ids"),
    ("tools/flows/fixtures/root_scope/negative/card_id_guide.md", ("card",), "negative control of this check"),
    ("tools/flows/fixtures/root_scope/negative/card_id_nested_guide.md", ("card",), "negative control of this check"),
    ("tools/flows/fixtures/root_scope/negative/card_id_security.md", ("card",), "negative control of this check"),
    ("justfile", ("board", "tooling"), "a recipe runs the board tool; the lint recipes skip the untracked tooling folders"),
    (".forgejo/scripts/ci-submit.sh", ("board", "workflow"), "reads the path record from the board tool; its git config keys carry the tooling name"),
    ("tools/flows/check_flows.py", ("board",), "an option reads the output of the board tool"),
)

# Role names of the maintainers, spelled `<first>-<second>`: a closed list kept here.
ROLE_PARTS = (("client", "engineer"), ("code", "reviewer"), ("crypto", "engineer"), ("devops", "engineer"),
              ("network", "engineer"), ("node", "engineer"), ("performance", "engineer"), ("qa", "engineer"),
              ("sdk", "engineer"), ("security", "lead"), ("technical", "director"), ("technical", "writer"),
              ("ux", "designer"))
PRIVATE_FOLDERS = ("design", "plans", "spikes", "retros", "audits", "gates", "archive")

# What may follow a line break inside a wrapped phrase: a comment leader (`//`, `///`, `//!`, `#`, `*`,
# `--`, `;`, `>`), then blanks.
LEADER = r"(?:(?://[/!]?|#+|\*|--|;+|>)[ \t]*)?"
LINE_BREAK = r"[ \t]*\r?\n[ \t]*" + LEADER
# Separator between the words of a phrase: blanks, or one line break.
SEPARATOR = r"(?:[ \t]+|" + LINE_BREAK + ")"
POSSESSIVE = r"(?!['\u2019]s)"


def phrase(*words, possessive_ok=False):
    """The words joined by SEPARATOR, as whole words; `possessive_ok` lets a trailing 's pass."""
    return r"(?<![\w-])" + SEPARATOR.join(words) + (POSSESSIVE if possessive_ok else "") + r"(?![\w-])"


# Approval and delegation wording about the project's user and owner.
OWNER_WORDING = "|".join([
    phrase("approved", "by", "the", "user", possessive_ok=True),
    phrase("signed", "by", "the", "user", possessive_ok=True),
    phrase("user(?:" + SEPARATOR + "|-)decisions?"),
    phrase("user", "delegated"),
    phrase("user['\u2019]s", "delegation"),
    r"(?<![\w-])project(?:" + SEPARATOR + r"|-)owner(?![\w-])",
])
# A role name may be plural, sit inside a longer hyphenated word and wrap at its hyphen; only a letter,
# digit or underscore next to it makes it part of another word.
ROLE_NAME = (r"(?<![A-Za-z0-9_])(?:" + "|".join(("-(?:" + LINE_BREAK + ")?").join(parts) for parts in ROLE_PARTS)
             + r")s?(?![A-Za-z0-9_])")
# The board tool, called by its path: no word character before it, so `./kwargs` is not it.
BOARD_TOOL = r"(?<!\w)\./k" + r"w(?![\w-])"
# A private folder path: at the start of a path or after ./ or ../, never after a path component.
PRIVATE_PATH = r"(?:(?<![\w./-])|(?<=\./))" + "intern" + "al/(?:" + "|".join(PRIVATE_FOLDERS) + r")(?![\w-])"
# The private rule files and tooling folders, by name: the rule book as a word, the two rule files and
# the three folders, each as a whole path component.
TOOLING_NAME = (r"(?<![\w-])hand" + r"book(?![\w-])|(?<![\w-])(?:AGE" + "NTS|CLA" + r"UDE)\.md(?![\w-])"
               + r"|(?<![\w-])(?:\.stu" + "dio|tools/stu" + "dio|tools/kan" + r"ban)(?![\w-])")
# The maintainers' own workflow words, in any case and as whole words, never after a hyphen or inside a
# longer word: the name of their tooling suite, of its task board and of the combined test run (the last
# also in the plural). Three spellings pass: a Microsoft IDE name (`Visual` before the first word), the
# quoted, capitalised name of the document heading that scripts cite (a closing quote, escaped or not, or a
# colon follows) and that heading itself (a level-two Markdown heading of that name, with a colon). A hyphenated name
# such as a recipe or a stage is no match.
HEADING_NAME = "(?-i:Gr" + "oup)"
CITED_HEADING = r'(?<=")' + HEADING_NAME + SEPARATOR + r'run\\?["\:]'
HEADING_LINE = r"(?<=\n## )" + HEADING_NAME + " run:"
WORKFLOW_WORD = (r"(?<![\w-])(?:(?-i:(?<!Visual ))stu" + "dio|kan" + "ban|(?!" + CITED_HEADING + "|" + HEADING_LINE + ")gr"
                 + "oup" + SEPARATOR + r"runs?)(?![\w-])")
PHRASES = re.compile("|".join("(?P<%s>%s)" % pair for pair in (
    ("phrase", OWNER_WORDING), ("role", ROLE_NAME), ("board", BOARD_TOOL), ("private", PRIVATE_PATH),
    ("tooling", TOOLING_NAME), ("workflow", WORKFLOW_WORD))),
    re.IGNORECASE)
# A card id, case-sensitive: no letter or digit before it (so a longer word ending in the letters does not
# match) and no digit after it. Upper case needs a hyphen or underscore, or two digits ("PS5" is a console), lower case
# three digits ("ps-12" is a label).
CARD_ID = re.compile(r"(?<![A-Za-z0-9])(?:" + "P" + r"S[-_]\d+|" + "P" + r"S\d{2,}|" + "p" + r"s[-_]?\d{3,})(?![0-9])")
# The destination of an inline link `](dest` or of a reference definition `[label]: dest`.
# A footnote definition `[^label]: text` is prose and is not a link definition.
LINK_DESTINATION = re.compile(r"(\]\(\s*)<?[^)\s>]*>?|^(\s{0,3}\[(?!\^)[^\]]+\]:\s*)\S+")


class ScanError(Exception):
    """Unreadable or malformed input: the run exits 2 instead of passing."""


def one_line(matched):
    """A match on one line: a wrap and its comment leader become one blank, none after a hyphen."""
    matched = re.sub(LINE_BREAK, " ", re.sub("-" + LINE_BREAK, "-", matched))
    return re.sub(r"[ \t]+", " ", matched)


def hits(text):
    """Return the sorted (line number, kind, matched text) of every card id and phrase in the text.

    Lines are counted by "\\n" only, for both kinds, so a form feed or a lone CR cannot move a hit.
    """
    found = [(number, "card", match.group(0))
             for number, line in enumerate(text.split("\n"), 1)
             for match in CARD_ID.finditer(LINK_DESTINATION.sub(r"\1\2", line))]
    found += [(text.count("\n", 0, match.start()) + 1, match.lastgroup, one_line(match.group(0)))
              for match in PHRASES.finditer(text)]
    return sorted(found)


def git(root, *args):
    """The standard output of `git -C root args`; ScanError when git is missing or fails."""
    try:
        done = subprocess.run(["git", "-C", str(root)] + list(args), capture_output=True)
    except OSError as exc:
        raise ScanError("cannot run git: %s" % exc)
    if done.returncode:
        raise ScanError("git %s failed: %s" % (" ".join(args), done.stderr.decode(errors="replace").strip()))
    return done.stdout


def tracked_files(root):
    """The tracked paths, from the top of the work tree; ScanError when root is not that top."""
    try:
        top = git(root, "rev-parse", "--show-toplevel").decode().strip()
        names = [name.decode() for name in git(root, "ls-files", "-z").split(b"\0") if name]
    except UnicodeDecodeError as exc:
        raise ScanError("file name is not UTF-8: %s" % exc)
    if Path(top).resolve() != root:
        raise ScanError("root is not the top of its work tree: %s" % top)
    return names


def validated_exceptions(tracked):
    """Map each excepted path to (kinds, reason); any malformed entry is an error."""
    known = set(tracked)
    excepted = {}
    for entry in EXCEPTIONS:
        if len(entry) != 3:
            raise ScanError("exception is not (path, kinds, reason): %r" % (entry,))
        path, kinds, reason = entry
        if path in excepted:
            raise ScanError("duplicate exception: %s" % path)
        if not isinstance(kinds, tuple) or not kinds or not set(kinds) <= set(KINDS) or len(set(kinds)) != len(kinds):
            raise ScanError("exception kinds must be a non-empty tuple of distinct %s: %s" % (KINDS, path))
        if not reason.strip():
            raise ScanError("exception without a reason: %s" % path)
        if path not in known:
            raise ScanError("exception is not a tracked file: %s" % path)
        excepted[path] = frozenset(kinds)
    return excepted


def read_text(root, rel):
    """The text of a tracked file, or None when it is binary; ScanError when unreadable or not UTF-8."""
    path = root / rel
    try:
        data = os.readlink(path).encode() if path.is_symlink() else path.read_bytes()
    except OSError as exc:
        raise ScanError("cannot read %s: %s" % (rel, exc))
    if b"\0" in data[:BINARY_PROBE_BYTES]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        if rel.lower().endswith(BINARY_EXTENSIONS):
            return None
        raise ScanError("not UTF-8 text: %s" % rel)


def check(root):
    """Return (problems, text files scanned). Raises ScanError on unreadable input."""
    tracked = tracked_files(root)
    excepted = validated_exceptions(tracked)
    problems, count = [], 0
    for rel in tracked:
        text = read_text(root, rel)
        if text is None:
            if rel in excepted:
                raise ScanError("exception is not a text file: %s" % rel)
            continue
        count += 1
        found = hits(text)
        allowed = excepted.get(rel, frozenset())
        for kind in KINDS:
            if kind in allowed and not any(hit[1] == kind for hit in found):
                raise ScanError("exception has no %s hit left: %s" % (kind, rel))
        problems.extend("%s:%d: %s" % (rel, number, matched) for number, kind, matched in found
                        if kind not in allowed)
    return problems, count


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=ROOT, help="top of the git work tree (default: %(default)s)")
    args = ap.parse_args(argv)
    try:
        problems, count = check(args.root.resolve())
    except ScanError as exc:
        print("card-ids: %s" % exc, file=sys.stderr)
        return 2
    if count == 0:
        print("card-ids: no text files in scope, refusing to pass on nothing", file=sys.stderr)
        return 2
    for problem in problems:
        print("FAIL " + problem)
    print("card-ids: %d files: %s" % (count, "FAIL (%d)" % len(problems) if problems else "PASS"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
