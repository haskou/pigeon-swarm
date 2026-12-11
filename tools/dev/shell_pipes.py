# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: shellcheck has no rule for a reader that stops early under `pipefail` (SIGPIPE); this scan finds that shape.
"""Text scan of shell scripts for the broken-pipe shapes (called by shell_pipes_scan in tools/dev/shell-pipes.sh).

The scripts under tools/ run with `set -o pipefail`. A reader that stops before the end of its input closes
the pipe: the writer is killed by SIGPIPE, the pipeline status is the writer's, and a refusal reads a match as
no match. Two positive rules keep that out:

1. Every grep that stops at its first match (-q, --quiet, --silent, -l, -L, -m, --max-count,
   --files-with-matches, --files-without-match, also as an unambiguous long-option prefix) names its input: a
   file operand after the pattern, a `<` redirect, a `<<` here-document or a `<<<` here-string. `-` and
   /dev/stdin name the pipe, not a file. The rule holds anywhere in a script, not only after a `|`, and the
   grep is found by a positive form, not a list of wrappers: the first word whose basename is grep starts it,
   whatever comes before (`env -u X`, `timeout 5`, `flock lock`, `nice -n 5`). A redirect before the flag, a
   group, a loop, an `if`, a `case` or a function body cannot hide the shape. A `bash -c` or `eval` text is
   scanned as a script.
2. A shell function that is defined under the scanned scripts and reads a pipe is on a reviewed list, and each
   listed function has a drain proof in tools/dev/shell-pipes-selftest.sh. A function reads a pipe when it follows a `|`
   (also behind `time`, `!` or a keyword), or stands in the body of a `{` group, a loop, an `if` or a `case`
   that follows one: those bodies have the pipe as their standard input. A call with a `<` redirect or a
   here-string has an input of its own and does not read the pipe (`f "$x" </dev/null`). An unlisted function
   is refused, and so is a listed function that is no longer piped into.

A text the scan cannot read to its end is a problem, never a pass: an unterminated quote, `${`, `$(` or
backquote, a here-document without its delimiter, a substitution nested deeper than the limit, and a shell that
reads its script from input (`bash <<EOF`, `bash -s`, `bash <<<"$x"`), whose text is not scanned.

The scanner is a small lexer, not a regular expression: quotes, `$(...)` (also inside double quotes),
backquotes, `${...}`, here-document bodies, comments and line continuations are read the way the shell reads
them, so a quoted `#` or a quoted pipe is not a comment or a pipe, and a command inside a string is found.

usage: shell_pipes.py [--allow NAME]... [--allow-absent NAME]... FILE...
Prints one problem per line (`<file>:<line>: <reason>: <command>`); exits 0. The caller fails on any output.
`--allow-absent` names a listed function that may be undefined when its folder is absent (tools/studio).
"""

import os
import re
import sys

# `python3 -I` leaves the folder of the script off the module path, and a bytecode cache would dirty the tree.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from shell_lexer import MAXIMUM_NESTING, LexError, Lexer, lex_file  # noqa: E402

STOP_SHORT = frozenset("qlLm")
STOP_LONG = ("quiet", "silent", "max-count", "files-with-matches", "files-without-match")
LONG_WITH_ARGUMENT = frozenset(
    ("regexp", "file", "max-count", "after-context", "before-context", "context", "directories", "devices",
     "exclude", "exclude-from", "exclude-dir", "include", "label", "binary-files", "group-separator")
)
SHORT_WITH_ARGUMENT = frozenset("efmABCdD")
GREP_NAMES = frozenset(("grep", "egrep", "fgrep"))
SHELLS = frozenset(("bash", "sh", "dash", "zsh", "ksh"))
SKIPPED_PREFIXES = frozenset(("time", "if", "then", "elif", "else", "do", "while", "until", "!", "{", "}", "fi", "done"))
STDIN_NAMES = frozenset(("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"))


def strip_prefixes(words):
    """The words of a command after assignments, keywords and `time [-p]`: what the shell runs as the command."""
    index = 0
    while index < len(words):
        value = words[index].value
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\+?=", value) or value in SKIPPED_PREFIXES:
            index += 1
            if value == "time" and index < len(words) and words[index].value == "-p":
                index += 1
            continue
        break
    return words[index:]


def basename(word):
    return word.value.rsplit("/", 1)[-1]


def starts_shell_script(words, position):
    """True when words[position] is a shell that is given its script with `-c`."""
    return (
        basename(words[position]) in SHELLS
        and position + 1 < len(words)
        and words[position + 1].value.startswith("-")
        and "c" in words[position + 1].value[1:]
    )


def locate_command(words):
    """The words from the command that runs, by a positive form: the first word that is a grep, or a shell given
    `-c`, starts it, whatever the words before it are (`env -u X`, `timeout 5`, `flock lock`, `nice -n 5`)."""
    words = strip_prefixes(words)
    if words and (is_grep(words[0]) or basename(words[0]) in SHELLS or basename(words[0]) == "eval"):
        return words
    for position in range(1, len(words)):
        if basename(words[position]) in GREP_NAMES or starts_shell_script(words, position):
            return words[position:]
    return words


def is_grep(word):
    if basename(word) in GREP_NAMES:
        return True
    return "$" in word.raw and re.search("grep", word.raw, re.IGNORECASE) is not None


def long_stops(name):
    return name not in ("", "file") and any(option.startswith(name) for option in STOP_LONG)


def grep_stops_without_input(command, words):
    """True when the grep at the head of `words` stops at its first match and names no input."""
    stops = False
    pattern_given = False
    operands = 0
    ended = False
    index = 1
    while index < len(words):
        value = words[index].value
        index += 1
        if ended:
            operands += value not in STDIN_NAMES
        elif value == "--":
            ended = True
        elif value.startswith("--") and len(value) > 2:
            name = value[2:].split("=", 1)[0]
            stops = stops or long_stops(name)
            if name in ("regexp", "file"):
                pattern_given = True
            if "=" not in value and name in LONG_WITH_ARGUMENT:
                index += 1
        elif value.startswith("-") and len(value) > 1:
            for position, letter in enumerate(value[1:], 1):
                if letter in STOP_SHORT:
                    stops = True
                if letter in SHORT_WITH_ARGUMENT:
                    if letter in "ef":
                        pattern_given = True
                    if position == len(value) - 1:
                        index += 1
                    break
        else:
            operands += value not in STDIN_NAMES
    needed = 0 if pattern_given else 1
    return stops and not command.names_input and operands <= needed


def script_of(words):
    """The script text of `bash -c '...'` or `eval ...`, or None."""
    name = words[0].value.rsplit("/", 1)[-1]
    if name in SHELLS:
        for position in range(1, len(words) - 1):
            option = words[position].value
            if option.startswith("-") and "c" in option[1:]:
                return words[position + 1].value
    if name == "eval":
        return " ".join(word.value for word in words[1:])
    return None


def shell_reads_its_script_from_input(words):
    """True for a shell without `-c` that gets its script from standard input: no script file operand, or `-s`.
    Its text (a here-document, a here-string, a pipe) is not scanned, so the scan refuses it."""
    if basename(words[0]) not in SHELLS:
        return False
    index = 1
    while index < len(words):
        value = words[index].value
        index += 1
        if value in ("-o", "+o", "-O", "+O"):
            index += 1
        elif value == "--":
            return index >= len(words)
        elif value.startswith(("-", "+")) and len(value) > 1:
            if not value.startswith("--") and "s" in value[1:]:
                return True
        else:
            return False
    return True


def scan_commands(path, commands, findings, depth=0):
    for command in commands:
        words = locate_command(command.words)
        if not words:
            continue
        if is_grep(words[0]) and grep_stops_without_input(command, words):
            findings.append((path, command.line, "a grep that stops at its first match names no input", words))
        script = script_of(words)
        if script is None:
            if shell_reads_its_script_from_input(words):
                findings.append((path, command.line, "a shell that reads its script from input is not scanned", words))
        elif depth >= MAXIMUM_NESTING:
            findings.append((path, command.line, "a script given to a shell is nested deeper than %d" % MAXIMUM_NESTING, words))
        else:
            inner = []
            try:
                Lexer(script, command.line, inner).run()
            except LexError as error:
                findings.append((path, error.line, error.message, words))
                continue
            scan_commands(path, inner, findings, depth + 1)


def defined_functions(text):
    """Names of the functions a script defines: `name()` (the brace may follow on the next line) and `function name`."""
    names = set(re.findall(r"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(\)", text))
    names.update(re.findall(r"(?m)^[ \t]*function[ \t]+([A-Za-z_][A-Za-z0-9_]*)", text))
    return names


def main(argv):
    allowed = []
    allowed_absent = []
    files = []
    index = 0
    while index < len(argv):
        if argv[index] in ("--allow", "--allow-absent"):
            (allowed if argv[index] == "--allow" else allowed_absent).append(argv[index + 1])
            index += 2
        else:
            files.append(argv[index])
            index += 1
    parsed = []
    defined = set()
    findings = []
    for path in files:
        try:
            text, commands = lex_file(path)
        except LexError as error:
            findings.append((path, error.line, error.message, []))
            continue
        parsed.append((path, commands))
        defined.update(defined_functions(text))
    piped_into = set()
    for path, commands in parsed:
        scan_commands(path, commands, findings)
        for command in commands:
            words = strip_prefixes(command.words)
            if command.reads_pipe and not command.names_input and words and words[0].value in defined:
                piped_into.add(words[0].value)
                if words[0].value not in allowed and words[0].value not in allowed_absent:
                    findings.append((path, command.line, "a function that reads a pipe is not on the reviewed list", words))
    for path, line, reason, words in sorted(findings, key=lambda item: (item[0], item[1])):
        print("%s:%d: %s: %s" % (path, line, reason, " ".join(word.raw for word in words)[:140]))
    for name in allowed:
        if name not in defined:
            print("reviewed pipe reader %s is not defined under the scanned scripts: remove the row" % name)
        elif name not in piped_into:
            print("reviewed pipe reader %s is never piped into: remove the row" % name)
    for name in allowed_absent:
        if name in defined and name not in piped_into:
            print("reviewed pipe reader %s is never piped into: remove the row" % name)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
