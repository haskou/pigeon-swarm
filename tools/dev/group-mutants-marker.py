# SPDX-License-Identifier: AGPL-3.0-only
"""The in-flight marker of the in-place group mutant runner: its one renderer and its one parser
(tools/dev/group-mutants-preflight.sh, gm_marker_write and gm_marker_read; docs/dev.md, "Group-run
mutants in place").

    python3 -I group-mutants-marker.py render clean <volume> <h0> <run>
    python3 -I group-mutants-marker.py render inflight <mutant> <patch sha> <patch path> <files> <packages> \
        <volume> <h0> <run>
    python3 -I group-mutants-marker.py parse <file>

The marker is a plain file in the git directory of the card worktree. It is in one of two forms:

    CLEAN (3 lines)        INFLIGHT (7 lines, the mutant line first)
    volume <volume>        mutant <id>
    h0 <64 hex>            patch <64 hex> <absolute path>
    run <run directory>    files <path>(TAB<path>)*
                           packages <name>(TAB<name>)*
                           volume <volume>
                           h0 <64 hex>
                           run <run directory>

Lines 5 to 7 of INFLIGHT are byte for byte the CLEAN form of the same run: both forms are made from one
tail. No non-empty prefix of INFLIGHT starts with `volume `, so no prefix of it reads as CLEAN, and every
proper byte prefix of either form is invalid. `render` refuses a field outside its charset (exit 1, nothing
printed), so a marker the runner writes always parses. `parse` splits the text, renders it again from the
fields and compares the bytes, so there is exactly one text for one marker: an extra space, a CR, a blank
line, a trailing space, a third unknown line or a changed order cannot parse. It prints `form clean` or
`form inflight` and then the marker's own lines (exit 0), or one reason line on stderr that never quotes
the file (exit 1). Exit 2 is a usage error.
"""
import os
import re
import stat
import sys

MAX_BYTES = 65536
CLEAN_KEYS = ("volume", "h0", "run")
INFLIGHT_KEYS = ("mutant", "patch", "files", "packages") + CLEAN_KEYS

MUTANT_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
HEX64 = re.compile(r"[0-9a-f]{64}")
ABSOLUTE = re.compile(r"/[A-Za-z0-9_./@+=,-]+")
VOLUME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,100}")
PATH_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@+=,-]*")
PACKAGE = re.compile(r"[a-z0-9_][a-z0-9_-]*|\*")
SHARED_VOLUME = "pigeon-target"


class Invalid(Exception):
    """A field or a text that is not a marker; the message never quotes the input."""


def need(condition, why):
    if not condition:
        raise Invalid(why)


def absolute_path(value, what):
    need(ABSOLUTE.fullmatch(value) is not None, "%s is not an absolute path of the allowed characters" % what)
    parts = value.split("/")[1:]
    need(all(part not in ("", ".", "..") for part in parts), "%s has an empty, . or .. part" % what)
    return value


def words(value, what, charset):
    """A TAB separated list: not empty, no empty word, no word twice, every word of the charset."""
    items = value.split("\t")
    need(all(charset(item) for item in items), "a word of %s is outside its charset" % what)
    need(len(set(items)) == len(items), "%s names a word twice" % what)
    return items


def relative_path(value):
    return all(PATH_PART.fullmatch(part) is not None for part in value.split("/"))


def tail(volume, h0, run):
    """The lines every marker ends with: the volume, the first tree hash and the run directory."""
    need(VOLUME.fullmatch(volume) is not None and volume != SHARED_VOLUME, "the volume is not a group volume name")
    need(HEX64.fullmatch(h0) is not None, "h0 is not 64 lowercase hex digits")
    absolute_path(run, "the run directory")
    return {"volume": volume, "h0": h0, "run": run}


def lines_of(keys, values):
    return "".join("%s %s\n" % (key, values[key]) for key in keys)


def render_clean(volume, h0, run):
    return lines_of(CLEAN_KEYS, tail(volume, h0, run))


def render_inflight(mutant, sha, patch, files, packages, volume, h0, run):
    values = tail(volume, h0, run)
    need(MUTANT_ID.fullmatch(mutant) is not None, "the mutant id is outside its charset")
    need(HEX64.fullmatch(sha) is not None, "the patch hash is not 64 lowercase hex digits")
    absolute_path(patch, "the patch path")
    words(files, "files", relative_path)
    words(packages, "packages", lambda item: PACKAGE.fullmatch(item) is not None)
    values.update({"mutant": mutant, "patch": "%s %s" % (sha, patch), "files": files, "packages": packages})
    return lines_of(INFLIGHT_KEYS, values)


def render(kind, fields):
    if kind == "clean" and len(fields) == 3:
        return render_clean(*fields)
    if kind == "inflight" and len(fields) == 8:
        return render_inflight(*fields)
    raise Invalid("render: wrong form or number of fields")


def parse(data):
    """The form and the fields of a marker's bytes; Invalid for anything that is not exactly one marker."""
    need(len(data) <= MAX_BYTES, "the marker is longer than %d bytes" % MAX_BYTES)
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise Invalid("the marker holds a byte outside ASCII") from None
    need(text.endswith("\n"), "the marker does not end with a line feed")
    lines = text[:-1].split("\n")
    need(len(lines) in (len(CLEAN_KEYS), len(INFLIGHT_KEYS)), "the marker has neither 3 nor 7 lines")
    keys = INFLIGHT_KEYS if len(lines) == len(INFLIGHT_KEYS) else CLEAN_KEYS
    fields = []
    for key, line in zip(keys, lines):
        tokens = line.split()
        need(len(tokens) >= 2 and tokens[0] == key, "a line is not `%s <value>` in its place" % key)
        fields.append(tokens[1:])
    if keys is CLEAN_KEYS:
        need(all(len(field) == 1 for field in fields), "a line of the clean form holds more than one value")
        form, values = "clean", [field[0] for field in fields]
    else:
        form = "inflight"
        need(len(fields[0]) == 1 and len(fields[1]) == 2, "the mutant or the patch line has the wrong number of values")
        values = [fields[0][0], fields[1][0], fields[1][1], "\t".join(fields[2]), "\t".join(fields[3])]
        need(all(len(field) == 1 for field in fields[4:]), "a line of the tail holds more than one value")
        values += [field[0] for field in fields[4:]]
    need(render(form, values) == text, "the marker is not in its one canonical text")
    return form, text


def main(argv):
    try:
        if len(argv) >= 3 and argv[1] == "render":
            sys.stdout.write(render(argv[2], argv[3:]))
            return 0
        if len(argv) == 3 and argv[1] == "parse":
            status = os.lstat(argv[2])
            need(stat.S_ISREG(status.st_mode), "the marker is not a regular file")
            with open(argv[2], "rb") as handle:
                form, text = parse(handle.read(MAX_BYTES + 1))
            sys.stdout.write("form %s\n%s" % (form, text))
            return 0
    except Invalid as error:
        sys.stderr.write("group-mutants-marker: %s\n" % error)
        return 1
    except OSError as error:
        sys.stderr.write("group-mutants-marker: cannot read the marker (%s)\n" % error.strerror)
        return 1
    sys.stderr.write("usage: group-mutants-marker.py render clean|inflight <fields> | parse <file>\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
# end of group-mutants-marker.py
