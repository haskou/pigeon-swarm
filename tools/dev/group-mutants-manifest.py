# SPDX-License-Identifier: AGPL-3.0-only
"""The manifest parser of the in-place group mutant runner (tools/dev/group-mutants-lib.sh, docs/dev.md,
"Group-run mutants in place").

    python3 -I group-mutants-manifest.py <manifest file>

Prints the validated plan (tab separated; `-` stands for an empty field) or refuses with exit 2.
Records: worktree, volume, outdir, crates, extra, mutant. Any other record, key or character is
refused. A word is made of [A-Za-z0-9_./:=@+,%-]; filters may also hold ( ) & | ! ~ ^ $ and
`*` (one word, no space: nextest reads `binary(a)&test(/b|c/)`); the argv of an `extra` stage
is never run through a shell.
"""
import re, sys
WORD = re.compile(r"^[A-Za-z0-9_./:=@+,%-]+$")
FILTER = re.compile(r"^[A-Za-z0-9_./:=@+,%()&|!~^$*-]+$")
ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
ABS = re.compile(r"^/[A-Za-z0-9_./@+=,-]*$")
VOLUME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,100}$")
CRATE = re.compile(r"^pigeon-[a-z0-9-]+$")
PKG = re.compile(r"^[A-Za-z0-9_-]+$")
KINDS = ("nextest", "generated", "just")
RECIPES = ("deny",)

def refuse(line_no, why):
    sys.stderr.write("manifest line %d: %s\n" % (line_no, why))
    sys.exit(2)

def one(rec, line_no, words, pattern, name):
    if len(words) != 1 or not pattern.match(words[0]) or ".." in words[0].split("/"):
        refuse(line_no, "%s takes exactly one valid word" % name)
    if name in rec:
        refuse(line_no, "duplicate %s record" % name)
    rec[name] = words[0]

def mutant(line_no, words, seen_ids):
    fields = {}
    for word in words:
        key, sep, value = word.partition("=")
        if not sep or not value:
            refuse(line_no, "mutant field %r is not key=value" % word)
        if key in ("pkg", "killer"):
            fields.setdefault(key, []).append(value)
            continue
        if key in fields:
            refuse(line_no, "duplicate mutant field %s" % key)
        fields[key] = value
    allowed = {"id", "card", "patch", "kind", "pkg", "manifest", "filter", "killer",
               "recipe", "expect-rc", "expect-line", "repeat"}
    for key in fields:
        if key not in allowed:
            refuse(line_no, "unknown mutant field %s" % key)
    for key in ("id", "card", "patch", "kind"):
        if key not in fields:
            refuse(line_no, "mutant field %s is missing" % key)
    mid = fields["id"]
    if not ID.match(mid) or mid in seen_ids:
        refuse(line_no, "mutant id %r is invalid or repeated" % mid)
    seen_ids.add(mid)
    if not re.match(r"^PS-[0-9]+$", fields["card"]):
        refuse(line_no, "card is not PS-<number>")
    if not ABS.match(fields["patch"]) or ".." in fields["patch"].split("/"):
        refuse(line_no, "patch is not a plain absolute path")
    kind = fields["kind"]
    if kind not in KINDS:
        refuse(line_no, "kind is not one of %s" % ", ".join(KINDS))
    repeat = fields.get("repeat", "1")
    if repeat not in ("1", "3"):
        refuse(line_no, "repeat is 1 or 3")
    selection = "-"
    filt = "-"
    killers = "-"
    recipe = "-"
    expect_rc = "-"
    expect_line = "-"
    if kind in ("nextest", "generated"):
        for banned in ("recipe", "expect-rc", "expect-line"):
            if banned in fields:
                refuse(line_no, "%s belongs to kind just" % banned)
        pkgs = fields.get("pkg", [])
        manifest = fields.get("manifest")
        if bool(pkgs) == bool(manifest):
            refuse(line_no, "give pkg=... (one or more) or manifest=<in-tree path>, not both or none")
        if pkgs:
            for pkg in pkgs:
                if not PKG.match(pkg):
                    refuse(line_no, "bad package name %r" % pkg)
            selection = " ".join("-p %s" % pkg for pkg in pkgs)
        else:
            if not WORD.match(manifest) or manifest.startswith("/") or ".." in manifest.split("/"):
                refuse(line_no, "manifest is not a plain in-tree relative path")
            selection = "--manifest-path %s" % manifest
        filt = fields.get("filter", "")
        if not FILTER.match(filt):
            refuse(line_no, "filter is one word of the filterset characters")
        if kind == "nextest":
            ks = fields.get("killer", [])
            if not ks:
                refuse(line_no, "kind nextest names at least one killer=<binary-id>/<test>")
            for k in ks:
                binary, sep, test = k.partition("/")
                if not sep or not WORD.match(binary) or not re.match(r"^[A-Za-z0-9_:]+$", test):
                    refuse(line_no, "killer %r is not <binary-id>/<test>" % k)
            killers = " ".join(k.replace("/", "\x1f", 1) for k in ks)
        elif "killer" in fields:
            refuse(line_no, "kind generated names no killer")
    else:
        for banned in ("pkg", "manifest", "filter", "killer"):
            if banned in fields:
                refuse(line_no, "%s belongs to kinds nextest and generated" % banned)
        recipe = fields.get("recipe", "")
        if recipe not in RECIPES:
            refuse(line_no, "recipe is one of %s" % ", ".join(RECIPES))
        expect_rc = fields.get("expect-rc", "")
        if not re.match(r"^[1-9][0-9]{0,2}$", expect_rc) or int(expect_rc) > 255:
            refuse(line_no, "expect-rc is 1-255")
        raw = fields.get("expect-line", "")
        if not raw or not WORD.match(raw):
            refuse(line_no, "expect-line is one word (%20 stands for a space)")
        expect_line = raw.replace("%20", " ").replace("%25", "%")
        if "\t" in expect_line or "\n" in expect_line:
            refuse(line_no, "expect-line holds a control character")
    return ["mutant", mid, fields["card"], fields["patch"], kind, repeat, selection, filt,
            killers, recipe, expect_rc, expect_line]

def main():
    text = open(sys.argv[1], "rb").read()
    if b"\r" in text or b"\0" in text:
        refuse(0, "carriage return or NUL in the manifest")
    try:
        lines = text.decode("ascii").split("\n")
    except UnicodeDecodeError:
        refuse(0, "the manifest is ASCII")
    rec = {}
    extras = []
    mutants = []
    seen_ids = set()
    for index, line in enumerate(lines, 1):
        if not line.strip() or line.startswith("#"):
            continue
        if "\t" in line or line != line.strip() or "  " in line:
            refuse(index, "tabs, edge spaces and double spaces are refused")
        words = line.split(" ")
        head, words = words[0], words[1:]
        if head == "worktree":
            one(rec, index, words, ABS, "worktree")
        elif head == "outdir":
            one(rec, index, words, ABS, "outdir")
        elif head == "volume":
            one(rec, index, words, VOLUME, "volume")
        elif head == "crates":
            if "crates" in rec or not words or not all(CRATE.match(w) for w in words):
                refuse(index, "crates takes one or more pigeon-<name> words, once")
            rec["crates"] = " ".join(words)
        elif head == "extra":
            if len(words) < 2 or not re.match(r"^[a-z0-9-]+$", words[0]) or not all(WORD.match(w) for w in words[1:]):
                refuse(index, "extra takes <name> <dev argv words>")
            extras.append(["extra", words[0], " ".join(words[1:])])
        elif head == "mutant":
            mutants.append(mutant(index, words, seen_ids))
        else:
            refuse(index, "unknown record %r" % head)
    for key in ("worktree", "outdir", "volume", "crates"):
        if key not in rec:
            refuse(0, "record %s is missing" % key)
    if not mutants:
        refuse(0, "no mutant record: an empty run is never a pass")
    for key in ("worktree", "volume", "outdir", "crates"):
        print("\t".join([key, rec[key]]))
    for row in extras + mutants:
        print("\t".join(row))
main()
# end of group-mutants-manifest.py
