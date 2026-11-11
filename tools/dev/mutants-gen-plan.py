# SPDX-License-Identifier: AGPL-3.0-only
"""The list, the scope rule and the patches of the mutant generator (tools/dev/mutants-gen-lib.sh,
docs/dev.md, "Generated mutants"). Two modes:

    python3 -I mutants-gen-plan.py args <kind>=<value>...
    python3 -I mutants-gen-plan.py plan <frames> <stage dir> <outdir> <card> <filter> <selection>
        <diff sha256> <stat file> <run source dir> <limit> <item>...

`args` checks every value of the command line against a closed character set (a word is never run
through a shell, but it reaches the argv of ./dev, the manifest and git pathspecs); exit 2 on a bad
value. The --base value is not checked here: a base that is not 40 or 64 lowercase hex cannot equal
the configured one and is refused as BASE-REFUSED.

`plan` reads the frames of the container run, applies the rules and stages the result: `<item>` is
`file:<path>` or `fn:<name>` (a scope item) or `hand:<path>` (a --hand-patched carve-out). Exit
codes (the shell maps them): 20 NO-MUTANTS, 21 DIFF-MISMATCH, 22 GEN-ERROR, 23 SCOPE-REQUIRED, 24
SCOPE-ITEM-EMPTY, 25 EXPECT-MISSING, 26 GEN-PATCH-REFUSED, 27 OUTSIDE-WORKSPACE.

The workspace rule (docs/dev.md): cargo-mutants runs on the root workspace of the copy and silently
skips a diff file that no member package owns, so every changed, not deleted `.rs` file of the diff
must have, as its nearest enclosing `Cargo.toml`, the manifest of a member package of the root
workspace (`cargo metadata --no-deps`, read in the container as its own frame). A file outside is
refused unless the caller names it with --hand-patched: the mutants of that file are then a hand
patch, and the report says so.

The list: cargo-mutants must exit 0 with a JSON list on stdout. Empty output is the zero-mutant
answer only when stderr is exactly one of the three INFO lines the probe run recorded; exit 5 is a
diff that does not match the tree; everything else is an error. Each entry has exactly the keys the
probe recorded (diff, file, function, genre, name, package, replacement, span), strings where strings
were seen, and `function` an object with a non-empty string `function_name` or null (cargo-mutants
27.1.0 lists a mutant outside any function with null). Nothing else is accepted for `function`.

The scope rule: N listed mutants. N = 0 is never a pass. Up to 60 run, all of them: a scope item only
has to select a mutant (a scope function with none is EXPECT-MISSING, the control for a skipped or
cfg-gated function, a scope file with none is SCOPE-ITEM-EMPTY). Above 60 a scope is required, every
item must select a mutant, and only the mutants selected by an item run; the scoped lists that
cargo-mutants gave for `--file` and `--re` must equal the exact match on file path or
`function_name`, else GEN-ERROR (a scope flag that drops a mutant is never trusted). A mutant with a
null function is selected by a scope file only, never by a scope function; the report names it with
the fixed word `<no-function>`.

The patch: the entry's diff is accepted only when its first line is `--- <file>`, its second line
starts with `+++ `, and the rest is hunks that add up (one file header, nothing after the last
hunk). The header is rewritten to `--- a/<file>` and `+++ b/<file>`, which is the form `git apply`
reads at the tree root. The file is named `<card>-gen-<sha256 of its bytes>.patch`.
"""
import hashlib, json, os, re, sys


def check_arguments():
    PATH_WORD = r"[A-Za-z0-9_@+=,-][A-Za-z0-9_./@+=,-]*"
    PATTERNS = {
        "card": r"PS-[0-9]+",
        "outdir": r"/[A-Za-z0-9_./@+=,-]*",
        "path": PATH_WORD,
        "manifest": PATH_WORD,
        "scope-file": PATH_WORD,
        "pkg": r"[A-Za-z0-9_-]+",
        "filter": r"[A-Za-z0-9_./:=@+,%()&|!~^$*-]+",
        "hand-patched": PATH_WORD,
        "scope-fn": r"[A-Za-z_][A-Za-z0-9_:<>]*",
    }
    for item in sys.argv[2:]:
        kind, _, value = item.partition("=")
        pattern = PATTERNS.get(kind)
        if pattern is None or not re.fullmatch(pattern, value) or ".." in value.split("/"):
            sys.stderr.write("the value of --%s is empty or has a character outside its set: %r\n" % (kind, value))
            sys.exit(2)


if len(sys.argv) < 2 or sys.argv[1] not in ("args", "plan"):
    sys.stderr.write("usage: mutants-gen-plan.py args|plan ...\n")
    sys.exit(2)
if sys.argv[1] == "args":
    check_arguments()
    sys.exit(0)

frames_path, stage, outdir, card, flt, selection, diff_sha, stat_path, run_src, limit = sys.argv[2:12]
item_args = sys.argv[12:]
LIMIT = int(limit)
KEYS = {"diff", "file", "function", "genre", "name", "package", "replacement", "span"}
# The report word of a mutant whose `function` is null (outside any function); one word, no space.
NO_FUNCTION = "<no-function>"
INFO = ("INFO Diff changes no Rust source files", "INFO Diff file is empty", "INFO No mutants to filter")
FILE_WORD = re.compile(r"^[A-Za-z0-9_@+=,-][A-Za-z0-9_./@+=,-]*$")
PACKAGE = re.compile(r"^[A-Za-z0-9_-]+$")
HUNK = re.compile(r"^@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@")

def fail(code, name, why):
    sys.stderr.write("%s: %s\n" % (name, why))
    sys.exit(code)

def bad(why):
    fail(22, "GEN-ERROR", why)

def text(raw):
    return raw.decode("utf-8", "replace")[:300]

scope = []
hand_patched = []
for raw in item_args:
    kind, sep, value = raw.partition(":")
    if not sep or kind not in ("file", "fn", "hand") or not value:
        bad("unreadable item %r" % raw)
    if kind == "hand":
        hand_patched.append(value)
    else:
        scope.append((kind, value))

data = open(frames_path, "rb").read()
position = 0
def read_line():
    global position
    end = data.find(b"\n", position)
    if end < 0:
        bad("the container output is cut short")
    line = data[position:end].decode("ascii", "replace")
    position = end + 1
    return line
def read_bytes(count):
    global position
    if position + count > len(data):
        bad("the container output is cut short")
    chunk = data[position:position + count]
    position += count
    return chunk

if read_line() != "mg-frames v1 diff-sha256=" + diff_sha:
    bad("the container saw another diff than the host built, or printed no frame header")
def refuse_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            bad("a duplicate key in the JSON: %s" % key)
        seen[key] = value
    return seen

def refuse_constant(name):
    bad("the JSON holds %s" % name)

def read_frame(label):
    head = re.fullmatch(r"mg-frame %s rc=([0-9]{1,3}) stderr=([0-9]{1,9}) stdout=([0-9]{1,9})" % label, read_line())
    if head is None:
        bad("unreadable frame header %s" % label)
    err = read_bytes(int(head.group(2)))
    out = read_bytes(int(head.group(3)))
    return (int(head.group(1)), err, out)

metadata_frame = read_frame("metadata")
manifests_frame = read_frame("manifests")
frames = [read_frame(str(index)) for index in range(1 + len(scope))]
if position != len(data):
    bad("bytes after the last frame")

# --- the workspace rule ---
def relative_dir(absolute, label):
    prefix = run_src.rstrip("/")
    if absolute == prefix:
        return ""
    if not absolute.startswith(prefix + "/"):
        bad("%s lies outside the copy: %r" % (label, absolute))
    return absolute[len(prefix) + 1:]

def member_dirs():
    rc, err, out = metadata_frame
    if rc != 0:
        bad("cargo metadata exited %d: %s" % (rc, text(err)))
    try:
        value = json.loads(out.decode("utf-8"), object_pairs_hook=refuse_duplicates, parse_constant=refuse_constant)
    except (UnicodeDecodeError, ValueError) as error:
        bad("the output of cargo metadata is not JSON: %s" % error)
    if not isinstance(value, dict) or not isinstance(value.get("packages"), list) or not isinstance(value.get("workspace_members"), list):
        bad("the output of cargo metadata has no packages or workspace_members list")
    member_ids = set(value["workspace_members"])
    found = set()
    for package in value["packages"]:
        if not isinstance(package, dict) or not isinstance(package.get("id"), str) or not isinstance(package.get("manifest_path"), str):
            bad("a package of cargo metadata has no id or manifest_path")
        if package["id"] in member_ids:
            manifest = package["manifest_path"]
            if not manifest.endswith("/Cargo.toml"):
                bad("a manifest path of cargo metadata does not end in /Cargo.toml: %r" % manifest)
            found.add(relative_dir(manifest[:-len("/Cargo.toml")], "a member manifest"))
    if not found:
        bad("cargo metadata lists no member package")
    return found

def manifest_dirs():
    rc, err, out = manifests_frame
    if rc != 0:
        bad("the Cargo.toml search exited %d: %s" % (rc, text(err)))
    found = set()
    for raw in out.split(b"\0"):
        if not raw:
            continue
        item = raw.decode("utf-8", "replace")
        if not item.startswith("./") or not (item == "./Cargo.toml" or item.endswith("/Cargo.toml")):
            bad("unreadable Cargo.toml search record %r" % item)
        found.add(item[2:-len("Cargo.toml")].rstrip("/"))
    return found

def owner_dir(path, dirs):
    best = None
    for candidate in dirs:
        if candidate == "" or path.startswith(candidate + "/"):
            if best is None or len(candidate) > len(best):
                best = candidate
    return best

stat_lines = open(stat_path, "r", encoding="utf-8").read().split("\n")
rs_changed = sorted(line[len("rsfile "):] for line in stat_lines if line.startswith("rsfile "))
members = member_dirs()
manifests = manifest_dirs()
outside = [path for path in rs_changed if owner_dir(path, manifests) not in members]
for path in hand_patched:
    if path not in outside:
        fail(27, "OUTSIDE-WORKSPACE", "--hand-patched %s is not a changed .rs file outside the root workspace members" % path)
unnamed = [path for path in outside if path not in hand_patched]
if unnamed:
    fail(27, "OUTSIDE-WORKSPACE", "changed .rs files outside the root workspace members (cargo-mutants would skip them without a word; name each with --hand-patched and give it hand patches): %s" % ", ".join(unnamed))

def parse_list(out, label):
    try:
        value = json.loads(out.decode("utf-8"), object_pairs_hook=refuse_duplicates, parse_constant=refuse_constant)
    except (UnicodeDecodeError, ValueError) as error:
        bad("the output of cargo-mutants (%s) is not JSON: %s" % (label, error))
    if not isinstance(value, list):
        bad("the JSON of cargo-mutants (%s) is not a list" % label)
    for entry in value:
        if not isinstance(entry, dict):
            bad("an entry of the list is not an object")
        if set(entry) != KEYS:
            bad("an entry has other keys than the probed ones: %s" % ",".join(sorted(entry)))
        for key in ("diff", "file", "genre", "name", "package", "replacement"):
            if not isinstance(entry[key], str):
                bad("entry field %s is not a string" % key)
        function = entry["function"]
        if function is not None and (not isinstance(function, dict) or not isinstance(function.get("function_name"), str) or not function["function_name"]):
            bad("entry field function is neither null nor an object with a function_name")
        if not isinstance(entry["span"], dict):
            bad("entry field span is not an object")
        if not FILE_WORD.match(entry["file"]) or ".." in entry["file"].split("/") or not entry["file"].endswith(".rs"):
            bad("entry file is not a plain relative .rs path: %r" % entry["file"])
        if not PACKAGE.match(entry["package"]):
            bad("entry package is not a package name: %r" % entry["package"])
    return value

def entries_of(frame, label):
    rc, err, out = frame
    if rc == 5:
        fail(21, "DIFF-MISMATCH", "cargo-mutants says the diff does not match the tree (%s): %s" % (label, text(err)))
    if rc != 0:
        bad("cargo-mutants exited %d (%s): %s" % (rc, label, text(err)))
    if not out:
        if text(err).strip() in INFO:
            return []
        bad("no output and an unexpected message on stderr (%s): %s" % (label, text(err)))
    return parse_list(out, label)

def selects(entry, item):
    kind, value = item
    if kind == "file":
        return entry["file"] == value
    return entry["function"] is not None and entry["function"]["function_name"] == value

def function_word(entry):
    if entry["function"] is None:
        return NO_FUNCTION
    return entry["function"]["function_name"]

def key_of(entry):
    return (entry["name"], entry["diff"])

listed = entries_of(frames[0], "the whole diff")
total = len(listed)
if total == 0:
    fail(20, "NO-MUTANTS", "cargo-mutants lists no mutant for this diff (never a pass)")
for item in scope:
    if any(selects(entry, item) for entry in listed):
        continue
    if item[0] == "fn" and total <= LIMIT:
        fail(25, "EXPECT-MISSING", "scope function %s has no listed mutant (skipped, gated by cfg or not in the diff)" % item[1])
    fail(24, "SCOPE-ITEM-EMPTY", "scope item %s:%s selects no mutant" % item)
if not scope and total > LIMIT:
    counts = {}
    for entry in listed:
        counts[entry["file"]] = counts.get(entry["file"], 0) + 1
    fail(23, "SCOPE-REQUIRED", "%d mutants are listed (more than %d need a scope from the security-lead note); per file: %s" % (total, LIMIT, ", ".join("%s=%d" % pair for pair in sorted(counts.items()))))
narrow = bool(scope) and total > LIMIT
if narrow:
    chosen = [entry for entry in listed if any(selects(entry, item) for item in scope)]
    from_flags = {}
    for number, item in enumerate(scope):
        for entry in entries_of(frames[number + 1], "scope item %s:%s" % item):
            if selects(entry, item):
                from_flags[key_of(entry)] = entry
    if set(from_flags) != set(key_of(entry) for entry in chosen):
        bad("the scoped lists of cargo-mutants and the exact match on the scope items differ")
else:
    chosen = listed

def refuse_patch(why):
    fail(26, "GEN-PATCH-REFUSED", why)

def build_patch(entry):
    name = entry["file"]
    lines = entry["diff"].split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    if len(lines) < 3 or lines[0] != "--- " + name or not lines[1].startswith("+++ "):
        refuse_patch("the diff of %s does not start with --- <file> and a +++ line" % entry["name"])
    lines[0] = "--- a/" + name
    lines[1] = "+++ b/" + name
    index = 2
    hunks = 0
    while index < len(lines):
        match = HUNK.match(lines[index])
        if match is None:
            refuse_patch("a line outside a hunk (a second file header?) in the diff of %s: %r" % (entry["name"], lines[index][:60]))
        old = int(match.group(1)) if match.group(1) is not None else 1
        new = int(match.group(2)) if match.group(2) is not None else 1
        hunks += 1
        index += 1
        while old > 0 or new > 0:
            if index >= len(lines):
                refuse_patch("a hunk is cut short in the diff of %s" % entry["name"])
            tag = lines[index][:1]
            if tag == "" or tag == " ":
                old -= 1
                new -= 1
            elif tag == "-":
                old -= 1
            elif tag == "+":
                new -= 1
            elif tag != "\\":
                refuse_patch("an unknown line in a hunk of %s: %r" % (entry["name"], lines[index][:60]))
            if old < 0 or new < 0:
                refuse_patch("a hunk has more lines than its header says in the diff of %s" % entry["name"])
            index += 1
        while index < len(lines) and lines[index].startswith("\\"):
            index += 1
    if hunks == 0:
        refuse_patch("no hunk in the diff of %s" % entry["name"])
    return ("\n".join(lines) + "\n").encode("utf-8")

os.makedirs(os.path.join(stage, "patches"))
untracked = set(line[len("untracked "):] for line in stat_lines if line.startswith("untracked "))
words = selection.split()
seen = set()
manifest_lines = []
plan_lines = []
report_lines = ["listed %d" % total, "selected %d" % len(chosen)]
for item in scope:
    report_lines.append("scope %s:%s" % item)
for path in sorted(hand_patched):
    report_lines.append("hand-patched %s" % path)
in_untracked = 0
for entry in chosen:
    body = build_patch(entry)
    digest = hashlib.sha256(body).hexdigest()
    if digest in seen:
        refuse_patch("two mutants give the same patch (%s)" % digest)
    seen.add(digest)
    patch_name = "%s-gen-%s.patch" % (card, digest)
    mutant_id = "%s-gen-%s" % (card, digest[:16])
    with open(os.path.join(stage, "patches", patch_name), "wb") as handle:
        handle.write(body)
    manifest_lines.append("mutant id=%s card=%s patch=%s/%s kind=generated %s filter=%s repeat=1" % (mutant_id, card, outdir, patch_name, " ".join(words), flt))
    plan_lines.append("%s\t%s" % (mutant_id, os.path.join(stage, "patches", patch_name)))
    flag = ""
    if entry["file"] in untracked:
        flag = " untracked-file"
        in_untracked += 1
    report_lines.append("mutant %s %s %s %s %s%s" % (mutant_id, entry["file"], function_word(entry), entry["genre"], json.dumps(entry["replacement"])[:80], flag))
with open(os.path.join(stage, "manifest-lines"), "w", encoding="utf-8") as handle:
    handle.write("\n".join(manifest_lines) + "\n")
with open(os.path.join(stage, "plan.tsv"), "w", encoding="utf-8") as handle:
    handle.write("\n".join(plan_lines) + "\n")
with open(os.path.join(stage, "report-body"), "w", encoding="utf-8") as handle:
    handle.write("\n".join(report_lines) + "\n")
sys.stdout.write("listed %d selected %d untracked %d\n" % (total, len(chosen), in_untracked))
