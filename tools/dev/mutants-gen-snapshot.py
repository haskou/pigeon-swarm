# SPDX-License-Identifier: AGPL-3.0-only
"""The card diff of the mutant generator (tools/dev/mutants-gen-lib.sh, docs/dev.md, "Generated mutants").

    python3 -I mutants-gen-snapshot.py <worktree> <base> <prefix> <work dir> <card path>...

Builds the card diff and the copy list read-only with git, writes <prefix>.diff and <prefix>.overlay,
and prints `diff-sha256`, `diff-bytes`, `overlay-sha256`, then one `path` line for every path of the
diff, one `rsfile` line for every changed, not deleted `.rs` file, and one `untracked` line for every
untracked file inside the card's paths. Exit codes: 3 an index entry that hides an edit, 4 a diff that
is refused, 5 a git failure.

The diff is the pinned `git diff <base> -- <paths>` plus, for each untracked file, the pinned
`git diff --no-index -- /dev/null <file>` (exit 1 is a diff; any other exit is a refusal, never
ignored). The overlay is every path the working tree has changed against HEAD (put or delete) and
every untracked file of the tree: the container copies HEAD and applies it, so cargo-mutants never
reads the worktree. A path git must quote, a binary marker, a gitlink, an untracked symlink and a
changed `.rs` file without a hunk are refused: the mutants of a file the diff misses are never
generated, and the run would read as a pass.

Every git call runs with a built environment (never the caller's): the PATH to find git, the C locale,
no system or global configuration, no optional locks, no replace objects, and a HOME inside the work
directory. The caller's GIT_* variables are refused by the shell before this script starts; the
built environment is the second layer for every other variable git reads (GIT_DIFF_OPTS and
GIT_EXTERNAL_DIFF would change the bytes of the diff).
"""
import hashlib, os, subprocess, sys
root, base, prefix, work = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
specs = [":(top,literal)" + item for item in sys.argv[5:]]
# The three entries ./dev sets in its containers are the only GIT_* names the shell lets through.
DEV_TRIPLE = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "/w"}
ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1", "HOME": work}
for name, value in DEV_TRIPLE.items():
    if name in os.environ:
        if os.environ[name] != value:
            sys.stderr.write("%s is not the ./dev value\n" % name)
            sys.exit(5)
        ENV[name] = value
DIFF_FLAGS = ["--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--text",
              "--src-prefix=a/", "--dst-prefix=b/", "--no-relative", "--diff-algorithm=myers",
              "--no-indent-heuristic", "-U3", "--ignore-submodules=none"]
RAW_FLAGS = ["--raw", "-z", "--no-renames", "--no-ext-diff", "--no-textconv", "--ignore-submodules=none"]
UNTRACKED = ["ls-files", "-z", "--others", "--exclude-per-directory=.gitignore"]

def refuse(code, why):
    sys.stderr.write(why + "\n")
    sys.exit(code)

def run(args):
    return subprocess.run(["git"] + args, cwd=root, env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def git(args):
    done = run(args)
    if done.returncode != 0:
        refuse(5, "git %s failed with exit %d: %s" % (args[0], done.returncode, done.stderr.decode("utf-8", "replace").strip()))
    return done.stdout

def text_of(raw):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        refuse(4, "a path is not UTF-8: %r" % raw)
    if "\n" in text or "\t" in text:
        refuse(4, "a path holds a tab or a newline: %r" % raw)
    return text

def raw_entries(args):
    parts = git(args).split(b"\0")
    entries = []
    index = 0
    while index < len(parts) and parts[index]:
        fields = parts[index].decode("ascii").lstrip(":").split(" ")
        if len(fields) != 5 or index + 1 >= len(parts):
            refuse(5, "unreadable git diff --raw record: %r" % parts[index])
        if "160000" in fields[:2]:
            refuse(4, "a gitlink (submodule) changed: %r" % parts[index + 1])
        entries.append((fields[4], parts[index + 1]))
        index += 2
    return entries

def no_index(rel):
    done = run(["diff", "--no-index"] + DIFF_FLAGS + ["--", "/dev/null", rel])
    if done.returncode == 1:
        return done.stdout
    if done.returncode == 0 and os.path.getsize(os.path.join(root, rel)) == 0:
        return b""
    refuse(4, "git diff --no-index of %s failed (exit %d): %s" % (rel, done.returncode, done.stderr.decode("utf-8", "replace").strip()))

def untracked_files(extra):
    found = []
    for raw in sorted(item for item in git(UNTRACKED + extra).split(b"\0") if item):
        rel = text_of(raw)
        if rel.endswith("/"):
            refuse(4, "an untracked directory with its own repository: " + rel)
        if os.path.islink(os.path.join(root, rel)):
            refuse(4, "an untracked symlink: " + rel)
        found.append(rel)
    return found

for entry in git(["ls-files", "-v", "-z"]).split(b"\0"):
    if entry and not entry.startswith(b"H "):
        refuse(3, "an index entry is not a plain cached file (assume-unchanged, skip-worktree or unmerged): %r" % entry[:100])

tracked_raw = raw_entries(["diff"] + RAW_FLAGS + [base, "--"] + specs)
rs_files = set()
tracked_diff = git(["diff"] + DIFF_FLAGS + [base, "--"] + specs)
card_untracked = untracked_files(["--"] + specs)
pieces = []
needs_hunk = set()
for status, raw in tracked_raw:
    rel = text_of(raw)
    if status != "D" and rel.endswith(".rs"):
        needs_hunk.add(rel)
        rs_files.add(rel)
for rel in card_untracked:
    if rel.endswith(".rs"):
        rs_files.add(rel)
    piece = no_index(rel)
    pieces.append(piece)
    if piece and rel.endswith(".rs"):
        needs_hunk.add(rel)
diff = tracked_diff + b"".join(pieces)

sections = {}
current = None
for line in diff.split(b"\n"):
    if line.startswith(b"diff --git "):
        if b"\"" in line:
            refuse(4, "a path that git must quote: %r" % line[:160])
        if not line.startswith(b"diff --git a/"):
            refuse(4, "unreadable diff header: %r" % line[:160])
        rest = line[len(b"diff --git a/"):]
        name = rest[:(len(rest) - 3) // 2]
        if rest != name + b" b/" + name:
            refuse(4, "unreadable diff header: %r" % line[:160])
        current = text_of(name)
        if current in sections:
            refuse(4, "a path appears twice in the diff: " + current)
        sections[current] = []
    elif current is None:
        if line:
            refuse(4, "text before the first diff header: %r" % line[:80])
    else:
        if line.startswith(b"Binary files ") or line.startswith(b"GIT binary patch"):
            refuse(4, "a binary change in the diff: " + current)
        sections[current].append(line)

def has_hunk(section):
    return any(line.startswith(b"@@ ") for line in section)

def hunkless_is_fine(section):
    mode_only = any(line.startswith(b"old mode ") for line in section) and not any(line.startswith(b"index ") for line in section)
    empty_new = any(line.startswith(b"new file mode") for line in section) and any(line.startswith(b"index 0000000..e69de29") for line in section)
    return mode_only or empty_new

for rel in sorted(needs_hunk):
    section = sections.get(rel)
    if section is None:
        refuse(4, "the changed file %s has no section in the diff" % rel)
    if not has_hunk(section) and not hunkless_is_fine(section):
        refuse(4, "the changed file %s has no hunk in the diff" % rel)

operations = {}
for status, raw in raw_entries(["diff"] + RAW_FLAGS + ["HEAD"]):
    operations[text_of(raw)] = "del" if status == "D" else "put"
for rel in untracked_files([]):
    operations[rel] = "put"
overlay = b"".join(op.encode() + b"\0" + rel.encode("utf-8") + b"\0" for rel, op in sorted(operations.items()))

with open(prefix + ".diff", "wb") as handle:
    handle.write(diff)
with open(prefix + ".overlay", "wb") as handle:
    handle.write(overlay)
sys.stdout.write("diff-sha256 %s\n" % hashlib.sha256(diff).hexdigest())
sys.stdout.write("diff-bytes %d\n" % len(diff))
sys.stdout.write("overlay-sha256 %s\n" % hashlib.sha256(overlay).hexdigest())
for rel in sorted(sections):
    sys.stdout.write("path %s\n" % rel)
for rel in sorted(rs_files):
    sys.stdout.write("rsfile %s\n" % rel)
for rel in card_untracked:
    sys.stdout.write("untracked %s\n" % rel)
