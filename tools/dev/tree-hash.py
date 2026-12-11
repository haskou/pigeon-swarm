# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: `git write-tree` and `git stash` write into the host repository; the proof is that the host tree is not written.
"""The tree identity H of a group worktree (docs/dev.md, "Group-run mutants").

    python3 -I tree-hash.py <worktree> <snapshot file>

A gate run runs it at its start and at its end: the two values must be equal, which proves
that the copy mode of the group-run mutants never wrote the host tree.
Prints H (full sha256) and writes a snapshot of every changed or untracked path to <snapshot>.
H covers the HEAD sha, `git diff --binary HEAD` (pinned flags) and, per untracked file read with
--exclude-per-directory=.gitignore (not --exclude-standard: .git/info/exclude would hide a
file), its path, mode and content hash, in byte order. A changed byte anywhere changes H.
"""
import hashlib, os, stat, subprocess, sys
root, snapshot = sys.argv[1], sys.argv[2]
env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
           GIT_OPTIONAL_LOCKS="0", LC_ALL="C")
def git(*args):
    done = subprocess.run(["git", "-C", root] + list(args), env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if done.returncode != 0:
        sys.stderr.write(done.stderr.decode("utf-8", "replace"))
        sys.exit(3)
    return done.stdout
head = git("rev-parse", "HEAD").strip()
diff = git("diff", "--binary", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames",
           "--full-index", "HEAD")
others = sorted(p for p in git("ls-files", "-z", "--others", "--exclude-per-directory=.gitignore").split(b"\0") if p)
changed = sorted(p for p in git("diff", "--name-only", "-z", "--no-renames", "HEAD").split(b"\0") if p)
digest = hashlib.sha256()
digest.update(b"head\0" + head + b"\0")
digest.update(b"diff\0" + str(len(diff)).encode() + b"\0" + diff)
def entry(rel):
    if b"\n" in rel or b"\t" in rel:
        sys.stderr.write("a path holds a tab or newline: %r\n" % rel)
        sys.exit(3)
    full = os.path.join(os.fsencode(root), rel)
    try:
        info = os.lstat(full)
    except FileNotFoundError:
        return rel + b"\tdeleted\t-"
    if stat.S_ISLNK(info.st_mode):
        content = os.readlink(full)
    else:
        with open(full, "rb") as handle:
            content = handle.read()
    return rel + b"\t" + oct(info.st_mode).encode() + b"\t" + hashlib.sha256(content).hexdigest().encode()
for rel in others:
    digest.update(b"untracked\0" + entry(rel) + b"\n")
lines = sorted(set(entry(rel) for rel in others + changed))
with open(snapshot, "wb") as out:
    out.write(b"\n".join(lines) + b"\n")
sys.stdout.write(digest.hexdigest() + "\n")
# end of tree-hash.py
