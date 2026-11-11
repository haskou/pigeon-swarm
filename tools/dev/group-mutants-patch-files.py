# SPDX-License-Identifier: AGPL-3.0-only
"""The patch check of the in-place group mutant runner (tools/dev/group-mutants-patches.sh).

    python3 -I group-mutants-patch-files.py <worktree> <patch file>

Prints one path per line for a patch git itself parses, or refuses with exit 4 and a reason on
stderr: an empty patch, a binary hunk, a create, a delete, a rename, a mode change, a path outside
the tree, a path that is neither tracked nor an untracked file, an untracked path that is a symlink
or not a regular file, or a path in the forbidden set (`dev`, `justfile`, tools/dev/, .config/,
any .git* component: those are mutated through their own self-test copies).

An untracked path is accepted when `git ls-files --others --exclude-per-directory=.gitignore`
lists it (the list the tree hash D6 uses, so a file hidden only by .git/info/exclude is in it and
an ignored file is not) and it is a regular file, not a symlink: the mutants of a new file of the
group tree are generated against it. The tree hash covers the file's path, mode and content, so
the revert is checked byte for byte like any other.
"""
import os, re, subprocess, sys
root, patch = sys.argv[1], sys.argv[2]
env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
           GIT_OPTIONAL_LOCKS="0", LC_ALL="C")
def git(*args):
    done = subprocess.run(["git", "-C", root] + list(args), env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return done.returncode, done.stdout, done.stderr
def refuse(why):
    sys.stderr.write(why + "\n")
    sys.exit(4)
code, summary, err = git("apply", "--summary", patch)
if code != 0:
    refuse("git apply --summary: " + err.decode("utf-8", "replace").strip())
if summary.strip():
    refuse("the patch creates, deletes, renames or changes the mode of a file: " + summary.decode("utf-8", "replace").strip())
code, numstat, err = git("apply", "--numstat", "-z", patch)
if code != 0:
    refuse("git apply --numstat: " + err.decode("utf-8", "replace").strip())
paths = []
for item in numstat.split(b"\0"):
    if not item:
        continue
    match = re.match(rb"^(\d+|-)\t(\d+|-)\t(.*)$", item, re.S)
    if not match:
        refuse("unreadable numstat record %r" % item)
    if match.group(1) == b"-" or match.group(2) == b"-":
        refuse("the patch is binary")
    if not match.group(3):
        refuse("the patch renames a file")
    paths.append(match.group(3))
if not paths:
    refuse("the patch changes no file")
tracked = set(p for p in git("ls-files", "-z")[1].split(b"\0") if p)
untracked = set(p for p in git("ls-files", "-z", "--others", "--exclude-per-directory=.gitignore")[1].split(b"\0") if p)
for path in paths:
    if b"\n" in path or b"\t" in path:
        refuse("a path holds a tab or newline: %r" % path)
    text = path.decode("utf-8", "replace")
    parts = text.split("/")
    if text.startswith("/") or any(part in ("", ".", "..") for part in parts):
        refuse("path outside the tree: " + text)
    if path not in tracked:
        if path not in untracked:
            refuse("path is neither a tracked file nor an untracked file that .gitignore leaves visible: " + text)
        if os.path.islink(os.path.join(root, text)) or not os.path.isfile(os.path.join(root, text)):
            refuse("an untracked path that is not a regular file: " + text)
    if text in ("dev", "justfile") or text.startswith("tools/dev/") or text.startswith(".config/") \
            or any(part.startswith(".git") for part in parts):
        refuse("forbidden path (gate or tool file): " + text)
    print(text)
# end of group-mutants-patch-files.py
