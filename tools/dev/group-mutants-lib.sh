#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: its functions. Sourced by tools/dev/group-mutants.sh (the
# runner) and by tools/dev/group-mutants-selftest.sh (the docker-free self-test). Bash 3.2 safe:
# the runner starts on the macOS host.
#
# Why it exists: the producer's group run proves a security card's tests by applying hand
# patches (and, later, generated mutants) to the group worktree itself and running each patch's
# named killer tests on the group's own target volume. Doing that in place is only evidence when
# nothing can go wrong silently, so every check lives here, not in a per-group script:
#   - the tree is hashed before the first patch and after every revert (a mismatch stops the run);
#   - each patch is checked with git before it is applied and may only edit tracked files or
#     untracked regular files that .gitignore leaves visible (a new file of the group tree);
#   - every named killer test must be listed by `cargo nextest list` and the unmutated tree must
#     pass the killer command (a filter that selects the wrong test proves nothing);
#   - a mutant is KILLED only by a FAIL line of every named killer test, never by a bare exit
#     code (a timeout and a compile error share the code of a failure);
#   - every patched package must show a `Compiling` line after the patch and after the revert;
#   - mutants run with DEV_SCCACHE=0 and CARGO_INCREMENTAL=0 (nothing may reach the shared
#     compiler cache, and incremental session directories fill the Docker disk);
#   - no mutant runs after a red card tier, and `ci-crate-review` runs last so its clean purges
#     every mutant artifact.
# The order is fixed here; the manifest chooses only what to run.
#
# Parameters bound by the runner (literals in tools/dev/group-mutants.sh, never read from the
# environment) and by the self-test (fakes): GM_DEV (the ./dev command, run from the worktree),
# GM_DOCKER (the docker command, used for the volume checks only), GM_TOUCH (touch).
# Exit codes: 0 green, 1 red verdict or red review, 2 usage or bad manifest, 80-93 named refusals.

GM_EX_WORKTREE=80
GM_EX_VOLUME=81
GM_EX_INDEX=82
GM_EX_DISK_REFUSED=83
GM_EX_TIER_RED=84
GM_EX_PATCH_REFUSED=85
GM_EX_KILLER_UNLISTED=86
GM_EX_BASELINE_RED=87
GM_EX_ENV_PREFLIGHT=88
GM_EX_DISK_STOP=89
GM_EX_TREE_MISMATCH=90
GM_EX_PATCH_NO_OP=91
GM_EX_INTERRUPTED=92
GM_EX_REVERT_NOT_REBUILT=93

# docs/dev.md, "Disk guard": the floor a group run may not lower, and the extra room it keeps.
GM_DEFAULT_MIN_FREE_GB=10
GM_STOP_EXTRA_GB=5

# State of the run (globals: the traps need them).
GM_WORKTREE=''
GM_VOLUME=''
GM_OUTDIR=''
GM_RUN_DIR=''
GM_REPORT=''
GM_WORK=''
GM_GITDIR=''
GM_SELF_DIR=''
GM_H0=''
GM_APPLIED=0
GM_REVERT_BAD=0
GM_APPLIED_PATCH=''
GM_APPLIED_FILES=''
GM_MARKER_NAME=group-mutants-in-flight
GM_LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

# The run's own messages go to the original stdout and stderr (fd 3 and 4, set in gm_main): a trap
# handler runs inside the redirections of the command it interrupted, so plain stdout would land
# in that command's log.
gm_say() { printf 'group-mutants: %s\n' "$*" >&4; }

# gm_report <text>: one line to the report file (when open) and to stdout, at once.
gm_report() {
  if [ -n "$GM_REPORT" ]; then printf '%s\n' "$*" >>"$GM_REPORT"; fi
  printf '%s\n' "$*" >&3
}

# gm_die <exit code> <NAME> <message>: a named refusal. The EXIT trap does the cleanup.
gm_die() {
  _gm_code=$1
  _gm_name=$2
  shift 2
  gm_say "$_gm_name: $*"
  gm_report "refused $_gm_name: $*"
  exit "$_gm_code"
}

# --- host tools -----------------------------------------------------------------------------

# gm_git <args>: git on the worktree with a pinned configuration (no user, system or repository
# helper config that could change what a diff or a hash means) and no index refresh write.
gm_git() {
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_OPTIONAL_LOCKS=0 LC_ALL=C \
    git -C "$GM_WORKTREE" "$@"
}

# The one place that runs ./dev. `plain` is the card tier, the lists and the baselines: the
# shared compiler cache on. `mutant` runs a mutated tree: cache off, no incremental sessions.
# DEV_VOL_TARGET is always the group volume. stdin is closed: nothing here is interactive.
gm_dev_plain() {
  DEV_VOL_TARGET=$GM_VOLUME DEV_SCCACHE=1 DEV_DOCKER_ARGS='' "$GM_DEV" "$@" </dev/null
}
gm_dev_mutant() {
  DEV_VOL_TARGET=$GM_VOLUME DEV_SCCACHE=0 DEV_DOCKER_ARGS='-e CARGO_INCREMENTAL=0' "$GM_DEV" "$@" </dev/null
}

# gm_py <script> <args...>: python3 in isolated mode. The scripts below are the only Python.
gm_py() {
  _gm_script=$1
  shift
  python3 -I -c "$_gm_script" "$@"
}

# gm_sha256_file <file>: full sha256 of a file (the same on macOS and Linux).
gm_sha256_file() {
  gm_py 'import hashlib,sys
sys.stdout.write(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest()+"\n")' "$1"
}

# --- manifest ---------------------------------------------------------------------------------

# Prints the validated plan (tab separated; `-` stands for an empty field) or refuses with exit 2.
# Records: worktree, volume, outdir, crates, extra, mutant. Any other record, key or character is
# refused. A word is made of [A-Za-z0-9_./:=@+,%-]; filters may also hold ( ) & | ! ~ ^ $ and
# `*` (one word, no space: nextest reads `binary(a)&test(/b|c/)`); the argv of an `extra` stage
# is never run through a shell.
# shellcheck disable=SC2016 # the Python text holds $ and backquotes on purpose
GM_PY_MANIFEST='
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
'

# --- tree identity (D6) -----------------------------------------------------------------------

# Prints H (full sha256) and writes a snapshot of every changed or untracked path to <snapshot>.
# H covers the HEAD sha, `git diff --binary HEAD` (pinned flags) and, per untracked file read with
# --exclude-per-directory=.gitignore (not --exclude-standard: .git/info/exclude would hide a
# file), its path, mode and content hash, in byte order. A changed byte anywhere changes H.
# shellcheck disable=SC2016
GM_PY_TREE_HASH='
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
'

# gm_tree_hash <snapshot file>: prints H. A failure prints nothing and returns non-zero.
gm_tree_hash() {
  gm_py "$GM_PY_TREE_HASH" "$GM_WORKTREE" "$1"
}

# --- patches ----------------------------------------------------------------------------------

# Prints one path per line for a patch git itself parses, or refuses with exit 4 and a reason on
# stderr: an empty patch, a binary hunk, a create, a delete, a rename, a mode change, a path outside
# the tree, a path that is neither tracked nor an untracked file, an untracked path that is a symlink
# or not a regular file, or a path in the forbidden set (`dev`, `justfile`, tools/dev/, .config/,
# any .git* component: those are mutated through their own self-test copies).
#
# An untracked path is accepted when `git ls-files --others --exclude-per-directory=.gitignore`
# lists it (the list the tree hash D6 uses, so a file hidden only by .git/info/exclude is in it and
# an ignored file is not) and it is a regular file, not a symlink: the mutants of a new file of the
# group tree are generated against it. The tree hash covers the file's path, mode and content, so
# the revert is checked byte for byte like any other.
# shellcheck disable=SC2016
GM_PY_PATCH_FILES='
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
'

# Prints the package name of the nearest Cargo.toml with a [package] table at or above <path>
# (a path relative to the tree), empty when there is none; exit 3 on a manifest that does not parse.
# shellcheck disable=SC2016
GM_PY_PACKAGE_OF='
import os, sys, tomllib
root, rel = sys.argv[1], sys.argv[2]
here = os.path.dirname(rel)
while True:
    manifest = os.path.join(root, here, "Cargo.toml")
    if os.path.isfile(manifest):
        with open(manifest, "rb") as handle:
            try:
                data = tomllib.load(handle)
            except tomllib.TOMLDecodeError as error:
                sys.stderr.write("%s: %s\n" % (manifest, error))
                sys.exit(3)
        package = data.get("package")
        if isinstance(package, dict):
            name = package.get("name")
            if not isinstance(name, str):
                sys.stderr.write("%s: [package].name is not a string\n" % manifest)
                sys.exit(3)
            print(name)
            sys.exit(0)
    if not here:
        break
    here = os.path.dirname(here)
'

# gm_required_packages <newline separated paths>: prints, one per line, the packages whose
# `Compiling` line a build of the patched tree must show (the nearest [package] of every patched
# file, whatever its extension); `*` means "any Compiling line" (Cargo.lock, no package above).
gm_required_packages() {
  _gm_req=''
  while IFS= read -r _gm_path; do
    [ -n "$_gm_path" ] || continue
    case "$_gm_path" in
      Cargo.lock) _gm_req="$_gm_req*
" ;;
      *)
        # Every other patched file too: a .proto, an include_str! input or a build script input
        # changes the build of its package, and a rebuild cargo misses is a stale fingerprint.
        _gm_name=$(gm_py "$GM_PY_PACKAGE_OF" "$GM_WORKTREE" "$_gm_path") || return 1
        if [ -n "$_gm_name" ]; then _gm_req="$_gm_req$_gm_name
"; else _gm_req="$_gm_req*
"; fi
        ;;
    esac
  done <<EOF
$1
EOF
  printf '%s' "$_gm_req" | sort -u
}

# gm_check_compiling <log> <required packages>: 0 when the log shows every `Compiling <pkg> v`
# line (or, for `*`, any Compiling line). Reads only the log of its own step.
gm_check_compiling() {
  _gm_log=$1
  while IFS= read -r _gm_pkg; do
    [ -n "$_gm_pkg" ] || continue
    if [ "$_gm_pkg" = '*' ]; then
      grep -qE '^ *Compiling ' "$_gm_log" || return 1
    else
      grep -qE "^ *Compiling $_gm_pkg v" "$_gm_log" || return 1
    fi
  done <<EOF
$2
EOF
  return 0
}

# gm_touch_files <newline separated paths>: touch each patched file so cargo sees a newer mtime
# than its last build (a quick apply or revert can leave a stale fingerprint).
gm_touch_files() {
  while IFS= read -r _gm_path; do
    [ -n "$_gm_path" ] || continue
    "$GM_TOUCH" "$GM_WORKTREE/$_gm_path" || return 1
  done <<EOF
$1
EOF
}

# gm_apply: apply GM_APPLIED_PATCH and touch its files. Sets GM_APPLIED first so a signal in
# between still reverts.
gm_apply() {
  GM_APPLIED=1
  gm_git apply -- "$GM_APPLIED_PATCH" || { GM_APPLIED=0; return 1; }
  gm_touch_files "$GM_APPLIED_FILES"
}

# gm_revert: revert GM_APPLIED_PATCH and touch its files; clears the flag when git succeeded.
gm_revert() {
  [ "$GM_APPLIED" = 1 ] || return 0
  gm_git apply -R -- "$GM_APPLIED_PATCH" || return 1
  GM_APPLIED=0
  gm_touch_files "$GM_APPLIED_FILES"
}

# --- verdicts ---------------------------------------------------------------------------------

# gm_summary_status_lines <log> <status word>: the lines after the `Summary [` line that start
# with `<word> [` (nextest repeats the failing tests under the summary).
gm_summary_status_lines() {
  awk -v word="$2" '
    /^ *Summary \[/ { seen = 1; next }
    seen && $1 == word && substr($2, 1, 1) == "[" { print }
  ' "$1"
}

# gm_line_names <lines> <binary-id> <test>: 0 when one line ends with " <binary-id> <test>"
# (fixed text, no pattern built from a test name).
gm_line_names() {
  printf '%s\n' "$1" | awk -v want=" $2 $3" '
    { n = length($0); w = length(want); if (n >= w && substr($0, n - w + 1) == want) found = 1 }
    END { exit found ? 0 : 1 }
  '
}

# gm_classify_nextest <log> <rc> <kind> <killers: "binary<US>test" words>: prints
# KILLED, SURVIVED, TIMEOUT or ERROR and, for KILLED, the FAIL names on the next lines.
# KILLED: rc 100 and every named killer on a FAIL line (kind generated: at least one FAIL line).
# SURVIVED: rc 0. TIMEOUT: a killer, or for generated any test, timed out and none failed.
# Anything else is ERROR: a compile error (101), rc 100 with a named killer that did not fail,
# a signal, a docker or disk refusal.
gm_classify_nextest() {
  _gm_log=$1
  _gm_rc=$2
  _gm_kind=$3
  _gm_killers=$4
  case "$_gm_rc" in
    0) echo SURVIVED; return 0 ;;
    100) ;;
    *) echo ERROR; return 0 ;;
  esac
  _gm_fails=$(gm_summary_status_lines "$_gm_log" FAIL)
  _gm_timeouts=$(gm_summary_status_lines "$_gm_log" TIMEOUT)
  if [ "$_gm_kind" = generated ]; then
    if [ -n "$_gm_fails" ]; then echo KILLED; printf '%s\n' "$_gm_fails"; return 0; fi
    if [ -n "$_gm_timeouts" ]; then echo TIMEOUT; else echo ERROR; fi
    return 0
  fi
  _gm_ok=1
  _gm_timed_out=0
  _gm_names=''
  for _gm_word in $_gm_killers; do
    _gm_binary=${_gm_word%%$'\x1f'*}
    _gm_test=${_gm_word#*$'\x1f'}
    if gm_line_names "$_gm_fails" "$_gm_binary" "$_gm_test"; then
      _gm_names="$_gm_names$_gm_binary $_gm_test
"
    else
      _gm_ok=0
      if gm_line_names "$_gm_timeouts" "$_gm_binary" "$_gm_test"; then _gm_timed_out=1; fi
    fi
  done
  if [ "$_gm_ok" = 1 ]; then echo KILLED; printf '%s' "$_gm_names"; return 0; fi
  if [ "$_gm_timed_out" = 1 ]; then echo TIMEOUT; return 0; fi
  # A named killer that is neither failing nor timed out passed, or died of a signal or a leak,
  # while the run failed for another reason: no kill and no clean survive.
  echo ERROR
}

# gm_classify_just <log> <rc> <expect rc> <expect line>: KILLED when the recipe failed the way
# the mutant must make it fail (the exit code and a fixed line of its output), SURVIVED at rc 0,
# ERROR otherwise (a failure of another kind, or the right code without its line).
gm_classify_just() {
  if [ "$2" = 0 ]; then echo SURVIVED; return 0; fi
  if [ "$2" = "$3" ] && grep -qF -- "$4" "$1"; then echo KILLED; else echo ERROR; fi
}

# --- the run ----------------------------------------------------------------------------------

# Parallel arrays of the plan: one entry per mutant.
gm_load_plan() {
  GM_EXTRA_NAMES=()
  GM_EXTRA_ARGV=()
  GM_M_ID=()
  GM_M_CARD=()
  GM_M_PATCH=()
  GM_M_KIND=()
  GM_M_REPEAT=()
  GM_M_SELECT=()
  GM_M_FILTER=()
  GM_M_KILLERS=()
  GM_M_RECIPE=()
  GM_M_EXPECT_RC=()
  GM_M_EXPECT_LINE=()
  GM_M_FILES=()
  GM_M_REQUIRED=()
  GM_CRATES=''
  while IFS=$'\t' read -r _gm_a _gm_b _gm_c _gm_d _gm_e _gm_f _gm_g _gm_h _gm_i _gm_j _gm_k _gm_l; do
    case "$_gm_a" in
      worktree) GM_WORKTREE=$_gm_b ;;
      volume) GM_VOLUME=$_gm_b ;;
      outdir) GM_OUTDIR=$_gm_b ;;
      crates) GM_CRATES=$_gm_b ;;
      extra) GM_EXTRA_NAMES+=("$_gm_b"); GM_EXTRA_ARGV+=("$_gm_c") ;;
      mutant)
        GM_M_ID+=("$_gm_b"); GM_M_CARD+=("$_gm_c"); GM_M_PATCH+=("$_gm_d"); GM_M_KIND+=("$_gm_e")
        GM_M_REPEAT+=("$_gm_f"); GM_M_SELECT+=("$_gm_g"); GM_M_FILTER+=("$_gm_h")
        GM_M_KILLERS+=("$_gm_i"); GM_M_RECIPE+=("$_gm_j"); GM_M_EXPECT_RC+=("$_gm_k")
        GM_M_EXPECT_LINE+=("$_gm_l")
        ;;
      *) gm_say "internal: unknown plan record $_gm_a"; return 1 ;;
    esac
  done <"$GM_WORK/plan"
}

# gm_stage <name> <command...>: one card-tier stage into its own log; a red stage is remembered.
GM_TIER_RED=0
gm_stage() {
  _gm_name=$1
  shift
  gm_dev_plain "$@" >"$GM_RUN_DIR/tier-$_gm_name.log" 2>&1
  _gm_rc=$?
  if [ "$_gm_rc" -ne 0 ]; then GM_TIER_RED=1; fi
  gm_report "stage $_gm_name rc=$_gm_rc"
}

# --- preflight --------------------------------------------------------------------------------

# gm_volume_idle: no running container mounts the group volume (another build on it would test a
# mutant, or be tested by one). Checked in the preflight and again before every patch.
gm_volume_idle() {
  _gm_users=$("$GM_DOCKER" ps -q --filter "volume=$GM_VOLUME") || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "docker ps failed"
  [ -z "$_gm_users" ] || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "a running container mounts $GM_VOLUME"
}

gm_preflight() {
  _gm_top=$(git rev-parse --show-toplevel 2>/dev/null) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "the current directory is not in a git tree"
  _gm_top=$(cd "$_gm_top" && pwd -P)
  _gm_want=$(cd "$GM_WORKTREE" 2>/dev/null && pwd -P) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "the manifest worktree does not exist"
  [ "$_gm_top" = "$_gm_want" ] || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "the current directory is in $_gm_top, the manifest names $_gm_want"
  [ "$(pwd -P)" = "$_gm_top" ] || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "run from the root of the worktree ($_gm_top), where ./dev is"
  GM_WORKTREE=$_gm_want
  GM_GITDIR=$(gm_git rev-parse --absolute-git-dir) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "no git directory"
  _gm_common=$(gm_git rev-parse --path-format=absolute --git-common-dir) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "no common git directory"
  if [ "$(cd "$GM_GITDIR" && pwd -P)" = "$(cd "$_gm_common" && pwd -P)" ]; then
    gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "$GM_WORKTREE is the main tree, not a card worktree"
  fi
  _gm_branch=$(gm_git symbolic-ref --short HEAD 2>/dev/null) || _gm_branch=''
  case "$_gm_branch" in
    card/PS-[0-9]*) ;;
    *) gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "branch '$_gm_branch' is not card/PS-<number>" ;;
  esac
  case "${_gm_branch#card/PS-}" in
    *[!0-9]*) gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "branch '$_gm_branch' is not card/PS-<number>" ;;
  esac
  _gm_out=$(cd "$GM_OUTDIR" 2>/dev/null && pwd -P) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "outdir $GM_OUTDIR does not exist"
  case "$_gm_out/" in
    "$GM_WORKTREE"/*) gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "outdir is inside the worktree" ;;
  esac
  GM_OUTDIR=$_gm_out
  # The volume: never the shared warm one, an existing one, and not in use by a running container.
  [ "$GM_VOLUME" != pigeon-target ] || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "the shared volume pigeon-target is never a group volume"
  "$GM_DOCKER" volume inspect "$GM_VOLUME" >/dev/null 2>"$GM_WORK/volume.err" || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "volume $GM_VOLUME does not exist, or docker does not answer"
  gm_volume_idle
  # The index: a flag that hides a modified file from git (assume-unchanged, skip-worktree) also
  # hides it from the tree hash.
  gm_git ls-files -v -z >"$GM_WORK/index-tags" || gm_die "$GM_EX_INDEX" INDEX-REFUSED "git ls-files -v failed"
  tr '\0' '\n' <"$GM_WORK/index-tags" >"$GM_WORK/index-tags.txt"
  if grep -qv '^H ' "$GM_WORK/index-tags.txt"; then
    gm_die "$GM_EX_INDEX" INDEX-REFUSED "an index entry is not a plain cached file (assume-unchanged, skip-worktree or unmerged)"
  fi
  # The disk guard: the floor is never lowered; only a value at or above the default is accepted.
  GM_MIN_FREE_GB=${DEV_MIN_FREE_GB-$GM_DEFAULT_MIN_FREE_GB}
  case "$GM_MIN_FREE_GB" in
    '' | *[!0-9]*) gm_die "$GM_EX_DISK_REFUSED" DISK-REFUSED "DEV_MIN_FREE_GB='$GM_MIN_FREE_GB' is not a whole number" ;;
  esac
  if [ "$GM_MIN_FREE_GB" -lt "$GM_DEFAULT_MIN_FREE_GB" ]; then
    gm_die "$GM_EX_DISK_REFUSED" DISK-REFUSED "DEV_MIN_FREE_GB=$GM_MIN_FREE_GB is below the default $GM_DEFAULT_MIN_FREE_GB (never lowered)"
  fi
  export DEV_MIN_FREE_GB=$GM_MIN_FREE_GB
}

# gm_marker_check: a marker left by an interrupted or mismatched run means the group volume may
# hold mutant artifacts: clean it before anything is built.
gm_marker_check() {
  if [ -e "$GM_GITDIR/$GM_MARKER_NAME" ]; then
    gm_report "stale-state: in-flight marker found ($(tr '\n' ' ' <"$GM_GITDIR/$GM_MARKER_NAME")); cleaning $GM_VOLUME"
    gm_dev_plain cargo clean >"$GM_RUN_DIR/stale-clean.log" 2>&1 || gm_die "$GM_EX_TIER_RED" TIER-RED "cargo clean of the stale volume failed"
    rm -f "$GM_GITDIR/$GM_MARKER_NAME"
  fi
}

# --- before the first patch -------------------------------------------------------------------

# gm_nextest_argv <selection> <filter> <run|list>: sets GM_ARGV for the dev call. The run form sets
# PIGEON_NODE_BIN as `ci-crate` does (the prebuilt node under the target directory) through a fixed
# `sh -c` text; the selection and filter are arguments, never part of that text.
GM_ARGV=()
gm_nextest_argv() {
  GM_ARGV=()
  # shellcheck disable=SC2206 # the selection is validated words without spaces or globs
  _gm_sel=($2)
  if [ "$1" = list ]; then
    GM_ARGV=(cargo nextest list "${_gm_sel[@]}" --locked -E "$3")
  else
    # shellcheck disable=SC2016 # the text is for the container shell, which expands it
    GM_ARGV=(sh -c 'export PIGEON_NODE_BIN="${CARGO_TARGET_DIR:-target}/prebuilt/pigeon-node"; exec "$@"' sh \
      cargo nextest run "${_gm_sel[@]}" --locked --no-fail-fast --no-tests=fail -E "$3")
  fi
}

# gm_check_patches: git must accept every patch, and it may only edit tracked non-gate files.
gm_check_patches() {
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    _gm_patch=${GM_M_PATCH[$_gm_i]}
    _gm_id=${GM_M_ID[$_gm_i]}
    [ -f "$_gm_patch" ] || gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: $_gm_patch is not a file"
    case "$(cd "$(dirname "$_gm_patch")" && pwd -P)/" in
      "$GM_WORKTREE"/*) gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: the patch lies inside the worktree" ;;
    esac
    _gm_files=$(gm_py "$GM_PY_PATCH_FILES" "$GM_WORKTREE" "$_gm_patch" 2>"$GM_WORK/patch.err") ||
      gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: $(tr '\n' ' ' <"$GM_WORK/patch.err")"
    gm_git apply --check -- "$_gm_patch" 2>"$GM_WORK/patch.err" ||
      gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: git apply --check: $(tr '\n' ' ' <"$GM_WORK/patch.err")"
    _gm_req=$(gm_required_packages "$_gm_files") ||
      gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: a Cargo.toml above a patched file does not parse"
    GM_M_FILES[_gm_i]=$_gm_files
    GM_M_REQUIRED[_gm_i]=$_gm_req
    _gm_i=$((_gm_i + 1))
  done
}

# gm_check_killers: every named killer is listed by nextest with the patch's filter.
gm_check_killers() {
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    _gm_id=${GM_M_ID[$_gm_i]}
    if [ "${GM_M_KIND[$_gm_i]}" != just ]; then
      gm_nextest_argv list "${GM_M_SELECT[$_gm_i]}" "${GM_M_FILTER[$_gm_i]}"
      gm_dev_plain "${GM_ARGV[@]}" >"$GM_RUN_DIR/list-$_gm_id.out" 2>"$GM_RUN_DIR/list-$_gm_id.err" ||
        gm_die "$GM_EX_KILLER_UNLISTED" KILLER-UNLISTED "$_gm_id: cargo nextest list failed (see list-$_gm_id.err)"
      if [ "${GM_M_KIND[$_gm_i]}" = generated ]; then
        [ -s "$GM_RUN_DIR/list-$_gm_id.out" ] ||
          gm_die "$GM_EX_KILLER_UNLISTED" KILLER-UNLISTED "$_gm_id: the filter lists no test"
        gm_report "listed $_gm_id: $(grep -c . "$GM_RUN_DIR/list-$_gm_id.out") tests"
        while IFS= read -r _gm_line; do gm_report "  $_gm_line"; done <"$GM_RUN_DIR/list-$_gm_id.out"
      else
        for _gm_word in ${GM_M_KILLERS[$_gm_i]}; do
          _gm_binary=${_gm_word%%$'\x1f'*}
          _gm_test=${_gm_word#*$'\x1f'}
          grep -qxF -- "$_gm_binary $_gm_test" "$GM_RUN_DIR/list-$_gm_id.out" ||
            gm_die "$GM_EX_KILLER_UNLISTED" KILLER-UNLISTED "$_gm_id: killer '$_gm_binary $_gm_test' is not listed by the filter"
        done
        gm_report "listed $_gm_id: every named killer"
      fi
    fi
    _gm_i=$((_gm_i + 1))
  done
}

# gm_baseline: the unmutated tree must pass each killer command (the card tier does not run the
# dependents' tests, so this is not repeated work). Equal commands run once.
gm_baseline() {
  _gm_node_built=0
  : >"$GM_WORK/baselines-done"
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    _gm_id=${GM_M_ID[$_gm_i]}
    _gm_key="${GM_M_KIND[$_gm_i]}|${GM_M_SELECT[$_gm_i]}|${GM_M_FILTER[$_gm_i]}|${GM_M_RECIPE[$_gm_i]}|${GM_M_EXPECT_LINE[$_gm_i]}"
    # One key per line, matched as a whole line: an expect-line may hold spaces, so a space-joined
    # list would let the key `...|licenses` match inside `...|licenses FAILED`.
    if grep -qxF -- "$_gm_key" "$GM_WORK/baselines-done"; then
      _gm_i=$((_gm_i + 1))
      continue
    fi
    printf '%s\n' "$_gm_key" >>"$GM_WORK/baselines-done"
    if [ "${GM_M_KIND[$_gm_i]}" = just ]; then
      gm_dev_plain just "${GM_M_RECIPE[$_gm_i]}" >"$GM_RUN_DIR/baseline-$_gm_id.log" 2>&1
      _gm_rc=$?
      if [ "$_gm_rc" -ne 0 ] || grep -qF -- "${GM_M_EXPECT_LINE[$_gm_i]}" "$GM_RUN_DIR/baseline-$_gm_id.log"; then
        gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "$_gm_id: just ${GM_M_RECIPE[$_gm_i]} on the unmutated tree: rc=$_gm_rc or the expected failure line is present"
      fi
    else
      if [ "$_gm_node_built" = 0 ]; then
        gm_dev_plain just node-prebuild >"$GM_RUN_DIR/baseline-node-prebuild.log" 2>&1 ||
          gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "just node-prebuild failed on the unmutated tree"
        _gm_node_built=1
      fi
      gm_nextest_argv run "${GM_M_SELECT[$_gm_i]}" "${GM_M_FILTER[$_gm_i]}"
      gm_dev_plain "${GM_ARGV[@]}" >"$GM_RUN_DIR/baseline-$_gm_id.log" 2>&1 ||
        gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "$_gm_id: the killer command is red on the unmutated tree (baseline-$_gm_id.log)"
    fi
    gm_report "baseline $_gm_id: green"
    _gm_i=$((_gm_i + 1))
  done
}

# gm_env_preflight: the first mutant container must see CARGO_INCREMENTAL=0 and no compiler cache
# wrapper. Prints variable names only. Fails closed.
gm_env_preflight() {
  # shellcheck disable=SC2016 # the text is for the container shell, which expands it
  gm_dev_mutant sh -c 'test "${CARGO_INCREMENTAL-}" = 0 || { echo "CARGO_INCREMENTAL is not 0"; exit 1; }
names=$(env | cut -d= -f1 | grep -E "^(RUSTC_WRAPPER|CARGO_BUILD_RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|SCCACHE_)")
if [ -n "$names" ]; then echo "a compiler wrapper variable is set"; exit 1; fi' \
    >"$GM_RUN_DIR/env-preflight.log" 2>&1 ||
    gm_die "$GM_EX_ENV_PREFLIGHT" ENV-PREFLIGHT "a mutant container does not run with CARGO_INCREMENTAL=0 and no compiler wrapper (env-preflight.log)"
}

# --- one mutant -------------------------------------------------------------------------------

# gm_disk_check: the volume is still idle, and the free space on its disk stays at the guard floor
# plus 5 GiB.
gm_disk_check() {
  gm_volume_idle
  _gm_df=$(gm_dev_plain df -Pk /target 2>"$GM_WORK/df.err") ||
    gm_die "$GM_EX_DISK_STOP" DISK-STOP "could not read the free disk space of $GM_VOLUME"
  _gm_need=$((GM_MIN_FREE_GB + GM_STOP_EXTRA_GB))
  _gm_free=$(printf '%s\n' "$_gm_df" | disk_guard_free_kib 2>>"$GM_WORK/df.err") ||
    gm_die "$GM_EX_DISK_STOP" DISK-STOP "unreadable df output"
  GM_LAST_FREE_KIB=$_gm_free
  printf '%s\n' "$_gm_df" | disk_guard_evaluate "$_gm_need" "$GM_VOLUME" 2>"$GM_WORK/df.err" ||
    gm_die "$GM_EX_DISK_STOP" DISK-STOP "free disk ${_gm_free} KiB is below $_gm_need GiB (DEV_MIN_FREE_GB $GM_MIN_FREE_GB + $GM_STOP_EXTRA_GB); the run stops before the next patch"
}

# gm_verify_tree <where>: the tree must hash to H0, else the run stops red (marker stays).
gm_verify_tree() {
  _gm_now=$(gm_tree_hash "$GM_WORK/snap-now") ||
    gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "$1: the tree could not be hashed"
  [ "$_gm_now" = "$GM_H0" ] ||
    gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "$1: tree hash $_gm_now != $GM_H0"
}

# gm_run_killer <index> <attempt>: runs the killer command in a mutant container into its own
# log (in this shell: a signal must reach the runner, not a subshell) and sets GM_RK_VERDICT and
# GM_RK_FAILS.
gm_run_killer() {
  _gm_i=$1
  _gm_log=$GM_RUN_DIR/${GM_M_ID[$_gm_i]}/run$2.log
  if [ "${GM_M_KIND[$_gm_i]}" = just ]; then
    gm_dev_mutant just "${GM_M_RECIPE[$_gm_i]}" >"$_gm_log" 2>&1
    _gm_rc=$?
    GM_RK_OUT=$(gm_classify_just "$_gm_log" "$_gm_rc" "${GM_M_EXPECT_RC[$_gm_i]}" "${GM_M_EXPECT_LINE[$_gm_i]}")
  else
    gm_nextest_argv run "${GM_M_SELECT[$_gm_i]}" "${GM_M_FILTER[$_gm_i]}"
    gm_dev_mutant "${GM_ARGV[@]}" >"$_gm_log" 2>&1
    _gm_rc=$?
    GM_RK_OUT=$(gm_classify_nextest "$_gm_log" "$_gm_rc" "${GM_M_KIND[$_gm_i]}" "${GM_M_KILLERS[$_gm_i]}")
  fi
  GM_RK_VERDICT=$(printf '%s\n' "$GM_RK_OUT" | sed -n '1p')
  GM_RK_FAILS=$(printf '%s\n' "$GM_RK_OUT" | sed '1d')
}

# gm_compile_error <log>: the log of a step shows cargo's own compile failure. Only this makes a
# mutant UNVIABLE: any other failure (a disk refusal, a docker error) is an ERROR, which a
# generated mutant may not hide.
gm_compile_error() {
  grep -q '^error: could not compile' "$1"
}

# gm_build_check <index> <step name>: `cargo test --no-run` of the selection on the current tree
# into its own log; 0 = built and every patched package shows its Compiling line, 1 = cargo could
# not compile it (rc 101 and its own message), 2 = built without the Compiling evidence, 3 = any
# other failure.
gm_build_check() {
  _gm_i=$1
  _gm_dir=$GM_RUN_DIR/${GM_M_ID[$_gm_i]}
  # kind just runs a recipe that reads files (cargo deny): nothing is built, nothing can go stale.
  if [ "${GM_M_KIND[$_gm_i]}" = just ]; then return 0; fi
  # shellcheck disable=SC2206 # validated words without spaces or globs
  _gm_sel=(${GM_M_SELECT[$_gm_i]})
  gm_dev_mutant cargo test --no-run "${_gm_sel[@]}" --locked >"$_gm_dir/$2.log" 2>&1
  _gm_brc=$?
  if [ "$_gm_brc" -ne 0 ]; then
    if [ "$_gm_brc" = 101 ] && gm_compile_error "$_gm_dir/$2.log"; then return 1; fi
    return 3
  fi
  gm_check_compiling "$_gm_dir/$2.log" "${GM_M_REQUIRED[$_gm_i]}" || return 2
  return 0
}

# gm_one_mutant <index>: the eleven steps of the holder, section 3.3 item 5. Sets GM_VERDICT
# and GM_FAILS. A refusal inside exits the run with its named code.
gm_one_mutant() {
  _gm_i=$1
  _gm_id=${GM_M_ID[$_gm_i]}
  mkdir -p "$GM_RUN_DIR/$_gm_id"
  GM_VERDICT=ERROR
  GM_FAILS=''
  GM_REVERT_BAD=0
  gm_disk_check
  gm_verify_tree "before $_gm_id"
  cp "$GM_WORK/snap-now" "$GM_WORK/snap-before"
  GM_APPLIED_PATCH=${GM_M_PATCH[$_gm_i]}
  GM_APPLIED_FILES=${GM_M_FILES[$_gm_i]}
  printf 'h0 %s\nrun %s\nmutant %s\n' "$GM_H0" "$GM_RUN_DIR" "$_gm_id" >"$GM_GITDIR/$GM_MARKER_NAME"
  gm_apply || gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: git apply failed on the tree that just passed --check"
  _gm_after=$(gm_tree_hash "$GM_WORK/snap-after") || gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "$_gm_id: the patched tree could not be hashed"
  if [ "$_gm_after" = "$GM_H0" ]; then
    gm_revert
    gm_die "$GM_EX_PATCH_NO_OP" PATCH-NO-OP "$_gm_id: the patch leaves the tree unchanged"
  fi
  # Only the patch's files may differ from the snapshot taken before the apply.
  _gm_stray=$(gm_py 'import sys
def load(p):
    return dict((l.split("\t")[0], l) for l in open(p, "rb").read().decode("utf-8", "replace").split("\n") if l)
before, after = load(sys.argv[1]), load(sys.argv[2])
allowed = set(sys.argv[3].split("\n"))
for path in sorted(set(before) | set(after)):
    if before.get(path) != after.get(path) and path not in allowed:
        print(path)' "$GM_WORK/snap-before" "$GM_WORK/snap-after" "$GM_APPLIED_FILES") || _gm_stray='?'
  if [ -n "$_gm_stray" ]; then
    gm_revert
    gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "$_gm_id: the apply changed files outside the patch: $_gm_stray"
  fi
  gm_build_check "$_gm_i" build1
  _gm_built=$?
  # The prebuilt node of the mutated tree: a compile error in it is UNVIABLE, any other failure ERROR.
  if [ "$_gm_built" = 0 ] && [ "${GM_M_KIND[$_gm_i]}" != just ]; then
    if ! gm_dev_mutant just node-prebuild >"$GM_RUN_DIR/$_gm_id/prebuild1.log" 2>&1; then
      if gm_compile_error "$GM_RUN_DIR/$_gm_id/prebuild1.log"; then _gm_built=1; else _gm_built=3; fi
    fi
  fi
  if [ "$_gm_built" = 1 ]; then
    GM_VERDICT=UNVIABLE
  elif [ "$_gm_built" = 2 ]; then
    GM_VERDICT=NOT-REBUILT
  elif [ "$_gm_built" = 3 ]; then
    GM_VERDICT=ERROR
  else
    _gm_n=1
    _gm_worst=''
    while [ "$_gm_n" -le "${GM_M_REPEAT[$_gm_i]}" ]; do
      gm_run_killer "$_gm_i" "$_gm_n"
      GM_FAILS=$GM_RK_FAILS
      # A repeat run is a kill only when every run kills; the worst verdict wins.
      case "$GM_RK_VERDICT:$_gm_worst" in
        KILLED:*) ;;
        ERROR:*) _gm_worst=ERROR ;;
        TIMEOUT:ERROR) ;;
        TIMEOUT:*) _gm_worst=TIMEOUT ;;
        *:ERROR | *:TIMEOUT) ;;
        *) _gm_worst=$GM_RK_VERDICT ;;
      esac
      gm_report "  $_gm_id run $_gm_n/${GM_M_REPEAT[$_gm_i]}: $GM_RK_VERDICT"
      _gm_n=$((_gm_n + 1))
    done
    GM_VERDICT=${_gm_worst:-KILLED}
  fi
  gm_revert || gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "$_gm_id: git apply -R failed"
  if [ "${GM_M_KIND[$_gm_i]}" != just ]; then
    # Without both rebuilds the volume may still hold the mutant's artifacts: the run stops.
    if ! gm_dev_mutant just node-prebuild >"$GM_RUN_DIR/$_gm_id/prebuild2.log" 2>&1; then
      GM_VERDICT=NOT-REBUILT
      GM_REVERT_BAD=1
    fi
    if ! gm_build_check "$_gm_i" build2; then
      GM_VERDICT=NOT-REBUILT
      GM_REVERT_BAD=1
    fi
  fi
  gm_verify_tree "after the revert of $_gm_id"
}

# --- signals and exit -------------------------------------------------------------------------

gm_on_signal() {
  gm_say "$1: reverting the patch in flight"
  gm_revert || gm_say "git apply -R failed: the tree may still be patched"
  if [ -n "$GM_H0" ]; then
    _gm_now=$(gm_tree_hash "$GM_WORK/snap-int") || _gm_now='unhashable'
    [ "$_gm_now" = "$GM_H0" ] || gm_say "after the revert the tree hash is $_gm_now, not $GM_H0"
  fi
  gm_report "interrupted by $1"
  exit "$GM_EX_INTERRUPTED"
}

gm_on_exit() {
  _gm_status=$?
  trap - EXIT
  if [ "$GM_APPLIED" = 1 ]; then gm_revert || gm_say "git apply -R failed on exit: the tree may still be patched"; fi
  if [ -n "$GM_WORK" ] && [ -d "$GM_WORK" ]; then rm -rf "$GM_WORK"; fi
  if [ -n "$GM_SELF_DIR" ] && [ -d "$GM_SELF_DIR" ]; then rm -rf "$GM_SELF_DIR"; fi
  exit "$_gm_status"
}

# --- main -------------------------------------------------------------------------------------

# gm_main <manifest>: runs the whole group mutant run. GM_DEV, GM_DOCKER and GM_TOUCH must be
# bound by the caller; the current directory must be the card worktree.
gm_main() {
  exec 3>&1 4>&2
  if [ "$#" -ne 1 ]; then
    gm_say "usage: group-mutants.sh <manifest file>"
    exit 2
  fi
  if [ -z "${GM_DEV-}" ] || [ -z "${GM_DOCKER-}" ] || [ -z "${GM_TOUCH-}" ]; then
    gm_say "internal: GM_DEV, GM_DOCKER and GM_TOUCH are not bound"
    exit 2
  fi
  [ -f "$1" ] || { gm_say "manifest $1 is not a file"; exit 2; }
  _gm_manifest=$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")
  python3 -I -c 'import tomllib' 2>/dev/null || { gm_say "python3 with tomllib (3.11 or later) is required"; exit 2; }
  GM_WORK=$(mktemp -d "${TMPDIR:-/tmp}/group-mutants-work.XXXXXX") || exit 2
  trap gm_on_exit EXIT
  trap 'gm_on_signal INT' INT
  trap 'gm_on_signal TERM' TERM
  trap 'gm_on_signal HUP' HUP
  gm_py "$GM_PY_MANIFEST" "$_gm_manifest" >"$GM_WORK/plan" || exit 2
  gm_load_plan || exit 2
  # shellcheck source=tools/dev/disk-guard.sh
  . "$GM_LIB_DIR/disk-guard.sh"
  gm_preflight
  GM_RUN_DIR=$GM_OUTDIR/group-mutants-$(date -u +%Y%m%dT%H%M%SZ)-$$
  mkdir -p "$GM_RUN_DIR" || exit 2
  GM_REPORT=$GM_RUN_DIR/report.txt
  : >"$GM_REPORT"
  _gm_head=$(gm_git rev-parse HEAD)
  GM_H_START=$(gm_tree_hash "$GM_WORK/snap-start") || gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "the tree could not be hashed"
  gm_report "group-mutants report"
  gm_report "worktree $GM_WORKTREE"
  gm_report "head $_gm_head"
  gm_report "tree-hash-start $GM_H_START"
  gm_report "volume $GM_VOLUME"
  gm_report "manifest-sha256 $(gm_sha256_file "$_gm_manifest")"
  if [ -n "$GM_SELF_DIR" ]; then
    gm_report "runner-sha256 $(gm_sha256_file "$GM_SELF_DIR/group-mutants.sh") $(gm_sha256_file "$GM_SELF_DIR/group-mutants-lib.sh") $(gm_sha256_file "$GM_SELF_DIR/disk-guard.sh")"
  else
    gm_report "runner-sha256 $(gm_sha256_file "$GM_LIB_DIR/group-mutants-lib.sh") $(gm_sha256_file "$GM_LIB_DIR/disk-guard.sh") (library only)"
  fi
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    gm_report "patch ${GM_M_ID[$_gm_i]} $(gm_sha256_file "${GM_M_PATCH[$_gm_i]}")"
    _gm_i=$((_gm_i + 1))
  done
  gm_marker_check
  # The card tier, sccache on: any red stage stops before a mutant (no mutant after a red tier).
  gm_stage flows just flows
  gm_stage reuse just reuse
  # shellcheck disable=SC2086 # the crates are validated words
  gm_stage ci-crate just ci-crate $GM_CRATES
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_EXTRA_NAMES[@]}" ]; do
    # shellcheck disable=SC2086 # the words are validated, never a shell text
    gm_stage "extra-${GM_EXTRA_NAMES[$_gm_i]}" ${GM_EXTRA_ARGV[$_gm_i]}
    _gm_i=$((_gm_i + 1))
  done
  if [ "$GM_TIER_RED" = 1 ]; then
    gm_die "$GM_EX_TIER_RED" TIER-RED "the card tier is red: no mutant and no review (see tier-*.log)"
  fi
  gm_check_patches
  gm_check_killers
  gm_baseline
  gm_env_preflight
  GM_H0=$(gm_tree_hash "$GM_WORK/snap-h0") || gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "the tree could not be hashed"
  [ "$GM_H0" = "$GM_H_START" ] || gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "the card tier changed the tree: $GM_H_START != $GM_H0"
  gm_report "tree-hash-h0 $GM_H0"
  printf 'h0 %s\nrun %s\n' "$GM_H0" "$GM_RUN_DIR" >"$GM_GITDIR/$GM_MARKER_NAME"
  _gm_red=0
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    gm_one_mutant "$_gm_i"
    gm_report "mutant ${GM_M_ID[$_gm_i]} card ${GM_M_CARD[$_gm_i]} kind ${GM_M_KIND[$_gm_i]} $GM_VERDICT free-kib-before $GM_LAST_FREE_KIB revert-ok"
    if [ -n "$GM_FAILS" ]; then printf '%s\n' "$GM_FAILS" | sed 's/^/    /' | tee -a "$GM_REPORT" >&3; fi
    if [ "$GM_REVERT_BAD" = 1 ]; then
      gm_die "$GM_EX_REVERT_NOT_REBUILT" REVERT-NOT-REBUILT "${GM_M_ID[$_gm_i]}: after the revert the node or the build did not rebuild clean: the volume may hold the mutant (marker stays, no review)"
    fi
    case "$GM_VERDICT:${GM_M_KIND[$_gm_i]}" in
      KILLED:*) ;;
      UNVIABLE:generated) ;;
      *) _gm_red=1 ;;
    esac
    _gm_i=$((_gm_i + 1))
  done
  # The review runs last: its clean and sweep purge every mutant artifact from the volume.
  # shellcheck disable=SC2086
  gm_dev_plain just ci-crate-review $GM_CRATES >"$GM_RUN_DIR/tier-ci-crate-review.log" 2>&1
  _gm_rc=$?
  gm_report "stage ci-crate-review rc=$_gm_rc"
  if [ "$_gm_rc" -ne 0 ]; then
    gm_report "RED: ci-crate-review failed (the in-flight marker stays)"
    exit 1
  fi
  rm -f "$GM_GITDIR/$GM_MARKER_NAME"
  if [ "$_gm_red" = 1 ]; then
    gm_report "RED: a mutant is not KILLED (see the verdicts above)"
    exit 1
  fi
  gm_report "GREEN: every mutant KILLED, review green"
  exit 0
}
