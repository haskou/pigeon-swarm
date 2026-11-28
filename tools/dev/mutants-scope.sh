#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why this is own code (standard-tools rule): git, cargo and cargo-mutants do all the work (`git diff` reads the diff, `cargo tree` lists the
# workspace members, cargo-mutants mutates and runs the tests); no standard tool maps the changed files of a diff to
# the packages that own them, joins the passes of one package, or demands a reason and a card above each cargo-mutants
# exclusion. These few functions only join those commands, each one small and pure enough for the docker-free self-test
# tools/dev/mutants-scope-selftest.sh (a planted bug per rule). Sourced by the recipes `mutants-scopes`, `mutants-diff` and `mutants`
# and by `group-run` of the justfile (docs/dev.md, "Group-run mutants").

# ms_base: prints `branch.<branch>.pigeonBase` of the current branch, the one base of every diff of a card (never an argument: a later
# base would shrink the diff in silence). Status 2, with the cause on stderr, when it is absent, not 40 or 64 lowercase hex digits or
# not an ancestor of HEAD.
ms_base() {
    local branch base
    branch=$(git symbolic-ref --short HEAD) || { echo "mutants-scope: HEAD is detached" >&2; return 2; }
    base=$(git config --get "branch.$branch.pigeonBase") || { echo "mutants-scope: branch.$branch.pigeonBase is not set" >&2; return 2; }
    [[ $base =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || { echo "mutants-scope: branch.$branch.pigeonBase is not 40 or 64 lowercase hex digits" >&2; return 2; }
    git merge-base --is-ancestor "$base" HEAD || { echo "mutants-scope: the card base $base is not an ancestor of HEAD" >&2; return 2; }
    printf '%s\n' "$base"
}

# ms_changed_rs <base>: the `.rs` paths that differ from <base> in the working tree (tracked changes and deletions, and untracked files
# with `.gitignore` honoured; never `--exclude-standard`, so a new file named in `.git/info/exclude` is still listed), sorted, unique,
# NUL separated. A failing git command is a failure of the function, never a shorter list.
ms_changed_rs() {
    local base=$1 listing status=0
    listing=$(mktemp) || return 1
    export GIT_OPTIONAL_LOCKS=0
    { git diff --name-only -z --no-renames --no-ext-diff --ignore-submodules=none "$base" -- \
        && git ls-files -z --others --exclude-per-directory=.gitignore --; } >"$listing" || status=$?
    if [[ $status -eq 0 ]]; then
        { grep -zE '\.rs$' "$listing" || [[ $? -eq 1 ]]; } | LC_ALL=C sort -zu || status=$?
    fi
    rm -f "$listing"
    return "$status"
}

# ms_members <root>: reads `cargo tree --workspace --depth 0 --prefix none --format '{p}'` on stdin (`name vX.Y.Z (/root/dir)`) and prints
# `<package> <dir relative to root>` for each member. A line without a path under <root> is a failure.
ms_members() {
    local root=$1 name _version location
    while read -r name _version location; do
        [[ -n $name ]] || continue
        [[ $location =~ ^\((.*)\)$ ]] || { echo "mutants-scope: no path in the cargo tree line of $name" >&2; return 1; }
        location=${BASH_REMATCH[1]}
        [[ $location == "$root"/* ]] || { echo "mutants-scope: $name lies outside $root: $location" >&2; return 1; }
        printf '%s %s\n' "$name" "${location#"$root"/}"
    done
}

# ms_scope_packages <members file>: reads NUL separated changed `.rs` paths on stdin and prints, sorted, each package of the members file
# (`<package> <dir>` lines) that owns at least one of them: the scope of a group run is "every changed .rs file of a workspace crate,
# grouped by package". A path counts for the package whose directory is a whole leading component run (`crates/store/` is not
# `crates/store-extra/`).
ms_scope_packages() {
    local members=$1 path name dir; local -A hit=()
    while IFS= read -r -d '' path; do
        while read -r name dir; do
            if [[ $path == "$dir"/* ]]; then hit[$name]=1; fi
        done <"$members"
    done
    if [[ ${#hit[@]} -gt 0 ]]; then printf '%s\n' "${!hit[@]}" | LC_ALL=C sort; fi
}

# ms_package_dir <members file> <package>: the directory of one member; status 1 when the package is not a member.
ms_package_dir() {
    local members=$1 want=$2 name dir
    while read -r name dir; do
        if [[ $name == "$want" ]]; then printf '%s\n' "$dir"; return 0; fi
    done <"$members"
    echo "mutants-scope: $want is not a workspace member" >&2
    return 1
}

# ms_config_check <file>: the closed grammar of tools/dev/mutants.toml, exit 0 or 1 with every problem on stderr. One key, `exclude_re`, as
# `exclude_re = []` or as a multi-line array of single-quoted regexes in which every entry stands under a comment line
# `    # reason: <text> (card PS-<number>)`; nothing else (no other key, no blank line in the array, no tab or carriage return).
ms_config_check() {
    local file=$1 line number=0 state=top reason=0 entries=0 keys=0 problems=0
    problem() { echo "mutants-scope: $file line $number: $*" >&2; problems=$((problems + 1)); }
    [[ -f $file && -s $file ]] || { echo "mutants-scope: $file is missing or empty" >&2; return 1; }
    while IFS= read -r line || [[ -n $line ]]; do
        number=$((number + 1))
        if [[ $(LC_ALL=C; [[ $line =~ [^[:print:]] ]] && echo bad) == bad ]]; then problem "a character that is not printable ASCII (a tab or a carriage return)"; continue; fi
        if [[ $state == top ]]; then
            if [[ $line =~ ^(#.*)?$ ]]; then continue
            elif [[ $line == 'exclude_re = []' ]]; then keys=$((keys + 1))
            elif [[ $line == 'exclude_re = [' ]]; then keys=$((keys + 1)); state=array reason=0 entries=0
            else problem "not a row of the grammar (only the key exclude_re is allowed): $line"; fi
        else
            if [[ $line =~ ^\ \ \ \ #\ reason:\ .+\ \(card\ PS-[0-9]+\)$ ]]; then reason=1
            elif [[ $line =~ ^\ \ \ \ #\  ]]; then :
            elif [[ $line =~ ^\ \ \ \ \'[^\']+\',$ ]]; then
                [[ $reason -eq 1 ]] || problem "an exclude_re entry has no comment line '# reason: <why> (card PS-<number>)' above it: $line"
                reason=0 entries=$((entries + 1))
            elif [[ $line == ']' ]]; then
                [[ $entries -gt 0 ]] || problem "an empty array is written exclude_re = []"
                state=top
            else problem "not a row of the exclude_re array: $line"; fi
        fi
    done <"$file"
    [[ $state == top ]] || { number=$((number + 1)); problem "the exclude_re array is not closed"; }
    [[ $keys -eq 1 ]] || { number=0; problem "exclude_re must be set exactly once, found $keys"; }
    [[ $problems -eq 0 ]]
}

# ms_join <list file> <mutants.out folder>...: the verdict of one package over its passes. A daemon card runs the default pass and the daemon pass on the
# same diff (docs/dev.md, "Group-run mutants"); a mutant is red only when no pass killed it by the kill rule of tools/dev/mutants-evidence.py
# (imported here, never copied: the caught row has a `FAIL` line and its log no `TIMEOUT` line). A mutant that every pass found unviable is no
# row. Prints one line per red mutant, `<name>: <pass>=<what it did>; ...`, the pass being the name of the folder above `mutants.out`.
# Status 0 no red row, 1 at least one red row, 2 when nothing can be trusted: an unreadable folder, no mutant at all, a pass whose outcomes are
# not as many as the lines of the list file (`/target/mut/<package>.list`: a pass that lost rows would read as a pass that killed them), or passes
# that did not list the same mutants (the join would compare two different scopes). The python program is the only way to read `outcomes.json`
# (no jq in the image, bash cannot parse JSON).
ms_join() {
    local here
    [[ $# -ge 2 ]] || { echo "mutants-scope: ms_join needs a list file and at least one mutants.out folder" >&2; return 2; }
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
    python3 -I -B - "$here/mutants-evidence.py" "$@" <<'PY'
import importlib.util
import os
import sys

spec = importlib.util.spec_from_file_location("mutants_evidence", sys.argv[1])
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


def pass_rows(out):
    """{(mutant name, n-th time the name occurs): (killed, unviable, what it did)} of one mutants.out folder."""
    outcomes, texts = evidence.outcome_logs(out)
    rows, seen = {}, {}
    for item in outcomes:
        scenario = item.get("scenario")
        if not isinstance(scenario, dict) or "Mutant" not in scenario:
            continue
        name = scenario["Mutant"]["name"]
        seen[name] = seen.get(name, 0) + 1
        summary = item["summary"]
        text = texts.get(item.get("log_path"), "")
        has_fail = bool(evidence.FAIL_LINE.search(text))
        has_timeout = bool(evidence.TIMEOUT_LINE.search(text))
        killed = summary == evidence.CAUGHT and has_fail and not has_timeout
        if summary == evidence.CAUGHT and not has_fail:
            what = "caught with no FAIL line"
        elif summary == evidence.CAUGHT and has_timeout:
            what = "caught with a TIMEOUT line"
        else:
            what = summary
        rows[(name, seen[name])] = (killed, summary == "Unviable", what)
    return rows


try:
    expected = sum(1 for line in open(sys.argv[2], encoding="utf-8") if line.strip())
    folders = sys.argv[3:]
    passes = [(os.path.basename(os.path.dirname(os.path.abspath(out))), pass_rows(out)) for out in folders]
    if not passes[0][1]:
        raise ValueError("no mutant outcome in " + folders[0])
    for label, rows in passes:
        if len(rows) != expected:
            raise ValueError("the %s pass holds %d mutant outcomes, the list file %d" % (label, len(rows), expected))
    first = set(passes[0][1])
    for label, rows in passes[1:]:
        if set(rows) != first:
            raise ValueError("the %s pass lists other mutants than the %s pass" % (label, passes[0][0]))
except (OSError, KeyError, ValueError, TypeError, AttributeError) as error:
    print("mutants-scope: cannot join the passes: %r" % (error,), file=sys.stderr)
    sys.exit(2)

red = 0
for key in sorted(first):
    rows = [rows[key] for _label, rows in passes]
    if any(killed for killed, _unviable, _what in rows) or all(unviable for _killed, unviable, _what in rows):
        continue
    red += 1
    print("%s: %s" % (key[0], "; ".join("%s=%s" % (label, row[2]) for (label, _rows), row in zip(passes, rows))))
sys.exit(1 if red else 0)
PY
}

# ms_signal_deaths <mutants.out folder>: prints the log of every mutant that cargo-mutants lists as Unviable and whose build a signal ended (rustc, its linker or cargo killed, as
# by the out-of-memory killer). Cargo turns that death into its own exit 101, so cargo-mutants reads it as a mutant that does not compile and `ms_join` drops it as no row.
# The signal text is cargo's `(signal: 9, SIGKILL: kill)` or, for a signal it has no name for, `(signal: 25)`, rustc's `failed: signal: 9 (SIGKILL)` for its linker, the C
# driver's `ld terminated with signal 9` and `Killed signal terminated program cc1`, and nextest's `command ... exited` with no `with code` when the cargo it started was killed.
# A log of cargo-mutants 27.1.0 holds the sections `*** <mutant>`, `*** mutation diff:`, `*** <command>` and `*** result:`; only the sections after the diff are searched (the diff
# and the mutant name quote source text). A log with no diff section is searched whole. Status 0 none, 1 at least one (no verdict: run again), 2 when the folder cannot be read.
ms_signal_deaths() {
    local here
    [[ $# -eq 1 ]] || { echo "mutants-scope: ms_signal_deaths needs one mutants.out folder" >&2; return 2; }
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
    python3 -I -B - "$here/mutants-evidence.py" "$1" <<'PY'
import importlib.util
import re
import sys

spec = importlib.util.spec_from_file_location("mutants_evidence", sys.argv[1])
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)
SIGNAL_DEATH = re.compile(r"\(signal: \d+[,)]|failed: signal: \d+|terminated with signal \d+|signal terminated program|` exited$", re.M)
try:
    outcomes, texts = evidence.outcome_logs(sys.argv[2])
except (OSError, KeyError, ValueError, TypeError) as error:
    print("mutants-scope: cannot read the outcomes of %s: %r" % (sys.argv[2], error), file=sys.stderr)
    sys.exit(2)
dead = []
for item in outcomes:
    sections = texts.get(item.get("log_path"), "").split("\n*** ")
    diff_at = [n for n, section in enumerate(sections) if section.startswith("mutation diff:")]
    searched = "\n".join(sections[diff_at[0] + 1:]) if diff_at else "\n".join(sections)
    if item.get("summary") == "Unviable" and SIGNAL_DEATH.search(searched):
        dead.append(item["log_path"])
print("".join(path + "\n" for path in dead), end="")
sys.exit(1 if dead else 0)
PY
}

# ms_tmp_mount_check <dir>: status 0 only when <dir> is a mount point of a tmpfs, not a symlink, owned by root with mode 1777: the test mount of `./dev`. A folder that the
# recipe user makes in it is no stand-in: the data-directory test of pigeon-platform trusts only root or the node user as the owner of an ancestor of its temp directory,
# so such a folder is refused in any mode. Status 1 with the reason on stderr otherwise.
ms_tmp_mount_check() {
    local dir=${1:-} fstype owner_mode
    [[ -n $dir && ! -L $dir ]] || { echo "mutants-scope: '$dir' is empty or a symlink, not the test mount" >&2; return 1; }
    fstype=$(findmnt -n -o FSTYPE --mountpoint "$dir") || { echo "mutants-scope: $dir is not a mount point" >&2; return 1; }
    [[ $fstype == tmpfs ]] || { echo "mutants-scope: $dir is a $fstype mount, not a tmpfs" >&2; return 1; }
    owner_mode=$(stat -c '%u %a' -- "$dir") || { echo "mutants-scope: cannot stat $dir" >&2; return 1; }
    [[ $owner_mode == "0 1777" ]] || { echo "mutants-scope: $dir has owner and mode '$owner_mode', want root 1777 ('0 1777')" >&2; return 1; }
}

# ms_diff_skips <diff file>: prints the number of added lines of a package diff that name `mutants::skip` (Rust also reads `mutants :: skip`), the attribute that takes a function out of
# the mutant list. A package whose changed code lists 0 mutants is dropped from the run only when this is 0 (a card that skips every changed function
# would turn its scope into an empty one). Status 2 when the file cannot be read.
ms_diff_skips() {
    local file=$1 count status=0
    [[ -f $file ]] || { echo "mutants-scope: $file is not a diff file" >&2; return 2; }
    count=$(grep -cE '^\+.*mutants[[:space:]]*::[[:space:]]*skip' "$file") || status=$?
    [[ $status -le 1 ]] || { echo "mutants-scope: grep failed on $file" >&2; return 2; }
    printf '%s\n' "$count"
}

# ms_daemon_filter: the nextest filterset of the daemon tests, the one of `just secret-service` (tools/dev/secret-service/run.sh, its
# only live `SS_FILTER` assignment, read by `ss_live_filter`), with the cross-namespace module written out: a scope in daemon mode runs
# exactly the tests of that stage and no other ignored test (generators, timing runs).
ms_daemon_filter() {
    local here filter
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
    # shellcheck source=tools/dev/secret-service/count-check.sh
    source "$here/secret-service/count-check.sh" || return 1
    filter=$(ss_live_filter "$here/secret-service/run.sh") || return 1
    # shellcheck disable=SC2016 # the text `$(ss_cross_ns_module)` is data to replace, never expanded here
    filter=${filter//'$(ss_cross_ns_module)'/$(ss_cross_ns_module)}
    # shellcheck disable=SC2016 # a literal `$(` is what is looked for
    [[ -n $filter && $filter != *'$('* ]] || { echo "mutants-scope: the daemon filter still holds a command substitution: $filter" >&2; return 1; }
    printf '%s\n' "$filter"
}

# ms_node_filter <file>: the nextest filterset of the node-driving tests, read from tools/dev/mutants-node-tests.txt (the one place it is
# written): the tests that start the prebuilt `pigeon-node` binary. When a scope removes the prebuilt node (`pn_decide` says REMOVE) the
# baseline, the mutant run and the scope check exclude them (`not (<set>)`): against an unmutated node a killer of a mutated test-side
# library would "fail" on the version skew and count as a false kill. Comment lines (`#`) and blank lines are dropped, the other lines are
# joined with one space and printed as one line. Status 1, nothing printed, for a missing file, no expression, or a command substitution or
# backtick (the set goes to nextest as text, never through a shell). A node-driving test missing from the set fails the baseline of a
# removed-node scope (red); an extra test only removes killers (a missed row, red): both fail closed.
ms_node_filter() {
    local file=$1 line expression=""
    [[ -f $file ]] || { echo "mutants-scope: $file is not a file" >&2; return 1; }
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ ^[[:space:]]*(#.*)?$ ]] && continue
        expression+="${expression:+ }${line#"${line%%[![:space:]]*}"}"
    done <"$file"
    [[ -n $expression ]] || { echo "mutants-scope: $file holds no expression" >&2; return 1; }
    # shellcheck disable=SC2016 # a literal `$(` and a backtick are what is looked for
    [[ $expression != *'$('* && $expression != *'`'* ]] || { echo "mutants-scope: $file holds a command substitution" >&2; return 1; }
    printf '%s\n' "$expression"
}

# ms_mutated_modules <diff file> <package dir>: prints the nextest filterset of the test modules of the files that the diff of a mutant scope changes: for each
# changed `.rs` file under `<package dir>/src/` that is not a crate root (`lib.rs`, `main.rs`), `test(/^a::b::/)` for `a/b.rs` and for `a/b/mod.rs`, sorted,
# unique and joined with ` | `. Nothing is printed (status 0) when no such file changed. Why: the tests of the module of a mutated file are the ones that
# mean to kill its mutants (a unit test sits in `a::b::tests`), and they must start before the other tests of the package (`ms_node_priority`). Status 1,
# nothing printed, when the diff is not a file, the directory is not a plain relative path, or a changed file under `src/` is not a module path of plain
# names (the filterset is written into a TOML literal string and a nextest expression, so no other character reaches them).
ms_mutated_modules() {
    local diff=$1 dir=$2 paths path rel terms=()
    [[ -f $diff ]] || { echo "mutants-scope: $diff is not a diff file" >&2; return 1; }
    [[ $dir =~ ^[A-Za-z0-9._/-]+$ && $dir != /* && /$dir/ != */../* ]] || { echo "mutants-scope: unsafe package directory '$dir'" >&2; return 1; }
    paths=$(sed -n 's/^+++ b\///p' "$diff") || return 1
    while IFS= read -r path; do
        [[ $path == "$dir"/src/*.rs ]] || continue
        rel=${path#"$dir"/src/}
        rel=${rel%.rs}
        [[ $rel != lib && $rel != main ]] || continue
        rel=${rel%/mod}
        [[ $rel =~ ^[A-Za-z0-9_]+(/[A-Za-z0-9_]+)*$ ]] || { echo "mutants-scope: $path is not a module path of plain names" >&2; return 1; }
        terms+=("test(/^${rel//\//::}::/)")
    done <<<"$paths"
    [[ ${#terms[@]} -gt 0 ]] || return 0
    printf '%s\n' "${terms[@]}" | LC_ALL=C sort -u | paste -sd'|' | sed 's/|/ | /g'
}

# ms_node_priority <file> <package> [<modules>]: prints the nextest configuration that orders a mutant pass: overrides of the default profile, in this
# order. First the node-driving tests of <file> (`ms_node_filter`) with the lowest priority, so they run after every other test; then, when <modules> (the
# output of `ms_mutated_modules`) is not empty, the tests of those modules of the mutated <package> with the highest. The other tests of the pass are all
# tests of <package> (a pass runs the mutated package only) and keep the default priority 0, between the two. Nextest applies, per setting, the first override
# that matches a test, so a node-driving test of a module stays last, and a module test is ordered before the rest of the package. (nextest 0.9.149: `priority`
# runs from -100 to 100, a higher one starts first, an override that sets no other key leaves the groups and time bounds of `.config/nextest.toml` as they
# are.) The recipe `mutants` hands it to the mutant passes as a tool configuration file (`--tool-config-file`, lower than the repository's file, so a
# nested-cargo or Argon2 group still applies). Why: a mutant pass runs with `--fail-fast` over the tests of the package. A test that aborts in-process or
# hangs, and starts before the tests that mean to kill the mutant, ends the pass with a SIGABRT or a TIMEOUT line and no FAIL line, so no killer ever starts
# (the modules of the package that sort first); with the modules of the mutated files first and the node-driving tests last, a FAIL of the fast killer wins
# before they start. No test is excluded and none is skipped: the tests are only ordered, and the node set is the one file `ms_node_filter` reads (no second
# list). Status 1, nothing printed, when the set is refused or holds a single quote (the filterset is written as a TOML literal string), when <package> is
# not a plain package name, or when <modules> is not a list of `test(/^a::b::/)` terms of plain names.
ms_node_priority() {
    local expression package=${2:-} modules=${3:-} term='test\(/\^[A-Za-z0-9_]+(::[A-Za-z0-9_]+)*::/\)'
    expression=$(ms_node_filter "$1") || return 1
    [[ $expression != *"'"* ]] || { echo "mutants-scope: $1 holds a single quote: the filterset is written as a TOML literal string" >&2; return 1; }
    [[ $package =~ ^[A-Za-z0-9_-]+$ ]] || { echo "mutants-scope: the package '$package' is not a plain package name" >&2; return 1; }
    [[ -z $modules || $modules =~ ^$term(\ \|\ $term)*$ ]] || { echo "mutants-scope: the modules '$modules' are not a list of test(/^a::b::/) terms" >&2; return 1; }
    printf '%s\n' '[[profile.default.overrides]]' "filter = '$expression'" 'priority = -100'
    if [[ -n $modules ]]; then
        printf '%s\n' '[[profile.default.overrides]]' "filter = 'package(=$package) & ($modules)'" 'priority = 100'
    fi
}
