#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: git, cargo and cargo-mutants do all the work; no standard tool maps the changed files of a diff to the
# packages that own them, joins the passes of one package, or demands a reason and a card above each cargo-mutants exclusion. These few functions only
# join those commands, each small enough for the docker-free self-test tools/dev/mutants-scope-selftest.sh (a planted bug per rule). Sourced by the recipes
# `mutants-scopes`, `mutants-diff`, `mutants` and `group-run` of the justfile (docs/dev.md, "Group-run mutants").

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

# ms_scope_packages <members file>: reads NUL separated changed `.rs` paths on stdin and prints, sorted, each package of the members file (`<package> <dir>` lines) that owns at least one of them: the scope of a
# gate run is "every changed .rs file of a workspace crate, grouped by package", except the desktop client (`apps/client`), out of scope by decision (its ordinary tests cover it; `exclude_re` cannot do it,
# cargo-mutants ignores it for its field-deletion mutants). A path counts for the package whose directory is a whole leading component run (`crates/store/` is not `crates/store-extra/`).
ms_scope_packages() {
    local members=$1 path name dir; local -A hit=()
    while IFS= read -r -d '' path; do
        while read -r name dir; do
            if [[ $path == "$dir"/* && $dir != apps/client ]]; then hit[$name]=1; fi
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

# ms_parts <package> <number of mutants>: prints in how many parts a scope with no daemon pass runs: one per 200 mutants, at most 3 (docs/dev.md, "Parts of a long scope"). Never split: the
# packages whose tests share a fixed name outside a private temp directory, because a test of one part could then fail on a live mutant of another: the Argon2 lock files of pigeon-cli, pigeon-crypto
# and pigeon-crypto-primitives, the ports 31000 to 31009 of pigeon-node. Status 1 when the count is no number.
ms_parts() {
    [[ $2 =~ ^[0-9]+$ ]] || { echo "mutants-scope: '$2' is no number of mutants" >&2; return 1; }
    local parts=$((($2 + 199) / 200))
    case $1 in pigeon-cli | pigeon-crypto | pigeon-crypto-primitives | pigeon-node) parts=1 ;; esac
    echo "$((parts > 3 ? 3 : parts < 1 ? 1 : parts))"
}

# ms_join <list file> <mutants.out folder>...: the verdict of one package over its passes. A daemon card runs the default and the daemon pass on the same diff
# (docs/dev.md, "Group-run mutants"); a mutant is red only when no pass killed it by the kill rule of tools/dev/mutants-evidence.py (imported, never copied). A mutant
# that every pass found unviable is no row. Prints one line per red mutant, `<name>: <pass>=<what it did>; ...`, the pass being the folder name above `mutants.out`; the folders `default.<k>of<n>`
# (the parts of a split scope) are one pass, `default`.
# Status 0 no red row, 1 at least one, 2 when nothing can be trusted: an unreadable folder, no mutant at all, a first pass whose mutants are not exactly the names of the list
# file (`/target/mut/<package>.list`), each as often as there: a lost, a doubled or a foreign mutant, up to 5 printed (a pass that lost rows would read as one that killed them) or a later pass that lists other mutants than the first (the daemon pass tests the survivors of the
# first, so it holds fewer rows). Python is the only way to read `outcomes.json` (no jq in the image).
# With `MS_SURVIVORS=1` and one folder it prints the survivors instead, one mutant name per line: the red rows over that pass alone and every caught row whose log has no `Compiling` line (the kill rule
# of tools/dev/mutants-evidence.py); the daemon pass of a gate run tests exactly these (`just mutants <package> daemon survivors`).
ms_join() {
    local here
    [[ $# -ge 2 ]] || { echo "mutants-scope: ms_join needs a list file and at least one mutants.out folder" >&2; return 2; }
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
    python3 -I -B - "$here/mutants-evidence.py" "$@" <<'PY'
import collections
import importlib.util
import os
import re
import sys

spec = importlib.util.spec_from_file_location("mutants_evidence", sys.argv[1])
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


NAMES_ONLY = os.environ.get("MS_SURVIVORS") == "1"


def pass_rows(outs):
    """{(mutant name, n-th time the name occurs): (killed, unviable, what it did)} of one pass: one mutants.out folder, or one per part."""
    rows, seen = {}, {}
    for outcomes, texts in map(evidence.outcome_logs, outs):
        for item in outcomes:
            scenario = item.get("scenario")
            if not isinstance(scenario, dict) or "Mutant" not in scenario:
                continue
            name = scenario["Mutant"]["name"]
            seen[name] = seen.get(name, 0) + 1
            summary = item["summary"]
            text = texts.get(item.get("log_path"), "")
            reason = evidence.not_a_kill(summary, text)
            killed = reason is None and (evidence.COMPILING_MARK in text or not NAMES_ONLY)
            rows[(name, seen[name])] = (killed, summary == "Unviable", reason)
    return rows


try:
    expected = collections.Counter(line.rstrip("\n") for line in open(sys.argv[2], encoding="utf-8") if line.strip())
    folders = {}
    for out in sys.argv[3:]:
        label = os.path.basename(os.path.dirname(os.path.abspath(out)))
        folders.setdefault(re.sub(r"^default\.\d+of\d+$", "default", label), []).append(out)
    passes = [(label, pass_rows(outs)) for label, outs in folders.items()]
    if not passes[0][1]:
        raise ValueError("no mutant outcome in " + sys.argv[3])
    names = collections.Counter(name for name, _n in passes[0][1])
    if names != expected:
        wrong = ["lost: " + name for name in expected - names] + ["doubled or foreign: " + name for name in names - expected]
        raise ValueError("%d names of the %s pass are not those of the list file: %s" % (len(wrong), passes[0][0], "; ".join(wrong[:5])))
    first = set(passes[0][1])
    for label, rows in passes[1:]:
        if not set(rows) <= first:
            raise ValueError("the %s pass lists other mutants than the %s pass" % (label, passes[0][0]))
except (OSError, KeyError, ValueError, TypeError, AttributeError) as error:
    print("mutants-scope: cannot join the passes: %r" % (error,), file=sys.stderr)
    sys.exit(2)

red = 0
for key in sorted(first):
    held = [(label, rows[key]) for label, rows in passes if key in rows]
    if any(row[0] for _label, row in held) or all(row[1] for _label, row in held):
        continue
    red += 1
    print(key[0] if NAMES_ONLY else "%s: %s" % (key[0], "; ".join("%s=%s" % (label, row[2]) for label, row in held)))
sys.exit(1 if red else 0)
PY
}

# ms_signal_deaths <mutants.out folder>: prints the log of every Unviable mutant whose build a signal ended (rustc, its linker or cargo killed, as by the out-of-memory killer) or crashed rustc
# (`internal compiler error`, `thread 'rustc' panicked`, `unstable fingerprint`, `query stack during panic`): cargo turns either into its own exit 101, so cargo-mutants reads it as a mutant that does not
# compile and `ms_join` drops it as no row. The signal text is cargo's `(signal: 9, SIGKILL: kill)` or `(signal: 25)`, rustc's `failed: signal: 9`, the C driver's `terminated with signal 9` and `signal terminated program`,
# and nextest's `command ... exited` with no `with code`. Only the sections after `*** mutation diff:` of a cargo-mutants 27.1.0 log are searched (the diff and the name quote source text); a log with no diff
# section is searched whole. Status 0 none, 1 at least one (run again), 2 unreadable.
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
SIGNAL_DEATH = re.compile(r"\(signal: \d+[,)]|failed: signal: \d+|terminated with signal \d+|signal terminated program|` exited$|internal compiler error|thread 'rustc' panicked|unstable fingerprint|query stack during panic", re.M)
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

# ms_oom_kills <memory.events file>: prints the `oom_kill` counter of that cgroup file (the container's, for the recipe `mutants`). Status 1, nothing printed,
# when the file cannot be read or holds no counter: a pass that cannot be watched for the OOM killer has no verdict.
ms_oom_kills() {
    local count
    count=$(sed -n 's/^oom_kill \([0-9][0-9]*\)$/\1/p' "$1") || true
    [[ $count =~ ^[0-9]+$ ]] || { echo "mutants-scope: no oom_kill counter in $1" >&2; return 1; }
    printf '%s\n' "$count"
}

# ms_diff_skips <diff file>: prints the number of added lines of a package diff that name `mutants::skip` (Rust also reads `mutants :: skip`), the attribute that takes a function out of
# the mutant list. A package whose changed code lists 0 mutants is dropped from the run only when this is 0 (a diff that skips every changed function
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

# ms_node_filter <file>: the nextest filterset of the node-driving tests, read from tools/dev/mutants-node-tests.txt (the one place it is written): the tests that
# start the prebuilt `pigeon-node` binary. When a scope removes the prebuilt node (`pn_decide` says REMOVE) the baseline, the mutant run and the scope check exclude
# them (`not (<set>)`): against an unmutated node a killer of a mutated test-side library would "fail" on the version skew and count as a false kill. Comment and
# blank lines are dropped, the others joined with one space. Status 1, nothing printed, for a missing file, no expression, or a command substitution or backtick (the
# set goes to nextest as text, never through a shell). A test missing from the set fails the baseline of a removed-node scope; an extra one only removes killers: both red.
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

# ms_any_of [<term>...]: prints the nextest terms sorted, unique, joined with ` | `; nothing (status 0) without one.
ms_any_of() {
    [[ $# -gt 0 ]] || return 0
    printf '%s\n' "$@" | LC_ALL=C sort -u | paste -sd'|' | sed 's/|/ | /g'
}

# ms_mutated_modules <diff file> <package dir>: prints the nextest filterset of the test modules of the files that the diff changes: for each changed `.rs` file under
# `<package dir>/src/` that is not a crate root (`lib.rs`, `main.rs`), `test(/^a::b::/)` for `a/b.rs` and `a/b/mod.rs`, sorted, unique, joined with ` | `; nothing (status 0)
# when no such file changed (its unit tests start first, `ms_node_priority`). Status 1, nothing printed, when the diff is not a file, the directory is not a plain relative path, or a changed file under `src/`
# is not a module path of plain names (the filterset is written into a TOML literal string and a nextest expression, so no other character reaches them).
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
    ms_any_of "${terms[@]}"
}

# ms_changed_tests <diff file> <package dir>: prints the nextest filterset of the integration tests that the diff adds or changes, joined with ` | `, nothing when there are
# none: `binary(=x)` for `tests/x.rs`, `binary(=b) & test(/^a::/)` for `tests/b/a.rs` and `tests/b/a/mod.rs` when `tests/b/main.rs` exists. Why: the killer of a mutant is
# often a test that the same diff changes. No term for a `main.rs`, a file of a folder without one or a name that is not plain; a file it leaves out only keeps the normal order.
ms_changed_tests() {
    local dir=$2 paths path rel bin module terms=()
    paths=$(sed -n 's/^+++ b\///p' "$1") || return 1
    while IFS= read -r path; do
        rel=${path#"$dir"/tests/} rel=${rel%.rs}
        [[ $path == "$dir"/tests/*.rs && $rel =~ ^[A-Za-z0-9_]+(/[A-Za-z0-9_]+)*$ ]] || continue
        bin=${rel%%/*} module=${rel#*/} module=${module%/mod}
        if [[ $rel != */* ]]; then terms+=("binary(=$bin)")
        elif [[ $module != main && -f $dir/tests/$bin/main.rs ]]; then terms+=("binary(=$bin) & test(/^${module//\//::}::/)"); fi
    done <<<"$paths"
    ms_any_of "${terms[@]}"
}

# ms_node_priority <file> <package> [<modules> [<tests>]]: prints the nextest overrides (`--tool-config-file`) that order a mutant pass; nextest 0.9.149 applies the first match,
# priority -100 to 100, higher first, other keys from `.config/nextest.toml`. In order: the node-driving tests of <file> (`ms_node_filter`) at -100; when `.config/nextest.toml` is in the
# working directory (the recipe runs at the repository root) the tests of its `argon2-heavy` and `nested-cargo` overrides at -50, also those of a changed module; of <package>, the tests directly
# in <modules> (`ms_mutated_modules`) or in their `tests` module at 100, the others below <modules> at 95 and <tests> (`ms_changed_tests`) at 90 (why: docs/dev.md, "Order of the tests of a
# mutant pass"). Only order, no test excluded. Status 1, nothing printed: a quote in the set or a filter, no heavy filter, a package that is not a plain name, bad <modules>.
ms_node_priority() {
    local expression direct heavy='' row rows package=${2:-} modules=${3:-} tests=${4:-} term='test\(/\^[A-Za-z0-9_]+(::[A-Za-z0-9_]+)*::/\)'
    expression=$(ms_node_filter "$1") || return 1
    [[ $expression != *"'"* ]] || { echo "mutants-scope: $1 holds a single quote: the filterset is written as a TOML literal string" >&2; return 1; }
    [[ $package =~ ^[A-Za-z0-9_-]+$ ]] || { echo "mutants-scope: the package '$package' is not a plain package name" >&2; return 1; }
    [[ -z $modules || $modules =~ ^$term(\ \|\ $term)*$ ]] || { echo "mutants-scope: the modules '$modules' are not a list of test(/^a::b::/) terms" >&2; return 1; }
    [[ $tests != *"'"* ]] || { echo "mutants-scope: the changed tests hold a single quote: $tests" >&2; return 1; }
    direct=${modules//'::/)'/'::(tests::)?[^:]+$/)'}
    if [[ -e .config/nextest.toml ]]; then
        heavy=$(python3 -I -B -c 'import sys, tomllib; o = tomllib.load(open(sys.argv[1], "rb"))["profile"]["default"]["overrides"]
print(" | ".join("(" + " ".join(x["filter"].split()) + ")" for x in o if x.get("test-group") in ("argon2-heavy", "nested-cargo")))' .config/nextest.toml) || return 1
        [[ -n $heavy && $heavy != *"'"* ]] || { echo "mutants-scope: .config/nextest.toml has no heavy-test filter or one holds a single quote" >&2; return 1; }
    fi
    rows=("-100 $expression")
    [[ -z $heavy ]] || rows+=("-50 $heavy")
    [[ -z $modules ]] || rows+=("100 package(=$package) & ($direct)" "95 package(=$package) & ($modules)")
    [[ -z $tests ]] || rows+=("90 package(=$package) & ($tests)")
    for row in "${rows[@]}"; do printf "[[profile.default.overrides]]\nfilter = '%s'\npriority = %s\n" "${row#* }" "${row%% *}"; done
}
