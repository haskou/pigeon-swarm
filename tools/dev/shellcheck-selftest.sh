#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test of the shellcheck stage (tools/dev/shellcheck.sh, card PS-070).
# Run inside the ./dev image, where the pinned shellcheck is:
#   ./dev bash tools/dev/shellcheck-selftest.sh      (exit 0 = every check holds)
#
# It plants scripts in a throwaway tree and asserts that the stage accepts the
# clean ones and rejects the bad ones: an unquoted variable in a *.sh file, in an
# extensionless script found by its shebang, in `dev`, and in a directory that is
# only excluded by name. Then it runs the same assertions against planted-bug
# copies of the stage (one that always passes, one that sees *.sh names only) and
# requires each of them to be rejected, so an assertion that cannot fail cannot
# pass.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/shellcheck.sh
source "$here/shellcheck.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }
# ok <description> <command...>: the command must succeed.
ok() { local what=$1; shift; "$@" >"$work/out" 2>&1 || { fail "$what: expected success"; cat "$work/out" >&2; }; }
# refused <description> <command...>: the command must fail and say why.
refused() {
    local what=$1; shift
    if "$@" >"$work/out" 2>"$work/why"; then
        fail "$what: expected a refusal"
    elif [[ ! -s $work/why && ! -s $work/out ]]; then
        fail "$what: refused without a message"
    fi
}

# shellcheck disable=SC2016 # planted script text, the $ must stay literal
clean_script='#!/usr/bin/env bash
set -euo pipefail
printf "%s\n" "${1:-}"
'
# shellcheck disable=SC2016 # planted script text, the $ must stay literal
bad_script='#!/usr/bin/env bash
rm -rf $1
'

# Builds a tree at $1 with one clean script in each scanned place.
make_clean_tree() {
    local root=$1
    mkdir -p "$root/e2e/harness" "$root/tools/dev"
    printf '%s' "$clean_script" >"$root/e2e/harness/run.sh"
    printf '%s' "$clean_script" >"$root/tools/dev/tool.sh"
    printf '%s' "$clean_script" >"$root/dev"
}

# assertions <runner>: the runner takes a root directory and returns 0 or not.
assertions() {
    local run=$1 root

    root=$work/clean; make_clean_tree "$root"
    ok "clean tree" "$run" "$root"

    root=$work/bad-sh; make_clean_tree "$root"
    printf '%s' "$bad_script" >"$root/tools/dev/bad.sh"
    refused "unquoted variable in tools/*.sh" "$run" "$root"

    root=$work/bad-e2e; make_clean_tree "$root"
    printf '%s' "$bad_script" >"$root/e2e/harness/bad.sh"
    refused "unquoted variable in e2e/*.sh" "$run" "$root"

    root=$work/bad-shebang; make_clean_tree "$root"
    printf '%s' "$bad_script" >"$root/tools/dev/bad-no-extension"
    refused "bad script without extension, found by its shebang" "$run" "$root"

    root=$work/bad-dev; make_clean_tree "$root"
    printf '%s' "$bad_script" >"$root/dev"
    refused "unquoted variable in ./dev" "$run" "$root"

    root=$work/bad-nested; make_clean_tree "$root"
    mkdir -p "$root/tools/newthing/fixtures"
    printf '%s' "$bad_script" >"$root/tools/newthing/fixtures/bad.sh"
    refused "bad script in a fixtures directory that is not on the list" "$run" "$root"

    root=$work/excluded; make_clean_tree "$root"
    mkdir -p "$root/tools/flows/fixtures/x" "$root/tools/studio" "$root/e2e/artifacts/run1" "$root/tools/dev/node_modules/m"
    printf '%s' "$bad_script" >"$root/tools/flows/fixtures/x/bad.sh"
    printf '%s' "$bad_script" >"$root/tools/studio/bad.sh"
    printf '%s' "$bad_script" >"$root/e2e/artifacts/run1/bad.sh"
    printf '%s' "$bad_script" >"$root/tools/dev/node_modules/m/bad.sh"
    ok "bad scripts in the listed exclusions are not scanned" "$run" "$root"

    root=$work/empty; mkdir -p "$root/tools" "$root/e2e"
    refused "no script at all" "$run" "$root"

    root=$work/notscripts; mkdir -p "$root/tools/dev"
    printf '#!/usr/bin/env python3\nprint(1)\n' >"$root/tools/dev/tool.py"
    # shellcheck disable=SC2016 # planted file text, the $ must stay literal
    printf 'plain data $1\n' >"$root/tools/dev/data.txt"
    refused "only files that are not shell scripts" "$run" "$root"

    root=$work/filewide; make_clean_tree "$root"
    # shellcheck disable=SC2016 # planted script text, the $ must stay literal
    printf '#!/usr/bin/env bash\n# shellcheck disable=SC2086\nrm -rf $1\n' >"$root/tools/dev/wide.sh"
    refused "disable before the first command silences the file" "$run" "$root"

    root=$work/narrow; make_clean_tree "$root"
    # shellcheck disable=SC2016 # planted script text, the $ must stay literal
    printf '#!/usr/bin/env bash\nset -eu\n# shellcheck disable=SC2086 # split on purpose\nrm -rf $1\n' >"$root/tools/dev/narrow.sh"
    ok "a disable above one command is accepted" "$run" "$root"

    root=$work/narrow-leaks; make_clean_tree "$root"
    # shellcheck disable=SC2016 # planted script text, the $ must stay literal
    printf '#!/usr/bin/env bash\nset -eu\n# shellcheck disable=SC2086 # split on purpose\nrm -rf $1\nrm -rf $2\n' >"$root/tools/dev/leaky.sh"
    refused "a disable above one command does not cover the next one" "$run" "$root"

    root=$work/sourced; make_clean_tree "$root"
    # shellcheck disable=SC2016 # planted script text, the $ must stay literal
    printf '# shellcheck shell=sh\nlib_fn() { rm -rf $1; }\n' >"$root/tools/dev/lib.sh"
    refused "bad sourced library without shebang" "$run" "$root"
}

# declined <description> <command...>: the command must return non-zero; no message
# is expected (a detection is a yes/no answer).
declined() { local what=$1; shift; if "$@"; then fail "$what: expected no"; fi; }

# --- shebang and name detection ---------------------------------------------------
detect() { printf '%s' "$2" >"$work/detect-file$1"; shellcheck_is_shell_script "$work/detect-file$1"; }
ok "env bash shebang" detect "" '#!/usr/bin/env bash'
ok "sh shebang" detect "" '#!/bin/sh'
ok "bash shebang with a flag" detect "" '#!/bin/bash -eu'
ok "a .sh name needs no shebang" detect ".sh" 'echo hi'
declined "python shebang" detect "" '#!/usr/bin/env python3'
declined "no shebang, no name" detect "" 'echo hi'
declined "empty file" detect "" ''

# --- the stage against the real function and against planted-bug copies ---------------
assertions shellcheck_run
if ((failures > 0)); then echo "selftest: the real stage fails its own assertions" >&2; exit 1; fi

mutant_always_ok() { return 0; }
mutant_names_only() {
    # A collector that trusts file names and ignores shebangs.
    shellcheck_is_shell_script() { case $1 in *.sh | *.bash) return 0 ;; esac; return 1; }
    shellcheck_run "$1"
}
mutant_no_exclusions() {
    # The planted exclusions would be scanned: this must NOT make the real
    # assertions pass, because the "excluded" case then fails.
    SHELLCHECK_EXCLUDED_PATHS=() SHELLCHECK_EXCLUDED_NAMES=() shellcheck_run "$1"
}
mutant_no_refusal() {
    shellcheck_refuse_file_wide_disables() { return 0; }
    shellcheck_run "$1"
}
for mutant in mutant_always_ok mutant_names_only mutant_no_exclusions mutant_no_refusal; do
    before=$failures
    # Each mutant runs in a subshell so its redefinitions do not leak.
    mutant_in_subshell() ( "$mutant" "$1" )
    assertions mutant_in_subshell 2>"$work/mutant.err" || true
    detected=no
    if ((failures > before)); then detected=yes; fi
    failures=$before   # the planted bug is meant to fail the assertions
    if [[ $detected == no ]]; then
        fail "planted bug '$mutant' was not detected"
    fi
done

if ((failures > 0)); then
    echo "shellcheck selftest: $failures failure(s)" >&2
    exit 1
fi
echo "shellcheck selftest: PASS"
