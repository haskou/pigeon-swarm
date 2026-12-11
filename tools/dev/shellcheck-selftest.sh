#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
# Self-test of the `shellcheck-scan` recipe of the justfile (the scan of `just shellcheck`): runs it on a scratch git repository with a
# bad script planted in each place the scan must read or leave alone. Run in the ./dev image: ./dev bash tools/dev/shellcheck-selftest.sh
set -euo pipefail; export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
work=$(mktemp -d) && trap 'rm -rf "$work"' EXIT
cd "$work" && git init -q . && printf 'target/\n' >.gitignore; failures=0
# shellcheck disable=SC2016 # planted script text: the $ stays literal
bad=$'#!/usr/bin/env bash\nrm -rf $1\n'
plant() { mkdir -p "$(dirname "$1")" && printf '%s' "${2-$bad}" >"$1"; } # plant <path> [text]
# scan <green|red> <path> <what>: green when the scan passes; red when it fails and names <path>.
scan() {
    local want=$1 path=$2 what=$3 code=0
    just --justfile "$root/justfile" --working-directory "$work" shellcheck-scan >out 2>&1 || code=$?
    if [[ $want == green && $code -ne 0 ]] || [[ $want == red && ($code -eq 0 || -z $(grep -F "$path" out || true)) ]]; then
        echo "SELFTEST FAIL: $what (want $want, exit $code)" >&2 && cat out >&2 && failures=$((failures + 1))
    fi
}
plant tools/dev/ok.sh $'#!/usr/bin/env bash\nset -eu\n'
for dir in tools/flows/fixtures tools/guards/fixtures tools/kanban tools/studio e2e/artifacts e2e/.cache tools/dev/target; do plant "$dir/bad.sh"; done
git add -A
scan green - "a bad script under each excluded path, and in an ignored folder, is not scanned"
plant tools/new/tracked-bad.sh && git add tools/new/tracked-bad.sh
scan red tools/new/tracked-bad.sh "a bad script under a new tracked path is reported"
git rm -qf tools/new/tracked-bad.sh && plant tools/new/untracked-bad.sh
scan red tools/new/untracked-bad.sh "an untracked script that git does not ignore is reported"
rm tools/new/untracked-bad.sh && plant tools/new/env-bash-bad && plant tools/new/bin-sh-bad $'#!/bin/sh\nrm -rf $1\n'
scan red tools/new/env-bash-bad "an extensionless file with an env bash shebang is scanned"
scan red tools/new/bin-sh-bad "an extensionless file with a /bin/sh shebang is scanned"
rm tools/new/env-bash-bad tools/new/bin-sh-bad && plant tools/new/python-bad $'#!/usr/bin/env python3\nprint(1)\n#!/bin/sh\nrm -rf $1\n'
scan green - "a python file with a shell shebang on a later line is not scanned"
rm tools/new/python-bad && plant tools/new/wide-bad.sh $'#!/usr/bin/env bash\n# shellcheck disable=SC2086\nrm -rf $1\n'
scan red tools/new/wide-bad.sh "a file-wide disable is refused"
plant tools/new/wide-bad.sh $'#!/usr/bin/env bash\n# shellcheck shell=bash disable=SC2086\nrm -rf $1\n'
scan red tools/new/wide-bad.sh "a file-wide disable after another flag of the same directive is refused"
plant tools/new/wide-bad.sh $'#!/usr/bin/env bash\nset -eu\n# shellcheck disable=SC2086 # on purpose\nrm -rf $1\n'
scan green - "a disable directly above its command is accepted"
rm tools/dev/ok.sh tools/new/wide-bad.sh
scan red "no shell script found" "an empty list is refused (ok.sh stays in the index, so a deleted file is skipped too)"
plant tools/dev/ok.sh $'#!/usr/bin/env bash\nset -eu\n'
GIT_DIR="$work/missing" scan red "not a git repository" "a failing git call is refused"
((failures == 0)) || { echo "shellcheck selftest: $failures failure(s)" >&2; exit 1; }
echo "shellcheck selftest: PASS"
