#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The nextest test threads of a scope of the group run, from the one table tools/dev/nextest-threads.conf (card PS-1436). The
# value is a standard nextest parameter (`--test-threads`, or the variable `NEXTEST_TEST_THREADS` for the nested runs of
# cargo-mutants); this script only decides which number. It reads no environment variable: an outside value cannot reach it.
# Docker-free self-test with a planted-bug control per rule: tools/dev/nextest-threads-selftest.sh.
#
# Use: nextest-threads.sh [--table <file>] check
#      nextest-threads.sh [--table <file>] <mode> [<package>,<package>...]
#   check                  validates the table and prints nothing
#   default                the lowest value of the named crates (a crate not in the table counts as `other`; no crate = `other`)
#   daemon                 the `daemon` row, whatever the crates
#   ignored | release-ignored   the `other` row: ignored and release tests were not probed at 16
# stdout is the number alone; every refusal goes to stderr with exit 2.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
table=$here/nextest-threads.conf
refuse() { echo "nextest-threads: $*" >&2; exit 2; }

if [[ ${1:-} == --table ]]; then
    [[ $# -ge 3 ]] || refuse "--table needs a file and a mode"
    table=$2; shift 2
fi
mode=${1:-}; packages=${2:-}
[[ $# -le 2 ]] || refuse "usage: nextest-threads.sh [--table <file>] check|<mode> [<packages>]"

# The table: the grammar is closed. other and daemon exactly once; every crate once; values from the probe (8, 16) and 1 for daemon.
[[ -f $table && -s $table ]] || refuse "the table $table is missing or empty"
other="" daemon=""; declare -A crate=()
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^(#.*)?$ ]] && continue
    if [[ $line =~ ^other\ (8)$ ]]; then
        [[ -z $other ]] || refuse "the row 'other' is repeated"
        other=${BASH_REMATCH[1]}
    elif [[ $line =~ ^daemon\ (1)$ ]]; then
        [[ -z $daemon ]] || refuse "the row 'daemon' is repeated"
        daemon=${BASH_REMATCH[1]}
    elif [[ $line =~ ^crate\ (pigeon-[a-z0-9-]+)\ (8|16)$ ]]; then
        [[ -z ${crate[${BASH_REMATCH[1]}]:-} ]] || refuse "the crate ${BASH_REMATCH[1]} is repeated"
        crate[${BASH_REMATCH[1]}]=${BASH_REMATCH[2]}
    else
        refuse "not a row of the table: $line"
    fi
done <"$table"
[[ -n $other ]] || refuse "the row 'other' is missing"
[[ -n $daemon ]] || refuse "the row 'daemon' is missing"

case $mode in
    check) exit 0 ;;
    daemon) echo "$daemon" ;;
    ignored | release-ignored) echo "$other" ;;
    default)
        value=""
        if [[ -n $packages ]]; then
            [[ $packages =~ ^pigeon-[a-z0-9-]+(,pigeon-[a-z0-9-]+)*$ ]] || refuse "the packages are a comma list of pigeon-<dir>: $packages"
            IFS=, read -r -a names <<<"$packages"
            for name in "${names[@]}"; do
                have=${crate[$name]:-$other}
                if [[ -z $value || $have -lt $value ]]; then value=$have; fi
            done
        fi
        echo "${value:-$other}" ;;
    *) refuse "the mode is check, default, daemon, ignored or release-ignored: '$mode'" ;;
esac
