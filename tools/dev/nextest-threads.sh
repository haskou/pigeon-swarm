#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: nextest takes the number but has no table of stage values; a `[profile.*]` per stage in .config/nextest.toml is the candidate replacement.
# The nextest test threads of a stage of the gate run, from the one table tools/dev/nextest-threads.conf. The value is a standard
# nextest parameter (`--test-threads`, or the variable `NEXTEST_TEST_THREADS` for the nested runs of cargo-mutants); this script only
# decides which number. It reads no environment variable: an outside value cannot reach it.
# Docker-free self-test with a planted-bug control per rule: tools/dev/nextest-threads-selftest.sh.
#
# Use: nextest-threads.sh [--table <file>] check|default|daemon
#   check     validates the table and prints nothing
#   default   the `default` row
#   daemon    the `daemon` row
# stdout is the number alone; every refusal goes to stderr with exit 2.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
table=$here/nextest-threads.conf
refuse() { echo "nextest-threads: $*" >&2; exit 2; }

if [[ ${1:-} == --table ]]; then
    [[ $# -ge 3 ]] || refuse "--table needs a file and a mode"
    table=$2; shift 2
fi
[[ $# -le 1 ]] || refuse "usage: nextest-threads.sh [--table <file>] check|default|daemon"
mode=${1:-}

# The table: the grammar is closed, and each of the two rows stands exactly once. The default is a number from 1 to 99 without a
# leading zero; the daemon value is 1.
[[ -f $table && -s $table ]] || refuse "the table $table is missing or empty"
default="" daemon=""
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^(#.*)?$ ]] && continue
    if [[ $line =~ ^default\ ([1-9][0-9]?)$ ]]; then
        [[ -z $default ]] || refuse "the row 'default' is repeated"
        default=${BASH_REMATCH[1]}
    elif [[ $line =~ ^daemon\ (1)$ ]]; then
        [[ -z $daemon ]] || refuse "the row 'daemon' is repeated"
        daemon=${BASH_REMATCH[1]}
    else
        refuse "not a row of the table: $line"
    fi
done <"$table"
[[ -n $default ]] || refuse "the row 'default' is missing"
[[ -n $daemon ]] || refuse "the row 'daemon' is missing"

case $mode in
    check) exit 0 ;;
    default) echo "$default" ;;
    daemon) echo "$daemon" ;;
    *) refuse "the mode is check, default or daemon: '$mode'" ;;
esac
