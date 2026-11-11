#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The mutant generator of a security card (docs/dev.md, "Generated mutants").
#
#   cd <card worktree> && bash tools/dev/mutants-gen.sh \
#     --card PS-NNN --outdir <abs dir outside the tree> \
#     --path <card path>... (--pkg <package>... | --manifest <Cargo.toml>) --filter <one word> \
#     [--base <sha>] [--scope-file <path>]... [--scope-fn <Type::function>]... \
#     [--hand-patched <path>]...
#
# It lists the mutants of the card's own diff with cargo-mutants (generator only: nothing is built
# or tested, the network is off, the tree is never written) and writes, into the outdir, one patch
# per mutant (`<card>-gen-<sha256>.patch`), the manifest records of kind `generated` for the group
# runner (`<card>-gen.manifest-lines`) and a report. `tools/dev/group-mutants.sh` runs them. Every
# check is in tools/dev/mutants-gen-lib.sh and the two Python files next to it
# (mutants-gen-snapshot.py, mutants-gen-plan.py); the self-test is tools/dev/mutants-gen-selftest.sh.
#
# Exit: 0 done; 2 usage; 110 BASE-REFUSED, 111 WORKTREE-REFUSED, 112 ENV-REFUSED, 113 INDEX-REFUSED,
# 114 DIFF-REFUSED, 115 TREE-CHANGED, 116 DIFF-MISMATCH, 117 NO-MUTANTS, 118 SCOPE-REQUIRED,
# 119 SCOPE-ITEM-EMPTY, 120 EXPECT-MISSING, 121 GEN-PATCH-REFUSED, 122 GEN-ERROR, 123 DISK-REFUSED,
# 124 OUTSIDE-WORKSPACE.
set -u

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P) || exit 2
# shellcheck source=tools/dev/mutants-gen-lib.sh
. "$here/mutants-gen-lib.sh"
# The one command the library runs, bound here as a literal: ./dev of the worktree (the current
# directory, checked by the library). No environment variable and no option can replace it; the
# self-test binds a fake by sourcing the library itself.
MG_DEV='./dev'
mg_main "$@"
exit $?
