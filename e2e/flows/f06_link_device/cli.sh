#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F06, CLI step (docs/flows.yaml, PS-698, card PS-1329): link a second
# device to an account through the two real commands `pigeon-cli link-device`
# and `pigeon-cli approve-link` in two CLI containers, against a real
# `pigeon-node` container on an internal network. `run.sh` of this directory runs
# the SDK test first and then this script; both must pass.
#
#   e2e/flows/f06_link_device/cli.sh
#
# Needs Docker and python3 (the oracle of the canary keys) and nothing else of
# the host. It reuses the functions of F01 (node, images and their digest check,
# capture sidecar, `create-identity` driven like a user), which name every
# container, volume and network after E2E_F01_PREFIX; this flow hands them its
# own prefix. The harness self-test and its planted-bug control run first, then
# the parser self-test of F01 (docker-free).
#
# The devices: the existing device is `account.db` on the volume <prefix>-profile,
# the new device is `phone.db` on the volume <prefix>-newdev, so no file of one
# device is on the disk of the other. A third volume holds public contact cards
# (F07 uses it).
#
# What happens (spec 3.2 "Linking a device"; the screens are those of the guide,
# docs/guide/cli.md `link-device` and `approve-link`):
#   1. `create-identity` makes the account (device 1) on a node that takes new
#      identities and mailboxes.
#   2. Wrong password: `link-device` shows its code, `approve-link` shows the
#      check code, the script compares it with the one the new device shows and
#      types `yes`, then the gate password is wrong. Pass: `approve-link` exits 1
#      and says nothing was sent, the new device never receives an account and
#      leaves no profile after its Ctrl-C.
#   3. Refused confirmation: a new code; the script compares the two check codes
#      and answers `no`. Pass: `approve-link` exits 1 and says nothing was sent
#      and asks for no password; the new device is cancelled the same way.
#   4. The link: a new code; the check codes are compared on the two screens, then
#      `yes`, the gate password, `yes` to the account number once the two
#      `Account number:` lines are equal. Pass: both exit 0, the check code is the
#      same on both sides, the account number is the same on both sides and is
#      not the check code, both print the same device fingerprint, the profile
#      of the new device opens with its own password only and not with another
#      one, and `devices` lists two active devices on both, each with its own
#      row marked `(this device)`.
#   5. The canary scan: the seed, the three passwords and the keys the seed
#      derives (the oracle of PS-171) are in none of the CLI's output, the
#      saved `docker inspect` (arguments and environment), the node's logs and
#      disk, the profile volumes or the captured traffic, and the linking code
#      is in none of the places that must not hold it, after a control that
#      finds a planted copy in each place.
# The code goes to `approve-link` by standard input only; no password, code or
# answer is ever an argument or an environment variable. Three codes are
# published per run (spec 3.8.12 LV2: burst 5 per source prefix, 10 an hour): a
# repeated run has new node volumes, which every run makes.
#
# Environment (the variables of F01 apply; the prefix has its own name):
#   E2E_F06_PREFIX=pigeon-f06   name prefix of every container, volume and network
#                               of the run (`pigeon-` and then lower-case letters,
#                               digits and hyphens, 30 characters at most). Use
#                               pigeon-<card>-... when you run it by hand.
#   E2E_SKIP_BUILD=1, E2E_ALLOW_STALE_IMAGES=1, E2E_IMAGE, E2E_CLI_IMAGE,
#   E2E_ARTIFACTS, E2E_RUN_ID, E2E_CAPTURE_GRACE: as in
#   e2e/flows/f01_create_identity/run.sh.
# The functions are in flow.sh (runners, node, account, begin and end), link.sh
# (the linking and the device checks) and scan.sh (the canary scan) of this
# directory; F07's cli.sh sources the same three files.
# Exit code: 0 all checks passed, 1 a check failed, 2 setup problem.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
E2E_F01_PREFIX="${E2E_F06_PREFIX:-pigeon-f06}"
export E2E_F01_PREFIX
# shellcheck source=flow.sh
. e2e/flows/f06_link_device/flow.sh
# shellcheck source=link.sh
. e2e/flows/f06_link_device/link.sh
# shellcheck source=scan.sh
. e2e/flows/f06_link_device/scan.sh

f06_begin
f06_flow
f06_end
