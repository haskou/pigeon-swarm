#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the e2e check functions (checks.sh).
# Every check must (a) pass a good input and (b) FAIL each silent-pass case:
# empty input, root among several processes, extra mounts, etc.
#
#   e2e/harness/selftest.sh            exit 0 = all cases behave, 1 = a case is wrong
#   e2e/harness/selftest.sh --control  planted-bug control: runs the SAME cases against
#                                      the deliberately buggy matchers of checks-buggy.sh.
#                                      Expected result: exit 1 (every planted bug was
#                                      caught by at least one case). Exit 0 = nothing
#                                      caught, exit 3 = some planted bug slipped through:
#                                      both mean the cases are too weak. Exit 2 = setup.
#
# run.sh runs both first (normal must exit 0, control must exit exactly 1).
# `just e2e` goes through run.sh; neither needs Docker.
set -u
HERE=$(cd "$(dirname "$0")" && pwd -P)
CONTROL=0
case "${1:-}" in
  "") ;;
  --control) CONTROL=1 ;;
  *) echo "usage: selftest.sh [--control]" >&2; exit 64 ;;
esac
# shellcheck source=checks.sh
. "$HERE/checks.sh"
# shellcheck source=canary.sh
. "$HERE/canary.sh"
# shellcheck source=stale.sh
. "$HERE/stale.sh"
if [ "$CONTROL" = 1 ]; then
  # shellcheck source=checks-buggy.sh
  . "$HERE/checks-buggy.sh" || { echo "selftest: cannot load checks-buggy.sh" >&2; exit 2; }
  [ -n "${PLANTED:-}" ] || { echo "selftest: checks-buggy.sh defines no PLANTED groups" >&2; exit 2; }
  for g in $PLANTED; do eval "WRONG_$g=0"; done
fi

PASSED=0
BAD=0
G=""
USED=""
# grp <name>: the cases below belong to this check function (a planted-bug group).
grp() {
  G=$1
  USED="$USED $1"
  if [ "$CONTROL" = 1 ]; then
    case " $PLANTED " in *" $1 "*) ;; *) echo "selftest: group '$1' has no planted bug in checks-buggy.sh" >&2; exit 2 ;; esac
  fi
}
# bad <message>: one wrong case; in control mode it is counted for its group.
bad() {
  BAD=$((BAD + 1))
  if [ "$CONTROL" = 1 ]; then eval "WRONG_$G=\$((WRONG_$G + 1))"; else echo "selftest: FAIL $1" >&2; fi
}
# expect_ok <name> <cmd...> / expect_fail <name> <cmd...>
expect_ok() {
  n=$1; shift
  if "$@"; then PASSED=$((PASSED + 1)); else bad "$n: expected pass, got fail"; fi
}
expect_fail() {
  n=$1; shift
  if "$@"; then bad "$n: expected fail, got pass (silent pass)"; else PASSED=$((PASSED + 1)); fi
}
nl='
'
# expect_rc <name> <exit code> <cmd...>: exactly that exit code (expect_fail takes any non-zero).
expect_rc() {
  er_n=$1; er_want=$2; shift 2
  er_got=0
  "$@" || er_got=$?
  if [ "$er_got" -eq "$er_want" ]; then PASSED=$((PASSED + 1)); else bad "$er_n: exit $er_got, expected $er_want"; fi
}

grp user
expect_ok   "user 65532:65532" ck_user_ok "65532:65532"
expect_ok   "user 1000"        ck_user_ok "1000"
expect_ok   "user 1000:1000"   ck_user_ok "1000:1000"
expect_fail "user empty"       ck_user_ok ""
expect_fail "user 0"           ck_user_ok "0"
expect_fail "user 00"          ck_user_ok "00"
expect_fail "user 0:0"         ck_user_ok "0:0"
expect_fail "user 0:65532"     ck_user_ok "0:65532"
expect_fail "user 65532:0"     ck_user_ok "65532:0"
expect_fail "user 65532:00"    ck_user_ok "65532:00"
expect_fail "user root"        ck_user_ok "root"
expect_fail "user root:root"   ck_user_ok "root:root"
expect_fail "user nonroot"     ck_user_ok "nonroot"
expect_fail "user bare colon"  ck_user_ok ":65532"
expect_fail "user trailing :"  ck_user_ok "65532:"
expect_fail "user two colons"  ck_user_ok "65532:65532:65532"

# ck_uids_ok (includes the case where sort puts 0 first)
grp uids
expect_ok   "uids 65532"           ck_uids_ok "65532"
expect_ok   "uids two non-root"    ck_uids_ok "65532 65533"
expect_ok   "uids newline list"    ck_uids_ok "65532${nl}65533"
expect_fail "uids empty"           ck_uids_ok ""
expect_fail "uids blank"           ck_uids_ok "  "
expect_fail "uids 0 only"          ck_uids_ok "0"
expect_fail "uids 0 then 65532"    ck_uids_ok "0 65532"
expect_fail "uids 65532 then 0"    ck_uids_ok "65532 0"
expect_fail "uids 65532 0 65533"   ck_uids_ok "65532 0 65533"
expect_fail "uids 00"              ck_uids_ok "00 65532"
expect_fail "uids name root"       ck_uids_ok "root 65532"
expect_fail "uids header word"     ck_uids_ok "UID 65532"

# ck_mounts_ok (exactly one mount: NAMED volume /data rw)
grp mounts
good='volume:/data:true:pigeon-e2e_node1-data'
anon64='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
expect_ok   "mounts only /data"        ck_mounts_ok "$good"
expect_ok   "mounts trailing newline"  ck_mounts_ok "$good${nl}"
expect_ok   "mounts short name"        ck_mounts_ok "volume:/data:true:abc"
expect_fail "mounts empty"             ck_mounts_ok ""
expect_fail "mounts /data then socket" ck_mounts_ok "$good${nl}bind:/var/run/docker.sock:true:"
expect_fail "mounts socket then /data" ck_mounts_ok "bind:/var/run/docker.sock:true:${nl}$good"
expect_fail "mounts /data then tmpfs"  ck_mounts_ok "$good${nl}tmpfs:/tmp:true:"
expect_fail "mounts /data twice"       ck_mounts_ok "$good${nl}$good"
expect_fail "mounts /data read-only"   ck_mounts_ok "volume:/data:false:abc"
expect_fail "mounts bind on /data"     ck_mounts_ok "bind:/data:true:"
expect_fail "mounts nameless /data"    ck_mounts_ok "volume:/data:true:"
expect_fail "mounts anonymous volume"  ck_mounts_ok "volume:/data:true:$anon64"
expect_fail "mounts other dest"        ck_mounts_ok "volume:/var/lib:true:abc"
expect_fail "mounts /data2"            ck_mounts_ok "volume:/data2:true:abc"
# A node also mounts its operator key file: a read-only named volume of its own.
keymount='volume:/run/secrets/pigeon-operator-key:false:pigeon-e2e_node1-key'
expect_ok   "mounts node: /data and the key"     ck_mounts_ok "$good${nl}$keymount" key
expect_ok   "mounts node: the key then /data"    ck_mounts_ok "$keymount${nl}$good" key
expect_fail "mounts node: /data only"            ck_mounts_ok "$good" key
expect_fail "mounts node: the key only"          ck_mounts_ok "$keymount" key
expect_fail "mounts node: key read-write"        ck_mounts_ok "$good${nl}volume:/run/secrets/pigeon-operator-key:true:abc" key
expect_fail "mounts node: key as a bind"         ck_mounts_ok "$good${nl}bind:/run/secrets/pigeon-operator-key:false:" key
expect_fail "mounts node: key volume anonymous"  ck_mounts_ok "$good${nl}volume:/run/secrets/pigeon-operator-key:false:$anon64" key
expect_fail "mounts node: key at another path"   ck_mounts_ok "$good${nl}volume:/run/secrets/other:false:abc" key
expect_fail "mounts node: key twice"             ck_mounts_ok "$good${nl}$keymount${nl}$keymount" key
expect_fail "mounts node: /data twice and key"   ck_mounts_ok "$good${nl}$good${nl}$keymount" key
expect_fail "mounts node: key then a socket"     ck_mounts_ok "$good${nl}$keymount${nl}bind:/var/run/docker.sock:true:" key
expect_fail "mounts dht: a key mount"            ck_mounts_ok "$good${nl}$keymount"

# ck_tmpfs_ok: compose `tmpfs:` goes to HostConfig.Tmpfs, never to .Mounts
grp tmpfs
expect_ok   "tmpfs null"           ck_tmpfs_ok "null"
expect_ok   "tmpfs empty map"      ck_tmpfs_ok "{}"
expect_fail "tmpfs empty input"    ck_tmpfs_ok ""
expect_fail "tmpfs /tmp"           ck_tmpfs_ok '{"/tmp":""}'
expect_fail "tmpfs /run with opts" ck_tmpfs_ok '{"/run":"rw,noexec,size=1m"}'
expect_fail "tmpfs two"            ck_tmpfs_ok '{"/run":"","/tmp":""}'
expect_fail "tmpfs word"           ck_tmpfs_ok "false"

# ck_caps_ok
grp caps
expect_ok   "caps drop ALL"        ck_caps_ok "ALL " ""
expect_ok   "caps drop ALL bare"   ck_caps_ok "ALL" ""
expect_fail "caps empty drop"      ck_caps_ok "" ""
expect_fail "caps ALL + add"       ck_caps_ok "ALL " "NET_RAW "
expect_fail "caps partial drop"    ck_caps_ok "NET_RAW " ""
expect_fail "caps ALL plus other"  ck_caps_ok "ALL NET_RAW " ""
expect_fail "caps NET_ADMIN add"   ck_caps_ok "ALL " "NET_ADMIN"

# ck_secopt_ok
grp secopt
expect_ok   "secopt nnp"            ck_secopt_ok "no-new-privileges "
expect_ok   "secopt nnp:true"       ck_secopt_ok "no-new-privileges:true "
expect_ok   "secopt nnp=true"       ck_secopt_ok "no-new-privileges=true "
expect_ok   "secopt with seccomp"   ck_secopt_ok "seccomp=default no-new-privileges:true "
expect_fail "secopt empty"          ck_secopt_ok ""
expect_fail "secopt seccomp only"   ck_secopt_ok "seccomp=unconfined "
expect_fail "secopt nnp:false"      ck_secopt_ok "no-new-privileges:false "
expect_fail "secopt nnp=false"      ck_secopt_ok "no-new-privileges=false "
expect_fail "secopt true then false" ck_secopt_ok "no-new-privileges:true no-new-privileges:false "
expect_fail "secopt false then true" ck_secopt_ok "no-new-privileges:false no-new-privileges:true "
expect_fail "secopt nnp:TRUE"       ck_secopt_ok "no-new-privileges:TRUE "
expect_fail "secopt nnp: empty val" ck_secopt_ok "no-new-privileges: "
expect_fail "secopt lookalike"      ck_secopt_ok "no-new-privileges-x "
expect_fail "secopt prefixed"       ck_secopt_ok "xno-new-privileges "
expect_fail "secopt false + other"  ck_secopt_ok "seccomp=default no-new-privileges:false "

# ck_networks_ok
grp networks
expect_ok   "nets exact"        ck_networks_ok "pigeon-e2e-swarm " "pigeon-e2e-swarm"
expect_fail "nets empty"        ck_networks_ok "" "pigeon-e2e-swarm"
expect_fail "nets plus bridge"  ck_networks_ok "bridge pigeon-e2e-swarm " "pigeon-e2e-swarm"
expect_fail "nets other"        ck_networks_ok "bridge " "pigeon-e2e-swarm"
expect_fail "nets no expected"  ck_networks_ok "" ""

# ck_no_shared_volumes
grp vols
expect_ok   "vols distinct"     ck_no_shared_volumes "a b c"
expect_fail "vols duplicate"    ck_no_shared_volumes "a b a"
expect_fail "vols empty"        ck_no_shared_volumes ""

# ck_pcap_magic_ok
grp pcap
expect_ok   "pcap LE"           ck_pcap_magic_ok "d4c3b2a1"
expect_ok   "pcap BE"           ck_pcap_magic_ok "a1b2c3d4"
expect_fail "pcap empty"        ck_pcap_magic_ok ""
expect_fail "pcap pcapng"       ck_pcap_magic_ok "0a0d0d0a"
expect_fail "pcap zeros"        ck_pcap_magic_ok "00000000"

# ck_connected_ok + strip_ansi
grp connected
ESC=$(printf '\033')
id=12D3KooWDhtPeerIdExample1111111111111111111111111
ok_line="2026-10-22T13:00:00Z  INFO pigeon_node::node: connected peer_id=$id"
ansi_line="2026-10-22T13:00:00Z ${ESC}[32m INFO${ESC}[0m pigeon_node::node: connected ${ESC}[3mpeer_id${ESC}[0m${ESC}[2m=${ESC}[0m$id"
expect_ok   "connected plain"       ck_connected_ok "$ok_line" "$id"
expect_fail "connected raw ANSI"    ck_connected_ok "$ansi_line" "$id"
expect_fail "connected empty log"   ck_connected_ok "" "$id"
expect_fail "connected empty id"    ck_connected_ok "$ok_line" ""
expect_fail "connected other peer"  ck_connected_ok "$ok_line" "12D3KooWSomebodyElse"
expect_fail "disconnected only"     ck_connected_ok "2026 INFO pigeon_node::node: disconnected peer_id=$id" "$id"
expect_fail "id prefix only"        ck_connected_ok "2026 INFO x: connected peer_id=${id}EXTRA" "$id"
grp strip_ansi
expect_ok   "connected after strip" ck_connected_ok "$(printf '%s\n' "$ansi_line" | strip_ansi)" "$id"
expect_ok   "strip leaves plain"    test "$(printf '%s\n' "$ok_line" | strip_ansi)" = "$ok_line"

# ck_health_ok: real mode asserts `healthy`; an absent healthcheck is a failure there
grp health
expect_ok   "health real healthy"          ck_health_ok "healthy" real
expect_ok   "health stub empty"            ck_health_ok "" stub
expect_ok   "health stub healthy"          ck_health_ok "healthy" stub
expect_fail "health real empty (no check)" ck_health_ok "" real
expect_fail "health real starting"         ck_health_ok "starting" real
expect_fail "health real unhealthy"        ck_health_ok "unhealthy" real
expect_fail "health real none"             ck_health_ok "none" real
expect_fail "health real Healthy"          ck_health_ok "Healthy" real
expect_fail "health real healthy+junk"     ck_health_ok "healthy unhealthy" real
expect_fail "health stub unhealthy"        ck_health_ok "unhealthy" stub
expect_fail "health unknown mode"          ck_health_ok "healthy" other
expect_fail "health no mode"               ck_health_ok "healthy" ""

# ck_healthcmd_ok: the healthcheck is `pigeon-node health` in exec form
grp healthcmd
expect_ok   "healthcmd exec form"     ck_healthcmd_ok '["CMD","/usr/local/bin/pigeon-node","health"]'
expect_fail "healthcmd null"          ck_healthcmd_ok "null"
expect_fail "healthcmd empty"         ck_healthcmd_ok ""
expect_fail "healthcmd NONE"          ck_healthcmd_ok '["NONE"]'
expect_fail "healthcmd shell form"    ck_healthcmd_ok '["CMD-SHELL","/usr/local/bin/pigeon-node health"]'
expect_fail "healthcmd shell || true" ck_healthcmd_ok '["CMD-SHELL","/usr/local/bin/pigeon-node health || true"]'
expect_fail "healthcmd true"          ck_healthcmd_ok '["CMD","true"]'
expect_fail "healthcmd other binary"  ck_healthcmd_ok '["CMD","/usr/local/bin/pigeon-idle","health"]'
expect_fail "healthcmd extra arg"     ck_healthcmd_ok '["CMD","/usr/local/bin/pigeon-node","health","--help"]'
expect_fail "healthcmd no subcommand" ck_healthcmd_ok '["CMD","/usr/local/bin/pigeon-node"]'

# ck_count_ok
grp count
expect_ok   "count 0 == 0"      ck_count_ok 0 0
expect_fail "count 1 != 0"      ck_count_ok 1 0
expect_fail "count empty"       ck_count_ok "" 0
expect_fail "count text"        ck_count_ok "Error" 0

# volume_leaks: the whole leak computation of run.sh, fed with RAW docker output.
# before = `docker volume ls -q` before the run (ALL volumes); labelled = `docker
# volume ls -q -f dangling=true -f label=<harness label>` and dangling = `docker
# volume ls -q -f dangling=true`, both after teardown; prefixes = the run's own
# name prefixes. A leak is a new dangling volume that is labelled, anonymous (64
# hex digits) or named <prefix>-* / <prefix>_* (an implicit create). Exit 0 no
# leak, 1 leaks (printed), 2 malformed input.
grp volume_leaks
# leaks_case <name> <want exit> <want printed> <before> <labelled> <dangling> [prefixes];
# stderr is part of the captured text, so a case with exit 0/1 also proves nothing
# is said on stderr.
leaks_case() {
  lc_rc=0
  lc_out=$(volume_leaks "$4" "$5" "$6" "${7-$lk_prefixes}" 2>&1) || lc_rc=$?
  if [ "$lc_rc" -ne "$2" ]; then bad "$1: exit $lc_rc, expected $2 (output: $lc_out)"; return 0; fi
  if [ "$2" -eq 2 ]; then PASSED=$((PASSED + 1)); return 0; fi
  if [ "$lc_out" = "$3" ]; then PASSED=$((PASSED + 1)); else bad "$1: printed '$lc_out', expected '$3'"; fi
}
all_before="kept_in_use${nl}other"
lk_prefixes="pigeon-e2e pigeon-f01 pigeon-f08 pigeon-skeleton"
anon64b='fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210'
leaks_case "leak: nothing new"                   0 ""        "a${nl}b" "" "a${nl}b"
leaks_case "leak: nothing dangling"              0 ""        "$all_before" "" ""
leaks_case "leak: all empty"                     0 ""        "" "" ""
# The dangling-only baseline bug: a volume that existed (in use) before the run and
# only turned dangling during it is not a leak, labelled or not.
leaks_case "leak: pre-existing, now dangling"    0 ""        "$all_before" "" "kept_in_use"
leaks_case "leak: pre-existing labelled"         0 ""        "$all_before" "kept_in_use" "kept_in_use"
leaks_case "leak: pre-existing anonymous"        0 ""        "$all_before${nl}$anon64" "" "$anon64"
# A past false red: a named volume without the label, created mid-run by
# another process on the shared daemon, is not the harness's.
leaks_case "leak: unlabelled named created mid-run" 0 ""     "$all_before" "" "pigeon-target-other-tree"
leaks_case "leak: unlabelled named next to pre-existing" 0 "" "$all_before" "" "kept_in_use${nl}pigeon-target-other-tree"
# A leaked harness volume still fails and names itself.
leaks_case "leak: new labelled volume"           1 "node1-data" "$all_before" "node1-data" "node1-data"
leaks_case "leak: labelled with an unlabelled neighbour" 1 "node1-data" "$all_before" "node1-data" "pigeon-target-other-tree${nl}node1-data"
leaks_case "leak: new anonymous volume"          1 "$anon64" "$all_before" "" "$anon64"
leaks_case "leak: anonymous with an unlabelled neighbour" 1 "$anon64" "$all_before" "" "pigeon-target-other-tree${nl}$anon64"
leaks_case "leak: labelled and anonymous"        1 "$anon64${nl}x1" "$all_before" "x1" "x1${nl}$anon64"
leaks_case "leak: two labelled, one per line"    1 "x1${nl}x2" "$all_before" "x1${nl}x2" "x1${nl}kept_in_use${nl}x2"
leaks_case "leak: empty baseline, one labelled"  1 "x"       "" "x" "x"
leaks_case "leak: raw trailing newlines"         1 "x"       "kept_in_use${nl}" "x${nl}" "kept_in_use${nl}x${nl}"
leaks_case "leak: duplicate reported once"       1 "x"       "$all_before" "x${nl}x" "x${nl}x"
leaks_case "leak: lookalike is not pre-existing" 1 "node1-data2" "node1-data" "node1-data2" "node1-data2"
leaks_case "leak: 63 hex digits is not anonymous" 0 ""       "$all_before" "" "${anon64#?}"
leaks_case "leak: 65 hex digits is not anonymous" 0 ""       "$all_before" "" "${anon64}0"
leaks_case "leak: 64 non-hex is not anonymous"   0 ""        "$all_before" "" "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg"
leaks_case "leak: error text in before"          2 ""        "Error response from daemon: boom" "" ""
leaks_case "leak: error text in labelled"        2 ""        "$all_before" "Error response from daemon: boom" ""
leaks_case "leak: error text in dangling"        2 ""        "$all_before" "" "Cannot connect to the Docker daemon"
leaks_case "leak: glob character"                2 ""        "$all_before" "" "*"
leaks_case "leak: name with a space"             2 ""        "$all_before" "a b" ""
leaks_case "leak: leading dash"                  2 ""        "$all_before" "" "-x"
leaks_case "leak: two anonymous, sorted"         1 "$anon64${nl}$anon64b" "$all_before" "" "$anon64b${nl}$anon64"
# An implicit create (-v name:/x, --mount) makes an unlabelled named volume: it is the
# run's when its name starts with one of the run prefixes, and only then.
leaks_case "leak: implicit create under a flow prefix"   1 "pigeon-f01-cache" "$all_before" "" "pigeon-f01-cache"
leaks_case "leak: implicit create under the project"     1 "pigeon-e2e_node1-data" "$all_before" "" "pigeon-e2e_node1-data"
leaks_case "leak: implicit create under the skeleton"    1 "pigeon-skeleton-x" "$all_before" "" "pigeon-skeleton-x"
leaks_case "leak: prefix volume with an unlabelled neighbour" 1 "pigeon-f08-x" "$all_before" "" "pigeon-target-other-tree${nl}pigeon-f08-x"
leaks_case "leak: prefix lookalike is another process's"  0 ""  "$all_before" "" "pigeon-f01x-data"
leaks_case "leak: bare prefix is not a volume of the run" 0 ""  "$all_before" "" "pigeon-f01"
leaks_case "leak: prefix in the middle is not a match"    0 ""  "$all_before" "" "x-pigeon-f01-data"
leaks_case "leak: pre-existing prefix volume"             0 ""  "$all_before${nl}pigeon-f01-old" "" "pigeon-f01-old"
leaks_case "leak: other tree volume stays green"          0 ""  "$all_before" "" "pigeon-target-another-tree"
leaks_case "leak: empty prefix list"                      2 ""  "$all_before" "" "" ""
leaks_case "leak: malformed prefix"                       2 ""  "$all_before" "" "" "pigeon-f01 *"
leaks_case "leak: upper-case prefix"                      2 ""  "$all_before" "" "" "Pigeon-f01"
leaks_case "leak: prefix with a dot"                      2 ""  "$all_before" "" "" "pigeon.f01"

# ck_volume_creates_labelled: the live text of every script. The phrase is built from
# parts so that no line of this file is a live create itself (the scan below reads it).
dv="docker volume"
dvc="$dv create"
# shellcheck disable=SC2016 # the text of the argument, not an expansion
lab='--label "$E2E_VOLUME_LABEL"'
sp2="  "
grp volume_creates
expect_ok   "creates: labelled"                     ck_volume_creates_labelled "  $dvc $lab \"\$V\" >log 2>&1"
expect_ok   "creates: labelled on a continuation"   ck_volume_creates_labelled "$dvc \\${nl}  $lab \"\$V\""
expect_ok   "creates: label before the name, a continued line after" ck_volume_creates_labelled "$dvc $lab \"\$V\" >log 2>&1 \\${nl}  || die x"
expect_ok   "creates: two labelled"                 ck_volume_creates_labelled "$dvc $lab a${nl}$dvc $lab b"
expect_ok   "creates: bad create in a comment ignored" ck_volume_creates_labelled "$dvc $lab a${nl}# $dvc b"
expect_ok   "creates: bad create in an indented comment ignored" ck_volume_creates_labelled "$dvc $lab a${nl}   # $dvc b"
expect_fail "creates: no label"                     ck_volume_creates_labelled "$dvc \"\$V\""
expect_fail "creates: one of two without label"     ck_volume_creates_labelled "$dvc $lab a${nl}$dvc b"
expect_fail "creates: label only in a trailing comment" ck_volume_creates_labelled "$dvc a # $lab"
expect_fail "creates: label only in a comment line" ck_volume_creates_labelled "# $lab${nl}$dvc a"
expect_fail "creates: continuation without the label" ck_volume_creates_labelled "$dvc a \\${nl}  >log"
expect_fail "creates: label of the next command"    ck_volume_creates_labelled "$dvc a${nl}echo $lab"
expect_fail "creates: wrong label variable"         ck_volume_creates_labelled "$dvc --label \"\$OTHER\" a"
expect_fail "creates: extra spaces in the words"    ck_volume_creates_labelled "docker${sp2}volume${sp2} create a"
# A ` #` inside a string must hide neither the create nor its continuation (a labelled
# create comes first, so a hidden one cannot be told from "no create found").
expect_fail "creates: hash inside a string before the create" ck_volume_creates_labelled "$dvc $lab ok${nl}printf 'volume #%s\\n' 1; $dvc \"pigeon-f10-data\""
expect_fail "creates: double-quoted hash before the create" ck_volume_creates_labelled "$dvc $lab ok${nl}echo \"a #b\"; $dvc x"
expect_fail "creates: hash in a string, create on a continued line" ck_volume_creates_labelled "$dvc $lab ok${nl}echo \"a #b\" \\${nl}  && $dvc x"
expect_fail "creates: hash then a continued create without label" ck_volume_creates_labelled "$dvc $lab ok${nl}echo \"a #b\"; $dvc x \\${nl}  >log"
expect_ok   "creates: hash in a string, label present before it" ck_volume_creates_labelled "$dvc $lab x; echo \"a #b\""
expect_fail "creates: none found"                   ck_volume_creates_labelled "echo hello"
expect_fail "creates: empty text"                   ck_volume_creates_labelled ""
expect_fail "creates: only a create in a comment"   ck_volume_creates_labelled "# $dvc $lab a"
# The real tree: every script under e2e/ (generated output left out), plus a planted
# unlabelled twin that must make the same scan red.
E2E_TREE=$(cd "$HERE/.." && pwd -P)
all_scripts=$(find "$E2E_TREE" \( -path "$E2E_TREE/artifacts" -o -path "$E2E_TREE/.cache" \) -prune -o -name '*.sh' -print | LC_ALL=C sort |
  while IFS= read -r st_file; do cat "$st_file"; printf '\n'; done)
expect_ok   "creates: every live create of e2e/**/*.sh carries the label" ck_volume_creates_labelled "$all_scripts"
expect_fail "creates: the same tree plus an unlabelled create" ck_volume_creates_labelled "$all_scripts${nl}$dvc planted"

# ck_compose_volumes_anchored: the volumes of compose.yml.
grp compose_volumes
cv_label="  labels: [\"\${E2E_VOLUME_LABEL:-$E2E_VOLUME_LABEL}\"]"
cv_head="x-node: &node${nl}  image: x${nl}${nl}x-volume: &volume${nl}$cv_label${nl}${nl}volumes:"
expect_ok   "compose: all on the anchor"            ck_compose_volumes_anchored "$cv_head${nl}  a-data: *volume${nl}  b-data: *volume"
expect_ok   "compose: comments and a trailing comment" ck_compose_volumes_anchored "$cv_head${nl}  # note${nl}  a-data: *volume # why${nl}"
expect_fail "compose: a volume without the anchor"  ck_compose_volumes_anchored "$cv_head${nl}  a-data: *volume${nl}  b-data:"
expect_fail "compose: a volume with its own mapping" ck_compose_volumes_anchored "$cv_head${nl}  a-data: *volume${nl}  b-data: {}"
expect_fail "compose: a volume on another anchor"   ck_compose_volumes_anchored "$cv_head${nl}  a-data: *other"
expect_fail "compose: anchor name only in a comment" ck_compose_volumes_anchored "$cv_head${nl}  a-data:${nl}  # *volume"
expect_fail "compose: anchor without the label line" ck_compose_volumes_anchored "x-volume: &volume${nl}  other: 1${nl}${nl}volumes:${nl}  a-data: *volume"
expect_fail "compose: label line only in a comment" ck_compose_volumes_anchored "x-volume: &volume${nl}  # $cv_label${nl}${nl}volumes:${nl}  a-data: *volume"
expect_fail "compose: another default label"        ck_compose_volumes_anchored "x-volume: &volume${nl}  labels: [\"\${E2E_VOLUME_LABEL:-other=x}\"]${nl}${nl}volumes:${nl}  a-data: *volume"
expect_fail "compose: label line outside the anchor" ck_compose_volumes_anchored "x-node: &node${nl}$cv_label${nl}x-volume: &volume${nl}  other: 1${nl}${nl}volumes:${nl}  a-data: *volume"
expect_fail "compose: no anchor at all"             ck_compose_volumes_anchored "volumes:${nl}  a-data: *volume"
expect_fail "compose: two anchors"                  ck_compose_volumes_anchored "$cv_head${nl}  a-data: *volume${nl}x-volume: &volume${nl}$cv_label"
expect_fail "compose: no volumes key"               ck_compose_volumes_anchored "x-volume: &volume${nl}$cv_label"
expect_fail "compose: empty volumes key"            ck_compose_volumes_anchored "$cv_head"
expect_fail "compose: two volumes keys"             ck_compose_volumes_anchored "$cv_head${nl}  a-data: *volume${nl}volumes:${nl}  b-data:"
expect_fail "compose: empty text"                   ck_compose_volumes_anchored ""
expect_ok   "compose: the real e2e/compose.yml"     ck_compose_volumes_anchored "$(cat "$E2E_TREE/compose.yml")"
expect_fail "compose: the real file plus an unanchored volume" ck_compose_volumes_anchored "$(cat "$E2E_TREE/compose.yml")${nl}  planted-data:"

# ---------------------------------------------------------------- canary ----
# The skeleton flow plants a payload and two seeds and scans disk, logs
# and traffic for them. The scan is only worth something if it FINDS a planted
# copy in every spelling a leak could take, and if it says "nothing proven" (2)
# instead of "clean" (0) when it could not look.
CAN_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-canary-selftest.XXXXXX") || { echo "selftest: mktemp failed" >&2; exit 2; }
# A trap that fires with 0 is an abort (every normal end calls `leave`, which
# clears the trap): trap_exit_status maps it to 2.
# shellcheck disable=SC2154 # rc is assigned inside the trap text itself, which runs later
trap 'rc=$?; rc=$(trap_exit_status "$rc"); rm -rf "$CAN_TMP"; exit "$rc"' EXIT
leave() { rm -rf "$CAN_TMP"; trap - EXIT; exit "$1"; }
SECRET='SKELETON-CANARY-0123456789abcdef'
OTHER='SKELETON-SEEDLIKE-zyxwvutsrqponm'
# rc_of <cmd...>: the exit code of a command, its output discarded.
# shellcheck disable=SC2329 # called by name through expect_ok and expect_fail
rc_of() { ro_rc=0; "$@" >/dev/null 2>&1 || ro_rc=$?; return "$ro_rc"; }
# shellcheck disable=SC2329 # called by name through expect_ok and expect_fail
quiet() { "$@" >/dev/null; }
# prints_only <want> <cmd...>: stdout of the command is <want>, stderr is empty.
# shellcheck disable=SC2329 # called by name through expect_ok and expect_fail
prints_only() {
  po_want=$1; shift
  po_got=$("$@" 2>"$CAN_TMP/po-err") || :
  [ "$po_got" = "$po_want" ] || return 1
  [ ! -s "$CAN_TMP/po-err" ]
}
# shellcheck disable=SC2329 # called by name through expect_ok and expect_fail
is_rc() { want=$1; shift; got=0; rc_of "$@" || got=$?; [ "$got" -eq "$want" ]; }

grp canary_variants
variant_count() { canary_variants "$1" | wc -l | tr -d ' '; }
expect_ok   "variants: eight spellings"      test "$(variant_count "$SECRET")" = 8
expect_ok   "variants: raw first"            test "$(canary_variants "$SECRET" | sed -n 1p)" = "$SECRET"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "variants: lower hex present"    sh -c '. "$1"; canary_variants "$2" | grep -q -x 534b454c45544f4e2d43414e4152592d30313233343536373839616263646566' _ "$HERE/canary.sh" "$SECRET"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "variants: upper hex present"    sh -c '. "$1"; canary_variants "$2" | grep -q -x 534B454C45544F4E2D43414E4152592D30313233343536373839616263646566' _ "$HERE/canary.sh" "$SECRET"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "variants: decimal list present" sh -c '. "$1"; canary_variants "$2" | grep -q -x "83, 75, 69, 76, 69, 84, 79, 78, 45, 67, 65, 78, 65, 82, 89, 45, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 97, 98, 99, 100, 101, 102"' _ "$HERE/canary.sh" "$SECRET"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "variants: hex list present"     sh -c '. "$1"; canary_variants "$2" | grep -q -x "53, 4b, 45, 4c, 45, 54, 4f, 4e, 2d, 43, 41, 4e, 41, 52, 59, 2d, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 61, 62, 63, 64, 65, 66"' _ "$HERE/canary.sh" "$SECRET"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "variants: no empty line"        sh -c '. "$1"; ! canary_variants "$2" | grep -q "^$"' _ "$HERE/canary.sh" "$SECRET"
expect_ok   "variants: too short is 2"       is_rc 2 canary_variants "short"
expect_ok   "variants: empty is 2"           is_rc 2 canary_variants ""
expect_ok   "variants: newline is 2"         is_rc 2 canary_variants "0123456789abcdef${nl}0123456789abcdef"

grp canary_patterns
canary_patterns_file "$CAN_TMP/pat" "$SECRET" "$OTHER" || bad "patterns file for two secrets"
expect_ok   "patterns: two secrets, sixteen lines" test "$(wc -l <"$CAN_TMP/pat" | tr -d ' ')" = 16
expect_ok   "patterns: no secrets is 2"      is_rc 2 canary_patterns_file "$CAN_TMP/none"
expect_ok   "patterns: no output file is 2"  is_rc 2 canary_patterns_file ""
expect_ok   "patterns: a bad secret is 2"    is_rc 2 canary_patterns_file "$CAN_TMP/bad" "$SECRET" "short"

grp canary_scan
mkdir -p "$CAN_TMP/debugdec" "$CAN_TMP/debughex" "$CAN_TMP/clean/sub" "$CAN_TMP/raw/sub" "$CAN_TMP/lower" "$CAN_TMP/upper" "$CAN_TMP/b64a" "$CAN_TMP/b64b" "$CAN_TMP/b64c" "$CAN_TMP/second" "$CAN_TMP/binary"
printf 'nothing to see here, a sqlite header and some padding\n' >"$CAN_TMP/clean/a.txt"
head -c 4096 /dev/zero >"$CAN_TMP/clean/sub/zeros.bin"
printf 'before %s after' "$SECRET" >"$CAN_TMP/raw/sub/leak.log"
{ head -c 100 /dev/zero; printf '%s' "$SECRET"; head -c 100 /dev/zero; } >"$CAN_TMP/binary/leak.db"
printf 'x=%s;' "$(printf '%s' "$SECRET" | od -An -v -tx1 | tr -d ' \n')" >"$CAN_TMP/lower/leak"
printf 'x=%s;' "$(printf '%s' "$SECRET" | od -An -v -tx1 | tr -d ' \n' | tr 'a-f' 'A-F')" >"$CAN_TMP/upper/leak"
printf '%s' "ab${SECRET}cd" | base64 | tr -d '\n' >"$CAN_TMP/b64a/leak"
printf '%s' "a${SECRET}cd" | base64 | tr -d '\n' >"$CAN_TMP/b64b/leak"
printf '%s' "${SECRET}cd" | base64 | tr -d '\n' >"$CAN_TMP/b64c/leak"
printf 'clean\n' >"$CAN_TMP/second/c"
printf 'buffer: [1, 2, %s, 3]\n' "$(printf '%s' "$SECRET" | od -An -v -tu1 | tr -s ' \n' '\n' | grep -v '^$' | paste -s -d, - | sed 's/,/, /g')" >"$CAN_TMP/debugdec/leak"
printf 'buffer: [1, 2, %s, 3]\n' "$(printf '%s' "$SECRET" | od -An -v -tx1 | tr -s ' \n' '\n' | grep -v '^$' | sed 's/^0//' | paste -s -d, - | sed 's/,/, /g')" >"$CAN_TMP/debughex/leak"
printf '%s' "$OTHER" >"$CAN_TMP/second/leak-of-the-second-secret"
expect_ok   "scan: clean tree is 0"            is_rc 0 canary_scan "$CAN_TMP/pat" "$CAN_TMP/clean"
expect_ok   "scan: raw leak is 1"              is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/raw"
expect_ok   "scan: binary leak is 1"           is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/binary"
expect_ok   "scan: lower hex leak is 1"        is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/lower"
expect_ok   "scan: upper hex leak is 1"        is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/upper"
expect_ok   "scan: base64 alignment 2 leak is 1" is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/b64a"
expect_ok   "scan: base64 alignment 1 leak is 1" is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/b64b"
expect_ok   "scan: base64 alignment 0 leak is 1" is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/b64c"
expect_ok   "scan: Debug decimal list leak is 1" is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/debugdec"
expect_ok   "scan: Debug hex list leak is 1"   is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/debughex"
expect_ok   "scan: leak of the second secret"  is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/second"
expect_ok   "scan: a single file path"         is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/raw/sub/leak.log"
expect_ok   "scan: leak only in the last path" is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/clean" "$CAN_TMP/clean/a.txt" "$CAN_TMP/raw"
expect_ok   "scan: names the leaking file"     prints_only "$CAN_TMP/raw/sub/leak.log" canary_scan "$CAN_TMP/pat" "$CAN_TMP/raw"
expect_ok   "scan: no paths is 2"              is_rc 2 canary_scan "$CAN_TMP/pat"
expect_ok   "scan: missing path is 2"          is_rc 2 canary_scan "$CAN_TMP/pat" "$CAN_TMP/clean" "$CAN_TMP/does-not-exist"
expect_ok   "scan: missing patterns is 2"      is_rc 2 canary_scan "$CAN_TMP/no-patterns" "$CAN_TMP/clean"
: >"$CAN_TMP/empty-patterns"
expect_ok   "scan: empty patterns is 2"        is_rc 2 canary_scan "$CAN_TMP/empty-patterns" "$CAN_TMP/raw"
printf '%s\n\n' "$SECRET" >"$CAN_TMP/blank-line-patterns"
expect_ok   "scan: blank pattern line is 2"    is_rc 2 canary_scan "$CAN_TMP/blank-line-patterns" "$CAN_TMP/clean"
printf 'short\n' >"$CAN_TMP/short-patterns"
expect_ok   "scan: short pattern is 2"         is_rc 2 canary_scan "$CAN_TMP/short-patterns" "$CAN_TMP/raw"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "scan: unreadable tree is 2"       sh -c 'd="$1/locked"; mkdir -p "$d"; printf "%s" "$3" >"$d/f"; chmod 000 "$d/f"; rc=0; (. "$2"; canary_scan "$1/pat" "$d") >/dev/null 2>&1 || rc=$?; chmod 600 "$d/f"; [ "$(id -u)" = 0 ] || [ "$rc" = 2 ]' _ "$CAN_TMP" "$HERE/canary.sh" "$SECRET"

# Binary canaries: a derived key is bytes. BINHEX holds a NUL (the first
# byte) and a newline (the second); the fixtures are written with printf octal
# escapes of their own, so the cases do not lean on the function they test.
BINHEX=000a4142434445464748494a4b4c4d4e4f505152
BINHEX2=ff0d01020304050607080910111213141516171819
# bin_fixture <file>: the bytes of BINHEX.
# shellcheck disable=SC2329 # called by name below
bin_fixture() { printf '\000\012ABCDEFGHIJKLMNOPQR' >"$1"; }

grp canary_bytes_variants
bv_count() { canary_bytes_variants "$1" | wc -l | tr -d ' '; }
# shellcheck disable=SC2329 # called by name through expect_ok
bv_has() { canary_bytes_variants "$1" | grep -q -x -F -- "$2"; }
expect_ok   "bytes variants: seven text spellings"    test "$(bv_count "$BINHEX")" = 7
expect_ok   "bytes variants: lower hex"               bv_has "$BINHEX" "$BINHEX"
expect_ok   "bytes variants: upper hex"               bv_has "$BINHEX" 000A4142434445464748494A4B4C4D4E4F505152
expect_ok   "bytes variants: upper-case input gives the same forms" test "$(canary_bytes_variants 000A4142434445464748494A4B4C4D4E4F505152)" = "$(canary_bytes_variants "$BINHEX")"
expect_ok   "bytes variants: decimal list"            bv_has "$BINHEX" "0, 10, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82"
expect_ok   "bytes variants: hex list"                bv_has "$BINHEX" "0, a, 41, 42, 43, 44, 45, 46, 47, 48, 49, 4a, 4b, 4c, 4d, 4e, 4f, 50, 51, 52"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "bytes variants: no empty line"           sh -c '. "$1"; ! canary_bytes_variants "$2" | grep -q "^$"' _ "$HERE/canary.sh" "$BINHEX"
expect_ok   "bytes variants: empty is 2"              is_rc 2 canary_bytes_variants ""
expect_ok   "bytes variants: not hex is 2"            is_rc 2 canary_bytes_variants 0123456789abcdef0123456789abcdeg
expect_ok   "bytes variants: odd digits is 2"         is_rc 2 canary_bytes_variants 0123456789abcdef0123456789abcdef0
expect_ok   "bytes variants: 15 bytes is 2"           is_rc 2 canary_bytes_variants 0123456789abcdef0123456789ab
expect_ok   "bytes variants: 16 bytes is 0"           is_rc 0 canary_bytes_variants 0123456789abcdef0123456789abcdef
expect_ok   "bytes variants: a refusal prints no secret" test -z "$(canary_bytes_variants 0123456789abcdef0123456789abcdeg 2>&1 | grep -F 0123456789abcdef)"
# The text forms of the bytes are found by the ordinary scan, at every alignment.
canary_bytes_patterns_file "$CAN_TMP/bpat" "$CAN_TMP/braw" "$BINHEX" "$BINHEX2" || bad "bytes patterns file"
mkdir -p "$CAN_TMP/bclean" "$CAN_TMP/bhexlo" "$CAN_TMP/bhexup" "$CAN_TMP/bb64a" "$CAN_TMP/bb64b" "$CAN_TMP/bb64c" "$CAN_TMP/bdec" "$CAN_TMP/bhexlist" "$CAN_TMP/braw1" "$CAN_TMP/braw2" "$CAN_TMP/bnear" "$CAN_TMP/bsplit"
printf 'nothing here\n' >"$CAN_TMP/bclean/a"; head -c 4096 /dev/zero >"$CAN_TMP/bclean/zeros"
printf 'k=%s' "$BINHEX" >"$CAN_TMP/bhexlo/f"
printf 'k=%s' 000A4142434445464748494A4B4C4D4E4F505152 >"$CAN_TMP/bhexup/f"
{ printf 'ab'; bin_fixture /dev/stdout; printf 'cd'; } | base64 | tr -d '\n' >"$CAN_TMP/bb64a/f"
{ printf 'a'; bin_fixture /dev/stdout; printf 'cd'; } | base64 | tr -d '\n' >"$CAN_TMP/bb64b/f"
{ bin_fixture /dev/stdout; printf 'cd'; } | base64 | tr -d '\n' >"$CAN_TMP/bb64c/f"
printf '[9, 0, 10, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 9]' >"$CAN_TMP/bdec/f"
printf '[9, 0, a, 41, 42, 43, 44, 45, 46, 47, 48, 49, 4a, 4b, 4c, 4d, 4e, 4f, 50, 51, 52, 9]' >"$CAN_TMP/bhexlist/f"
expect_ok   "bytes text forms: clean is 0"            is_rc 0 canary_scan "$CAN_TMP/bpat" "$CAN_TMP/bclean"
expect_ok   "bytes text forms: lower hex is 1"        is_rc 1 canary_scan "$CAN_TMP/bpat" "$CAN_TMP/bhexlo"
expect_ok   "bytes text forms: upper hex is 1"        is_rc 1 canary_scan "$CAN_TMP/bpat" "$CAN_TMP/bhexup"
expect_ok   "bytes text forms: base64 alignment 2 is 1" is_rc 1 canary_scan "$CAN_TMP/bpat" "$CAN_TMP/bb64a"
expect_ok   "bytes text forms: base64 alignment 1 is 1" is_rc 1 canary_scan "$CAN_TMP/bpat" "$CAN_TMP/bb64b"
expect_ok   "bytes text forms: base64 alignment 0 is 1" is_rc 1 canary_scan "$CAN_TMP/bpat" "$CAN_TMP/bb64c"
expect_ok   "bytes text forms: Debug decimal list is 1" is_rc 1 canary_scan "$CAN_TMP/bpat" "$CAN_TMP/bdec"
expect_ok   "bytes text forms: Debug hex list is 1"   is_rc 1 canary_scan "$CAN_TMP/bpat" "$CAN_TMP/bhexlist"
expect_ok   "bytes patterns: two secrets, fourteen lines" test "$(wc -l <"$CAN_TMP/bpat" | tr -d ' ')" = 14
expect_ok   "bytes patterns: raw file has one line per secret" test "$(wc -l <"$CAN_TMP/braw" | tr -d ' ')" = 2
expect_ok   "bytes patterns: no secrets is 2"         is_rc 2 canary_bytes_patterns_file "$CAN_TMP/x1" "$CAN_TMP/x2"
expect_ok   "bytes patterns: a bad secret is 2"       is_rc 2 canary_bytes_patterns_file "$CAN_TMP/x1" "$CAN_TMP/x2" "$BINHEX" short
expect_ok   "bytes patterns: no output file is 2"     is_rc 2 canary_bytes_patterns_file "" "" "$BINHEX"

grp canary_scan_raw
expect_ok   "raw pattern: spaced lower hex"           test "$(canary_bytes_raw_pattern "$BINHEX")" = "00 0a 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f 50 51 52"
{ head -c 64 /dev/zero; bin_fixture /dev/stdout; head -c 64 /dev/zero; } >"$CAN_TMP/braw1/leak.db"
{ printf 'header\n'; printf '\377\015\001\002\003\004\005\006\007\010\011\020\021\022\023\024\025\026\027\030\031'; printf 'trailer'; } >"$CAN_TMP/braw2/leak.bin"
# One byte off (0x52 became 0x53) and the right bytes with a gap in the middle.
printf '\000\012ABCDEFGHIJKLMNOPQS' >"$CAN_TMP/bnear/near.bin"
printf '\000\012ABCDEFGHIJ\000KLMNOPQR' >"$CAN_TMP/bsplit/split.bin"
expect_ok   "raw scan: clean tree is 0"               is_rc 0 canary_scan_raw "$CAN_TMP/braw" "$CAN_TMP/bclean"
expect_ok   "raw scan: bytes with a NUL and a newline are found" is_rc 1 canary_scan_raw "$CAN_TMP/braw" "$CAN_TMP/braw1"
expect_ok   "raw scan: the second secret is found"    is_rc 1 canary_scan_raw "$CAN_TMP/braw" "$CAN_TMP/braw2"
expect_ok   "raw scan: one byte off is 0"             is_rc 0 canary_scan_raw "$CAN_TMP/braw" "$CAN_TMP/bnear"
expect_ok   "raw scan: a gap in the middle is 0"      is_rc 0 canary_scan_raw "$CAN_TMP/braw" "$CAN_TMP/bsplit"
expect_ok   "raw scan: names the leaking file"        prints_only "$CAN_TMP/braw1/leak.db" canary_scan_raw "$CAN_TMP/braw" "$CAN_TMP/braw1"
expect_ok   "raw scan: a single file path"            is_rc 1 canary_scan_raw "$CAN_TMP/braw" "$CAN_TMP/braw1/leak.db"
expect_ok   "raw scan: leak only in the last path"    is_rc 1 canary_scan_raw "$CAN_TMP/braw" "$CAN_TMP/bclean" "$CAN_TMP/braw2"
expect_ok   "raw scan: no paths is 2"                 is_rc 2 canary_scan_raw "$CAN_TMP/braw"
expect_ok   "raw scan: missing path is 2"             is_rc 2 canary_scan_raw "$CAN_TMP/braw" "$CAN_TMP/bclean" "$CAN_TMP/does-not-exist"
expect_ok   "raw scan: missing patterns is 2"         is_rc 2 canary_scan_raw "$CAN_TMP/no-raw-patterns" "$CAN_TMP/bclean"
expect_ok   "raw scan: empty patterns is 2"           is_rc 2 canary_scan_raw "$CAN_TMP/empty-patterns" "$CAN_TMP/braw1"
printf '%s\n' "$BINHEX" >"$CAN_TMP/unspaced-patterns"
expect_ok   "raw scan: unspaced hex line is 2"        is_rc 2 canary_scan_raw "$CAN_TMP/unspaced-patterns" "$CAN_TMP/braw1"
printf '00 0a 41 42\n' >"$CAN_TMP/short-raw-patterns"
expect_ok   "raw scan: short line is 2"               is_rc 2 canary_scan_raw "$CAN_TMP/short-raw-patterns" "$CAN_TMP/braw1"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "raw scan: unreadable file is 2"          sh -c 'd="$1/rawlocked"; mkdir -p "$d"; printf "x" >"$d/f"; chmod 000 "$d/f"; rc=0; (. "$2"; canary_scan_raw "$3" "$d") >/dev/null 2>&1 || rc=$?; chmod 600 "$d/f"; [ "$(id -u)" = 0 ] || [ "$rc" = 2 ]' _ "$CAN_TMP" "$HERE/canary.sh" "$CAN_TMP/braw"

grp canary_scan_all
expect_ok   "scan all: clean tree is 0"               is_rc 0 canary_scan_all "$CAN_TMP/bpat" "$CAN_TMP/braw" "$CAN_TMP/bclean"
expect_ok   "scan all: a raw-only leak is 1"          is_rc 1 canary_scan_all "$CAN_TMP/bpat" "$CAN_TMP/braw" "$CAN_TMP/braw1"
expect_ok   "scan all: a text-only leak is 1"         is_rc 1 canary_scan_all "$CAN_TMP/bpat" "$CAN_TMP/braw" "$CAN_TMP/bhexup"
expect_ok   "scan all: names the files of both kinds" prints_only "$CAN_TMP/bhexup/f${nl}$CAN_TMP/braw1/leak.db" canary_scan_all "$CAN_TMP/bpat" "$CAN_TMP/braw" "$CAN_TMP/braw1" "$CAN_TMP/bhexup"
expect_ok   "scan all: a refused raw file is 2"       is_rc 2 canary_scan_all "$CAN_TMP/bpat" "$CAN_TMP/empty-patterns" "$CAN_TMP/bclean"
expect_ok   "scan all: a refused text file is 2"      is_rc 2 canary_scan_all "$CAN_TMP/empty-patterns" "$CAN_TMP/braw" "$CAN_TMP/braw1"
expect_ok   "scan all: no paths is 2"                 is_rc 2 canary_scan_all "$CAN_TMP/bpat" "$CAN_TMP/braw"

grp canary_blob
# Two copies of a node's /data: a database with content, a file that never changes.
mkdir -p "$CAN_TMP/blob-before" "$CAN_TMP/blob-after" "$CAN_TMP/blob-grown" "$CAN_TMP/blob-zero-grown" "$CAN_TMP/blob-wiped" "$CAN_TMP/blob-new-file" "$CAN_TMP/blob-over" "$CAN_TMP/blob-empty"
head -c 4096 /dev/zero | tr '\000' 'h' >"$CAN_TMP/blob-before/store.db"
head -c 2048 /dev/zero >>"$CAN_TMP/blob-before/store.db"
printf 'status\n' >"$CAN_TMP/blob-before/node-status.txt"
cp "$CAN_TMP/blob-before/store.db" "$CAN_TMP/blob-before/node-status.txt" "$CAN_TMP/blob-after/"
cp "$CAN_TMP/blob-before/store.db" "$CAN_TMP/blob-before/node-status.txt" "$CAN_TMP/blob-grown/"
head -c 5000 /dev/zero | tr '\000' 'b' >>"$CAN_TMP/blob-grown/store.db"
cp "$CAN_TMP/blob-before/store.db" "$CAN_TMP/blob-before/node-status.txt" "$CAN_TMP/blob-zero-grown/"
head -c 9000 /dev/zero >>"$CAN_TMP/blob-zero-grown/store.db"
cp "$CAN_TMP/blob-before/node-status.txt" "$CAN_TMP/blob-wiped/"
head -c 6144 /dev/zero >"$CAN_TMP/blob-wiped/store.db"
cp "$CAN_TMP/blob-before/store.db" "$CAN_TMP/blob-before/node-status.txt" "$CAN_TMP/blob-new-file/"
head -c 3000 /dev/zero | tr '\000' 'n' >"$CAN_TMP/blob-new-file/mailbox.db"
# The new blob goes into the zeroed tail of the old size (an overwrite, no growth).
{ head -c 4096 /dev/zero | tr '\000' 'h'; head -c 2048 /dev/zero | tr '\000' 'o'; } >"$CAN_TMP/blob-over/store.db"
cp "$CAN_TMP/blob-before/node-status.txt" "$CAN_TMP/blob-over/"
expect_ok   "blob: no change is zero new bytes"       test "$(canary_new_bytes "$CAN_TMP/blob-before" "$CAN_TMP/blob-after")" = 0
expect_ok   "blob: appended content is counted"       test "$(canary_new_bytes "$CAN_TMP/blob-before" "$CAN_TMP/blob-grown")" = 5000
expect_ok   "blob: appended zeros are not counted"    test "$(canary_new_bytes "$CAN_TMP/blob-before" "$CAN_TMP/blob-zero-grown")" = 0
expect_ok   "blob: overwritten zeros are counted"     test "$(canary_new_bytes "$CAN_TMP/blob-before" "$CAN_TMP/blob-over")" = 2048
expect_ok   "blob: a new file is counted"             test "$(canary_new_bytes "$CAN_TMP/blob-before" "$CAN_TMP/blob-new-file")" = 3000
expect_ok   "blob: a wiped store adds nothing"        test "$(canary_new_bytes "$CAN_TMP/blob-before" "$CAN_TMP/blob-wiped")" = 0
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "blob: an unreadable file is 2"           sh -c 'd="$1/blob-locked"; mkdir -p "$d"; printf x >"$d/f"; chmod 000 "$d/f"; [ "$(id -u)" != 0 ] || { echo "an unreadable file cannot be proven as root" >&2; exit 1; }; rc=0; (. "$2"; canary_new_bytes "$1/blob-before" "$d") >/dev/null 2>"$1/blob-err" || rc=$?; chmod 600 "$d/f"; [ "$rc" = 2 ] || exit 1; grep -q "canary_new_bytes: cmp failed: cmp:" "$1/blob-err"' _ "$CAN_TMP" "$HERE/canary.sh"
expect_ok   "blob: found at the minimum"              is_rc 0 ck_blob_stored "$CAN_TMP/blob-before" "$CAN_TMP/blob-grown" 5000
expect_ok   "blob: found by overwrite"                is_rc 0 ck_blob_stored "$CAN_TMP/blob-before" "$CAN_TMP/blob-over" 2000
expect_ok   "blob: one byte under the minimum is 1"   is_rc 1 ck_blob_stored "$CAN_TMP/blob-before" "$CAN_TMP/blob-grown" 5001
expect_ok   "blob: nothing sent is 1"                 is_rc 1 ck_blob_stored "$CAN_TMP/blob-before" "$CAN_TMP/blob-after" 1000
expect_ok   "blob: zero growth is not a blob (1)"     is_rc 1 ck_blob_stored "$CAN_TMP/blob-before" "$CAN_TMP/blob-zero-grown" 1000
expect_ok   "blob: a deleted blob is 1"               is_rc 1 ck_blob_stored "$CAN_TMP/blob-grown" "$CAN_TMP/blob-wiped" 1000
expect_ok   "blob: a missing before directory is 2"   is_rc 2 ck_blob_stored "$CAN_TMP/blob-none" "$CAN_TMP/blob-grown" 1000
expect_ok   "blob: a missing after directory is 2"    is_rc 2 ck_blob_stored "$CAN_TMP/blob-before" "$CAN_TMP/blob-none" 1000
expect_ok   "blob: an after directory with no file is 2" is_rc 2 ck_blob_stored "$CAN_TMP/blob-before" "$CAN_TMP/blob-empty" 1000
expect_ok   "blob: minimum 0 is 2"                    is_rc 2 ck_blob_stored "$CAN_TMP/blob-before" "$CAN_TMP/blob-grown" 0
expect_ok   "blob: no minimum is 2"                   is_rc 2 ck_blob_stored "$CAN_TMP/blob-before" "$CAN_TMP/blob-grown"
expect_ok   "blob: a text minimum is 2"               is_rc 2 ck_blob_stored "$CAN_TMP/blob-before" "$CAN_TMP/blob-grown" 10k

# What the confirm removed: the blob of the copy before the confirm (blob-grown)
# is not in the copy after it (blob-before holds none of it).
expect_ok   "blob removed: the stored copy over the confirmed one" is_rc 0 ck_blob_removed "$CAN_TMP/blob-grown" "$CAN_TMP/blob-before" 5000
expect_ok   "blob removed: one byte under the minimum is 1"      is_rc 1 ck_blob_removed "$CAN_TMP/blob-grown" "$CAN_TMP/blob-before" 5001
expect_ok   "blob removed: nothing confirmed away is 1"          is_rc 1 ck_blob_removed "$CAN_TMP/blob-after" "$CAN_TMP/blob-before" 1000
expect_ok   "blob removed: unrelated churn that stays is 1"      is_rc 1 ck_blob_removed "$CAN_TMP/blob-grown" "$CAN_TMP/blob-grown" 1000
expect_ok   "blob removed: wiped by the confirm is found"        is_rc 0 ck_blob_removed "$CAN_TMP/blob-grown" "$CAN_TMP/blob-wiped" 1000
expect_ok   "blob removed: a missing directory is 2"             is_rc 2 ck_blob_removed "$CAN_TMP/blob-grown" "$CAN_TMP/blob-none" 1000
expect_ok   "blob removed: minimum 0 is 2"                       is_rc 2 ck_blob_removed "$CAN_TMP/blob-grown" "$CAN_TMP/blob-before" 0

grp canary_journal
mkdir -p "$CAN_TMP/jr-clean/sub" "$CAN_TMP/jr-hot/sub" "$CAN_TMP/jr-other/sub"
printf 'db\n' >"$CAN_TMP/jr-clean/mailbox.db"
printf 'db\n' >"$CAN_TMP/jr-hot/mailbox.db"; printf 'j\n' >"$CAN_TMP/jr-hot/sub/mailbox.db-journal"
printf 'db\n' >"$CAN_TMP/jr-other/mailbox.db"; printf 'x\n' >"$CAN_TMP/jr-other/journal.txt"; printf 'x\n' >"$CAN_TMP/jr-other/sub/db-journals"
expect_ok   "journal: a clean copy is 0"                is_rc 0 ck_no_hot_journal "$CAN_TMP/jr-clean"
expect_ok   "journal: a nested -journal file is 1"      is_rc 1 ck_no_hot_journal "$CAN_TMP/jr-hot"
expect_ok   "journal: names the file"                   prints_only "$CAN_TMP/jr-hot/sub/mailbox.db-journal" ck_no_hot_journal "$CAN_TMP/jr-hot"
expect_ok   "journal: look-alike names are 0"           is_rc 0 ck_no_hot_journal "$CAN_TMP/jr-other"
expect_ok   "journal: a missing directory is 2"         is_rc 2 ck_no_hot_journal "$CAN_TMP/jr-none"
expect_ok   "journal: no argument is 2"                 is_rc 2 ck_no_hot_journal

grp canary_oracle
# shellcheck disable=SC2034 # read by canary_derive_oracle
CANARY_ORACLE="$HERE/derive_oracle.py"
VEC_SRC="$HERE/../../crates/crypto-primitives/src/seed.rs"
# oracle_row_ok <seed> <identity okm> <clamped key> <history key>: the oracle
# reproduces the first three values of the row.
# shellcheck disable=SC2329 # called by name through expect_ok and expect_fail
oracle_row_ok() {
  ora_out=$(canary_derive_oracle "$1") || return 1
  [ "$(printf '%s\n' "$ora_out" | sed -n 1p)" = "$2" ] || return 1
  [ "$(printf '%s\n' "$ora_out" | sed -n 2p)" = "$3" ] || return 1
  [ "$(printf '%s\n' "$ora_out" | sed -n 3p)" = "$4" ]
}
vec_rows=$(canary_vector_rows "$VEC_SRC") || { bad "oracle: the vector table of seed.rs has no 3 complete rows"; vec_rows=""; }
expect_ok   "oracle: the table of seed.rs has 3 rows"         test "$(printf '%s\n' "$vec_rows" | wc -l | tr -d ' ')" = 3
vec_n=0
while IFS=' ' read -r vr_seed vr_okm vr_key vr_hist; do
  [ -n "$vr_seed" ] || continue
  vec_n=$((vec_n + 1))
  expect_ok "oracle: ADR 0001 2.4 vector $vec_n (identity output, clamped key, history key)" oracle_row_ok "$vr_seed" "$vr_okm" "$vr_key" "$vr_hist"
  if [ "$vec_n" = 1 ]; then vec1_seed=$vr_seed; fi
done <<EOF
$vec_rows
EOF
expect_ok   "oracle: the CANARY_VECTOR_* constants are the oracle's values for CANARY_VECTOR_SEED" oracle_row_ok "$CANARY_VECTOR_SEED" "$CANARY_VECTOR_IDENTITY_OKM" "$CANARY_VECTOR_IDENTITY_KEY" "$CANARY_VECTOR_HISTORY_KEY"
expect_ok   "oracle: CANARY_VECTOR_SEED is vector 1 of the table" test "$CANARY_VECTOR_SEED" = "${vec1_seed:-none}"
expect_ok   "oracle: CANARY_VECTOR_SEED is the seed of the test mothers" grep -q -F "b\"$CANARY_VECTOR_SEED\"" "$HERE/../../crates/crypto/src/mothers.rs"
# The identity-pq xi: the value `openssl kdf` computed for the seed of the
# identity_pq known-answer tests (crates/crypto/tests/vectors/ml_dsa_87).
PQ_SEED=0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr
PQ_XI=$(sed -n 's/^xi = //p' "$HERE/../../crates/crypto/tests/vectors/ml_dsa_87/openssl_frozen.txt")
expect_ok   "oracle: the xi of the identity_pq vectors (computed by openssl kdf)" test "$(canary_derive_oracle "$PQ_SEED" | sed -n 4p)" = "${PQ_XI:-none}"
expect_ok   "oracle: four lines of 64 hex digits" test "$(canary_derive_oracle "$PQ_SEED" | grep -c -E '^[0-9a-f]{64}$')" = 4
# A copy of the oracle without the clamping must fail vector 1: the check on the
# clamped key has teeth (the clamping of vector 1 changes byte 31).
sed 's/out\[31\] &= 127/out[31] \&= 255/' "$HERE/derive_oracle.py" >"$CAN_TMP/oracle-noclamp.py"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_fail "oracle: a copy that does not clamp is refused"  sh -c '. "$1"; CANARY_ORACLE="$2"; canary_derive_oracle "$3" | sed -n 2p | grep -q -x "$4"' _ "$HERE/canary.sh" "$CAN_TMP/oracle-noclamp.py" "$CANARY_VECTOR_SEED" "$CANARY_VECTOR_IDENTITY_KEY"
sed 's/pigeon.history.v1/pigeon.history.v2/' "$HERE/derive_oracle.py" >"$CAN_TMP/oracle-label.py"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_fail "oracle: a copy with another label is refused"   sh -c '. "$1"; CANARY_ORACLE="$2"; canary_derive_oracle "$3" | sed -n 3p | grep -q -x "$4"' _ "$HERE/canary.sh" "$CAN_TMP/oracle-label.py" "$CANARY_VECTOR_SEED" "$CANARY_VECTOR_HISTORY_KEY"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "oracle: the patched copies were really patched" sh -c '! cmp -s "$1" "$2" && ! cmp -s "$1" "$3"' _ "$HERE/derive_oracle.py" "$CAN_TMP/oracle-noclamp.py" "$CAN_TMP/oracle-label.py"
# Refusals: nothing on stdout, exit 2, no character of the input in the message.
expect_ok   "oracle: a short seed is 2"          is_rc 2 canary_derive_oracle "abcdefghij"
expect_ok   "oracle: an empty seed is 2"         is_rc 2 canary_derive_oracle ""
expect_ok   "oracle: 63 characters is 2"         is_rc 2 canary_derive_oracle "${CANARY_VECTOR_SEED%?}"
expect_ok   "oracle: 65 characters is 2"         is_rc 2 canary_derive_oracle "${CANARY_VECTOR_SEED}0"
expect_ok   "oracle: an upper-case seed is 2"    is_rc 2 canary_derive_oracle "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ01"
expect_ok   "oracle: a trailing space is 2"      is_rc 2 canary_derive_oracle "$CANARY_VECTOR_SEED "
expect_ok   "oracle: two lines are 2"            is_rc 2 canary_derive_oracle "${CANARY_VECTOR_SEED}${nl}${CANARY_VECTOR_SEED}"
expect_ok   "oracle: a refusal prints no seed"   test -z "$(canary_derive_oracle "${CANARY_VECTOR_SEED}0" 2>&1 | grep -F abcdefghijklmnop)"
expect_ok   "oracle: the seed is read from standard input only (it ignores arguments)" test "$(printf '%s\n' "$CANARY_VECTOR_SEED" | python3 -I "$HERE/derive_oracle.py" "$PQ_SEED" | sed -n 1p)" = "$CANARY_VECTOR_IDENTITY_OKM"
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "oracle: a missing script is 2"      sh -c '. "$1"; CANARY_ORACLE="$2"; canary_derive_oracle "$3" >/dev/null 2>&1; [ "$?" = 2 ]' _ "$HERE/canary.sh" "$CAN_TMP/no-such-oracle.py" "$CANARY_VECTOR_SEED"

grp canary_vectors
expect_ok   "vectors: an unreadable source is 2"         is_rc 2 canary_vector_rows "$CAN_TMP/no-such-source.rs"
printf '    seed: "aaaa",\n    identity_okm: "bbbb",\n    clamped_key: "cccc",\n    history_okm: "dddd",\n' >"$CAN_TMP/one-row.rs"
expect_ok   "vectors: a table of one row is 1"           is_rc 1 canary_vector_rows "$CAN_TMP/one-row.rs"
expect_ok   "vectors: rows are in table order"           test "$(canary_vector_rows "$VEC_SRC" | cut -d' ' -f1 | sed -n 3p)" = 0000000000000000000000000000000000000000000000000000000000000000
expect_ok   "vectors: a row keeps its own fields together" test "$(canary_vector_rows "$VEC_SRC" | sed -n 2p | cut -d' ' -f2)" = a5d3e33ee83b66cd7e06cf1022b965b9ec68f9af2cf9562c9ee3fed898683e7d
# shellcheck disable=SC2016 # the single-quoted text is the script of the inner sh -c
expect_ok   "vectors: each constant is 32 bytes of hex"  sh -c 'for v in "$@"; do printf "%s" "$v" | grep -q -E "^[0-9a-f]{64}$" || exit 1; done' _ "$CANARY_VECTOR_IDENTITY_OKM" "$CANARY_VECTOR_IDENTITY_KEY" "$CANARY_VECTOR_HISTORY_KEY"

grp listen_addr
good_listen="LISTEN /ip4/10.231.77.2/tcp/4001/p2p/12D3KooWAbc123"
quic_listen="LISTEN /ip4/10.231.77.2/udp/4001/quic-v1/p2p/12D3KooWAbc123"
loop_listen="LISTEN /ip4/127.0.0.1/tcp/4001/p2p/12D3KooWAbc123"
expect_ok   "listen: plain line"              test "$(node_listen_addr "$good_listen" 4001)" = "/ip4/10.231.77.2/tcp/4001/p2p/12D3KooWAbc123"
expect_ok   "listen: skips quic and loopback" test "$(node_listen_addr "$quic_listen${nl}$loop_listen${nl}$good_listen" 4001)" = "/ip4/10.231.77.2/tcp/4001/p2p/12D3KooWAbc123"
expect_fail "listen: empty"                   quiet node_listen_addr "" 4001
expect_fail "listen: quic only"               quiet node_listen_addr "$quic_listen" 4001
expect_fail "listen: loopback only"           quiet node_listen_addr "$loop_listen" 4001
expect_fail "listen: other port"              quiet node_listen_addr "$good_listen" 4002
expect_fail "listen: no peer suffix"          quiet node_listen_addr "LISTEN /ip4/10.231.77.2/tcp/4001" 4001
expect_fail "listen: not a LISTEN line"       quiet node_listen_addr "listening /ip4/10.231.77.2/tcp/4001/p2p/12D3KooWAbc123" 4001
expect_fail "listen: log text"                quiet node_listen_addr "INFO LISTEN /ip4/10.231.77.2/tcp/4001/p2p/12D3KooWAbc123" 4001
expect_fail "listen: no port"                 quiet node_listen_addr "$good_listen" ""
expect_fail "listen: non-numeric port"        quiet node_listen_addr "$good_listen" "40.1"

grp tcp_listen
tcp1="LISTEN /ip4/10.231.77.2/tcp/4001/p2p/12D3KooWAbc123"
tcp2="LISTEN /ip4/172.18.0.5/tcp/4001/p2p/12D3KooWAbc123"
tcp6="LISTEN /ip6/fd00::5/tcp/4001/p2p/12D3KooWAbc123"
quic1="LISTEN /ip4/10.231.77.2/udp/4001/quic-v1/p2p/12D3KooWAbc123"
cr=$(printf '\r')
expect_ok   "tcp listen: one ip4 line"            ck_tcp_listen_ok "$tcp1"
expect_ok   "tcp listen: two interfaces"          ck_tcp_listen_ok "$tcp1${nl}$tcp2"
expect_ok   "tcp listen: an ip6 line"             ck_tcp_listen_ok "$tcp6"
expect_ok   "tcp listen: a line ending in CR"     ck_tcp_listen_ok "$tcp1$cr"
expect_fail "tcp listen: empty"                   ck_tcp_listen_ok ""
expect_fail "tcp listen: one quic-v1 line"        ck_tcp_listen_ok "$quic1"
expect_fail "tcp listen: tcp then quic-v1"        ck_tcp_listen_ok "$tcp1${nl}$quic1"
expect_fail "tcp listen: quic-v1 then tcp"        ck_tcp_listen_ok "$quic1${nl}$tcp1"
expect_fail "tcp listen: tcp then udp quic draft-29" ck_tcp_listen_ok "$tcp1${nl}LISTEN /ip4/10.231.77.2/udp/4001/quic/p2p/12D3KooWAbc123"
expect_fail "tcp listen: ip6 udp quic-v1"         ck_tcp_listen_ok "LISTEN /ip6/fd00::5/udp/4001/quic-v1/p2p/12D3KooWAbc123"
expect_fail "tcp listen: bare udp"                ck_tcp_listen_ok "$tcp1${nl}LISTEN /ip4/10.231.77.2/udp/4001/p2p/12D3KooWAbc123"
expect_fail "tcp listen: webrtc-direct"           ck_tcp_listen_ok "$tcp1${nl}LISTEN /ip4/10.231.77.2/udp/4001/webrtc-direct/p2p/12D3KooWAbc123"
expect_fail "tcp listen: tcp line then a quic-v1 line ending in CR" ck_tcp_listen_ok "$tcp1${nl}$quic1$cr"
expect_fail "tcp listen: a compose log prefix"    ck_tcp_listen_ok "node1  | $tcp1"
expect_fail "tcp listen: LISTEN without address"  ck_tcp_listen_ok "LISTEN"
expect_fail "tcp listen: tcp without peer id"     ck_tcp_listen_ok "LISTEN /ip4/10.231.77.2/tcp/4001"
expect_fail "tcp listen: an extra field"          ck_tcp_listen_ok "$tcp1 extra"
expect_fail "tcp listen: a text line"             ck_tcp_listen_ok "$tcp1${nl}the node is up"
expect_fail "tcp listen: a blank line between"    ck_tcp_listen_ok "$tcp1${nl}${nl}$tcp2"

grp listen_env
expect_ok   "listen env: one tcp"                 ck_listen_env_tcp_ok "/ip4/0.0.0.0/tcp/4001"
expect_ok   "listen env: two tcp"                 ck_listen_env_tcp_ok "/ip4/0.0.0.0/tcp/4001,/ip6/::/tcp/4001"
expect_fail "listen env: unset or empty"          ck_listen_env_tcp_ok ""
expect_fail "listen env: tcp then quic-v1"        ck_listen_env_tcp_ok "/ip4/0.0.0.0/tcp/4001,/ip4/0.0.0.0/udp/4001/quic-v1"
expect_fail "listen env: quic-v1 first"           ck_listen_env_tcp_ok "/ip4/0.0.0.0/udp/4001/quic-v1,/ip4/0.0.0.0/tcp/4001"
expect_fail "listen env: udp only"                ck_listen_env_tcp_ok "/ip4/0.0.0.0/udp/4001"
expect_fail "listen env: a trailing comma"        ck_listen_env_tcp_ok "/ip4/0.0.0.0/tcp/4001,"
expect_fail "listen env: a second line"           ck_listen_env_tcp_ok "/ip4/0.0.0.0/tcp/4001${nl}/ip4/0.0.0.0/udp/4001/quic-v1"

grp kept_profile
kept_ok="the list the node serves revokes this device's key; the profile at /profile/a.db is kept: leave the file where it is and, with the same --profile and --node, settle it with \`recover --finish\` or \`recover --give-up\`, or with \`recover --resume\`"
expect_ok   "kept profile: the current wording"   ck_kept_profile_refusal_ok "$kept_ok"
expect_fail "kept profile: empty"                 ck_kept_profile_refusal_ok ""
expect_fail "kept profile: the older wording"     ck_kept_profile_refusal_ok "the profile at /profile/a.db is unconfirmed and is kept; \`recover --finish\` or \`recover --give-up\`"
expect_fail "kept profile: no way to settle"      ck_kept_profile_refusal_ok "the profile at /profile/a.db is kept: leave the file where it is"
expect_fail "kept profile: only --finish"         ck_kept_profile_refusal_ok "the profile at /profile/a.db is kept: leave the file where it is; \`recover --finish\`"
expect_fail "kept profile: a removal advice"      ck_kept_profile_refusal_ok "$kept_ok; remove the file"
expect_fail "kept profile: recover again"         ck_kept_profile_refusal_ok "$kept_ok; recover again"
expect_fail "kept profile: the profile is gone"   ck_kept_profile_refusal_ok "the profile was removed; \`recover --finish\` \`recover --give-up\`"

grp payload_match
expect_ok   "match: the line"                 ck_payload_match_ok "payload matches"
expect_ok   "match: among other lines"        ck_payload_match_ok "log${nl}payload matches${nl}more"
expect_fail "match: empty"                    ck_payload_match_ok ""
expect_fail "match: mismatch"                 ck_payload_match_ok "payload mismatch"
expect_fail "match: negated"                  ck_payload_match_ok "no payload matches"
expect_fail "match: suffix"                   ck_payload_match_ok "payload matches!"
expect_fail "match: upper case"               ck_payload_match_ok "PAYLOAD MATCHES"

grp profile_files
# A profile volume copy must hold both files with content before the canary scan
# of the profile place means anything.
mkdir -p "$CAN_TMP/prof-ok" "$CAN_TMP/prof-nodb" "$CAN_TMP/prof-nokey" "$CAN_TMP/prof-emptydb" "$CAN_TMP/prof-emptykey" "$CAN_TMP/prof-empty" "$CAN_TMP/prof-other"
printf 'db' >"$CAN_TMP/prof-ok/a.db";           printf 'key' >"$CAN_TMP/prof-ok/a.db.rootkey"
printf 'db' >"$CAN_TMP/prof-ok/plain.db";       printf 'key' >"$CAN_TMP/prof-ok/plain.db.rootkey"
printf 'key' >"$CAN_TMP/prof-nodb/a.db.rootkey"
printf 'db' >"$CAN_TMP/prof-nokey/a.db"
: >"$CAN_TMP/prof-emptydb/a.db";                printf 'key' >"$CAN_TMP/prof-emptydb/a.db.rootkey"
printf 'db' >"$CAN_TMP/prof-emptykey/a.db";     : >"$CAN_TMP/prof-emptykey/a.db.rootkey"
printf 'db' >"$CAN_TMP/prof-other/b.db";        printf 'key' >"$CAN_TMP/prof-other/b.db.rootkey"
expect_ok   "profile: both files with content" ck_profile_files_ok "$CAN_TMP/prof-ok" a.db
expect_fail "profile: database missing"        quiet ck_profile_files_ok "$CAN_TMP/prof-nodb" a.db
expect_fail "profile: key file missing"        quiet ck_profile_files_ok "$CAN_TMP/prof-nokey" a.db
expect_fail "profile: database empty"          quiet ck_profile_files_ok "$CAN_TMP/prof-emptydb" a.db
expect_fail "profile: key file empty"          quiet ck_profile_files_ok "$CAN_TMP/prof-emptykey" a.db
expect_fail "profile: empty directory"         quiet ck_profile_files_ok "$CAN_TMP/prof-empty" a.db
expect_fail "profile: files of another name"   quiet ck_profile_files_ok "$CAN_TMP/prof-other" a.db
expect_fail "profile: missing directory"       quiet ck_profile_files_ok "$CAN_TMP/does-not-exist" a.db
expect_fail "profile: empty name"              rc_of ck_profile_files_ok "$CAN_TMP/prof-ok" ""
expect_fail "profile: name with a slash"       rc_of ck_profile_files_ok "$CAN_TMP/prof-ok" "../prof-ok/a.db"
expect_fail "profile: no arguments"            rc_of ck_profile_files_ok
# The name is a file name, validated before the directory is read: with the
# directory and the plain files present, these names are still refused.
expect_fail "profile: name '.' is refused"     rc_of ck_profile_files_ok "$CAN_TMP/prof-ok" "."
expect_fail "profile: name '..' is refused"    rc_of ck_profile_files_ok "$CAN_TMP/prof-ok" ".."
expect_fail "profile: name 'a/b' is refused"   rc_of ck_profile_files_ok "$CAN_TMP/prof-ok" "a/b"
expect_fail "profile: name '/abs' is refused"  rc_of ck_profile_files_ok "$CAN_TMP/prof-ok" "/abs"
expect_ok   "profile: plain name accepted"     ck_profile_files_ok "$CAN_TMP/prof-ok" "plain.db"
# profile_refused_says <directory> <name> <text>: non-zero with that text on
# stderr. A refusal that says nothing is a silent pass.
# shellcheck disable=SC2329 # called by name through expect_ok
profile_refused_says() {
  prs_dir=$1; prs_name=$2; prs_text=$3
  prs_rc=0
  prs_err=$(ck_profile_files_ok "$prs_dir" "$prs_name" 2>&1) || prs_rc=$?
  if [ "$prs_rc" -eq 0 ]; then return 1; fi
  printf '%s\n' "$prs_err" | grep -q -F -- "$prs_text"
}
expect_ok   "profile: '.' refusal says why"     profile_refused_says "$CAN_TMP/prof-ok" "." "not a profile file name"
expect_ok   "profile: '..' refusal says why"    profile_refused_says "$CAN_TMP/prof-ok" ".." "not a profile file name"
expect_ok   "profile: 'a/b' refusal says why"   profile_refused_says "$CAN_TMP/prof-ok" "a/b" "path separator"
expect_ok   "profile: '/abs' refusal says why"  profile_refused_says "$CAN_TMP/prof-ok" "/abs" "path separator"
# The name is refused before the directory is read: a missing directory must
# not turn into a silent failure of the name check.
expect_ok   "profile: name checked before directory" profile_refused_says "$CAN_TMP/does-not-exist" "a/b" "path separator"
# The scan reads a profile copy like any other tree: a planted seed in the
# database or key file is found, in a nested copy too, and clean files pass.
printf 'SQLite format 3 %s' "$SECRET" >"$CAN_TMP/prof-emptydb/a.db"
expect_ok   "profile scan: planted seed in the database is 1" is_rc 1 canary_scan "$CAN_TMP/pat" "$CAN_TMP/prof-emptydb"
expect_ok   "profile scan: clean profile is 0"                is_rc 0 canary_scan "$CAN_TMP/pat" "$CAN_TMP/prof-ok"

# AND-OR chains: `a AND b OR c` runs c when b fails, not only when a fails.
# Fixtures are assembled from the operator variables so that this file holds
# no chain itself (the scan below reads it too).
grp andor
AND='&&'
OR='||'
# shellcheck disable=SC2329 # called by name through expect_ok and expect_fail
andor_silent() {
  as_rc=0
  # shellcheck disable=SC2034 # the output is captured only to keep the run quiet
  as_out=$(ck_no_andor_chains "$1" 2>&1) || as_rc=$?
  return "$as_rc"
}
expect_ok   "andor plain and"            andor_silent "make $AND make install"
expect_ok   "andor plain or"             andor_silent "make $OR exit 1"
expect_ok   "andor if/else"              andor_silent "if make; then a; else b; fi"
expect_ok   "andor two lines"            andor_silent "a $AND b${nl}c $OR d"
expect_ok   "andor comment holds both"   andor_silent "# a $AND b $OR c${nl}make"
expect_ok   "andor continued or only"    andor_silent "make \\${nl}  $OR exit 1"
expect_fail "andor chain"                andor_silent "a $AND b $OR c"
expect_fail "andor chain or first"       andor_silent "a $OR b $AND c"
expect_fail "andor chain indented"       andor_silent "  if x; then${nl}    a $AND b $OR c${nl}  fi"
expect_fail "andor chain in command subst" andor_silent "echo \"\$([ -n \"\$c\" ] $AND ls $OR echo none)\""
expect_fail "andor chain continued"      andor_silent "a $AND b \\${nl}  $OR c"
expect_fail "andor chain after operator" andor_silent "a $AND${nl}  b $OR c"
expect_fail "andor chain before operator" andor_silent "a $AND b $OR${nl}  c"
expect_fail "andor empty text"           andor_silent ""
expect_fail "andor blank text"           andor_silent "  ${nl}${nl}"
expect_ok   "andor names the offender"   test "$(andor_chain_lines "ok${nl}  a $AND b \\${nl}  $OR c")" = "2: a $AND b $OR c"
# The real harness: no chain may remain in any e2e/harness/*.sh.
scanned=0
for f in "$HERE"/*.sh; do
  if [ ! -f "$f" ]; then bad "andor scan: no script matches $HERE/*.sh"; continue; fi
  scanned=$((scanned + 1))
  src=$(cat "$f") || { echo "selftest: cannot read $f" >&2; exit 2; }
  expect_ok "andor scan $(basename "$f")" andor_silent "$src"
done
if [ "$scanned" -lt 5 ]; then bad "andor scan: only $scanned scripts found in $HERE, expected at least 5"; fi
# The flow scripts hold the same shell and obey the same rule: every .sh of a
# flow directory, not only flow.sh (F01's flow.sh is split into sourced
# siblings, and code moved out of flow.sh must stay under the scan).
flow_scripts=0
for f in "$HERE"/../flows/*/*.sh; do
  if [ ! -f "$f" ]; then bad "andor scan: no flow script matches $HERE/../flows/*/*.sh"; continue; fi
  flow_scripts=$((flow_scripts + 1))
  src=$(cat "$f") || { echo "selftest: cannot read $f" >&2; exit 2; }
  expect_ok "andor scan flow $(basename "$(dirname "$f")")/$(basename "$f")" andor_silent "$src"
done
if [ "$flow_scripts" -lt 9 ]; then bad "andor scan: only $flow_scripts flow scripts found, expected at least 9"; fi

# stale_sweep: what a killed run left is removed by the harness's own project
# label and name prefixes, and nothing else. `docker` is a function that records
# every call and answers each list from canned ids; a list WITHOUT --filter
# answers FOREIGN (another process's resource), which must never be removed.
STALE_CALLS="$CAN_TMP/stale-calls"
# shellcheck disable=SC2329 # called by stale_sweep
log() { echo "$*" >>"$CAN_TMP/stale-log"; }
# shellcheck disable=SC2329 # called by stale_sweep
docker() {
  echo "$*" >>"$STALE_CALLS"
  if [ "${STALE_FAIL:-0}" = 1 ]; then return 1; fi
  case "$*" in
    "ps -a --format"*|"volume ls --format"*|"network ls --format"*)
      case "$*" in
        *"--filter label="*) echo "${STALE_BY_LABEL:-}" ;;
        *"--filter name=^"*) echo "${STALE_BY_NAME:-}" ;;
        *) echo FOREIGN ;;
      esac ;;
  esac
  return 0
}
# shellcheck disable=SC2329 # run through expect_ok
stale_run() { : >"$STALE_CALLS"; stale_sweep "$@"; }
# shellcheck disable=SC2329 # run through expect_ok
stale_std() { stale_run pigeon-e2e pigeon-e2e pigeon-f01 pigeon-skeleton; }
# shellcheck disable=SC2329 # run through expect_ok
stale_called() { grep -q -x -F -- "$1" "$STALE_CALLS"; }
stale_line() { grep -n -F -- "$1" "$STALE_CALLS" | head -n 1 | cut -d: -f1; }
stale_count() { grep -c -F -- "$1" "$STALE_CALLS" || true; }
grp stale_sweep
# nothing of ours exists: lists only, no removal
STALE_BY_LABEL="" STALE_BY_NAME=""
expect_ok   "stale: nothing to remove succeeds"            stale_std
expect_ok   "stale: nothing to remove removes nothing"     test "$(grep -c -E '^(rm|volume rm|network rm)' "$STALE_CALLS" || true)" = 0
# every list carries the project label or a name prefix, one call each
expect_ok   "stale: containers listed by project label"    stale_called "ps -a --format {{.Names}} --filter label=com.docker.compose.project=pigeon-e2e"
expect_ok   "stale: containers listed by name prefix"      stale_called "ps -a --format {{.Names}} --filter name=^pigeon-skeleton-"
expect_ok   "stale: volumes listed by name prefix"         stale_called "volume ls --format {{.Name}} --filter name=^pigeon-f01-"
expect_ok   "stale: networks listed by project label"      stale_called "network ls --format {{.Name}} --filter label=com.docker.compose.project=pigeon-e2e"
expect_ok   "stale: 3 lists x 4 filters, no unfiltered list" test "$(grep -c -E '^(ps -a|volume ls|network ls) --format [{.A-Za-z}]* --filter ' "$STALE_CALLS")" = 12
# found by label and by name: removed once each, containers before networks
STALE_BY_LABEL="c1 c2" STALE_BY_NAME="c2"
expect_ok   "stale: matches are removed"                   stale_std
expect_ok   "stale: a container listed twice is removed once" test "$(stale_count 'rm -f -v c1 c2')" = 1
expect_ok   "stale: volumes are removed"                   stale_called "volume rm c1 c2"
expect_ok   "stale: networks are removed"                  stale_called "network rm c1 c2"
expect_ok   "stale: containers go before networks"         test "$(stale_line 'rm -f')" -lt "$(stale_line 'network rm')"
expect_fail "stale: a foreign resource is never removed"   grep -q FOREIGN "$STALE_CALLS"
expect_ok   "stale: removals are logged by name"           grep -q "removing containers: c1 c2" "$CAN_TMP/stale-log"
# no project: only the prefixes
expect_ok   "stale: no project, prefixes only"             stale_run - pigeon-f01
expect_fail "stale: no project, no label filter"           grep -q "label=" "$STALE_CALLS"
expect_ok   "stale: no project, no prefix, lists nothing"  stale_run -
expect_ok   "stale: no filter, no docker call"             test ! -s "$STALE_CALLS"
# a bad name is refused before docker is touched: it must not widen a filter
for st_bad in "" pigeon- pigeon pigeon-A pigeon-a_b "pigeon-a b" "pigeon-a*" "pigeon-.*" "pigeon-a.b"; do
  expect_rc   "stale: refuses prefix '$st_bad'"            2 stale_run pigeon-e2e "$st_bad"
  expect_ok   "stale: refused prefix '$st_bad' touches no docker" test ! -s "$STALE_CALLS"
done
expect_rc   "stale: refuses a bad project"                 2 stale_run "pigeon-x y" pigeon-f01
expect_rc   "stale: refuses - as a prefix"                 2 stale_run pigeon-e2e -
# docker failing is an error, not a clean run, and removes nothing
STALE_FAIL=1
expect_rc   "stale: a failing docker exits 1"              1 stale_std
STALE_FAIL=0
unset STALE_BY_LABEL STALE_BY_NAME
unset -f docker log

# EXIT trap status: an unbound-variable abort must not exit 0.
# trap_exit_status maps the trap's $? to the exit status. The end-to-end cases
# run real scripts with `set -u` and an unbound variable under every shell
# found here (macOS /bin/sh hands the trap 0; dash hands it 2). They assert
# the exit status the contract demands and keep stderr: the shell's own message
# and the harness's.
#
# What the status must be depends on what the shell hands the EXIT trap after
# the abort, which differs by shell AND by version (found 2026-10-31):
#   hands 0  macOS bash 3.2, macOS /bin/sh  -> trap_exit_status maps it to 2
#   hands 1  bash 5.2 (the ./dev image)     -> 1 is kept; it is not 0, so the abort
#                                              is still red (bash 5 exits 1 itself)
#   hands 2  dash                           -> 2 is kept
# A fixed "exactly 2" therefore failed in the ./dev image (bash 5.2: 1) and passed
# on the host (bash 3.2: 2). The expectation is derived per shell from a probe of
# what that shell hands the trap (trap_want below): 2 when it hands 0, else the
# value it hands. Both are non-zero and exact, so the case still fails for a
# mapping that lets an abort exit 0 or that changes a non-zero status.
grp trap_status
ts_say() { trap_exit_status "$1" 2>"$CAN_TMP/ts-say.err"; }
expect_ok   "trap: abort seen as 0 becomes 2"   test "$(ts_say 0)" = 2
expect_ok   "trap: abort seen as 0 says so"     grep -q 'exiting 2' "$CAN_TMP/ts-say.err"
expect_ok   "trap: 1 is kept"                   test "$(ts_say 1)" = 1
expect_ok   "trap: 2 is kept"                   test "$(ts_say 2)" = 2
expect_ok   "trap: 130 is kept"                 test "$(ts_say 130)" = 130
expect_ok   "trap: empty becomes 2"             test "$(ts_say "")" = 2
expect_ok   "trap: text becomes 2"              test "$(ts_say abc)" = 2
expect_ok   "trap: 00 becomes 2"                test "$(ts_say 00)" = 2
expect_ok   "trap: negative becomes 2"          test "$(ts_say -1)" = 2
# trap_run <shell> <script> <tag>: runs it, stdout/stderr kept in $CAN_TMP/<tag>.out/.err.
trap_run() {
  tr_rc=0
  "$1" "$2" >"$CAN_TMP/$3.out" 2>"$CAN_TMP/$3.err" || tr_rc=$?
  return "$tr_rc"
}
# trap_abort_script <file> <checks files...>: set -eu, the run.sh trap shape, an unbound variable.
trap_abort_script() {
  tr_file=$1; shift
  {
    echo 'set -eu'
    for tr_c in "$@"; do echo ". \"$tr_c\""; done
    # shellcheck disable=SC2016 # the text is written to a script file as it stands
    echo 'teardown() { rc=$?; rc=$(trap_exit_status "$rc"); exit "$rc"; }'
    echo 'trap teardown EXIT'
    # shellcheck disable=SC2016 # the text is written to a script file as it stands
    echo 'echo "$E2E_SELFTEST_UNBOUND_VARIABLE"'
    echo 'exit 0'
  } >"$tr_file"
}
# trap_raw_script <file> <set flags>: what does THIS shell hand an EXIT trap after the abort?
# (it differs with and without -e: macOS sh hands 0 under -eu and 1 under -u alone)
trap_raw_script() {
  {
    echo "set $2"
    echo 'trap '"'"'echo "raw=$?"'"'"' EXIT'
    # shellcheck disable=SC2016 # the text is written to a script file as it stands
    echo 'echo "$E2E_SELFTEST_UNBOUND_VARIABLE"'
  } >"$1"
}
# trap_want <probe output file>: the exit status the abort must end with under
# the shell that wrote the probe: 2 when it handed the trap 0, else the status it
# handed (1-255). Prints it; exit 1 when the probe holds no `raw=<n>` line.
trap_want() {
  tw_raw=$(sed -n 's/^raw=//p' "$1")
  case "$tw_raw" in
    0) echo 2 ;;
    [1-9]|[1-9][0-9]|[1-9][0-9][0-9]) echo "$tw_raw" ;;
    *) return 1 ;;
  esac
}
trap_files="$HERE/checks.sh"
if [ "$CONTROL" = 1 ]; then trap_files="$HERE/checks.sh $HERE/checks-buggy.sh"; fi
trap_ran=""
trap_missing=""
for tr_shell in sh dash bash; do
  if ! command -v "$tr_shell" >/dev/null; then trap_missing="$trap_missing $tr_shell"; continue; fi
  trap_ran="$trap_ran $tr_shell"
  trap_raw_script "$CAN_TMP/trap-raw-$tr_shell.sh" -eu
  trap_run "$tr_shell" "$CAN_TMP/trap-raw-$tr_shell.sh" "trap-raw-$tr_shell" || true
  trap_raw_script "$CAN_TMP/trap-rawu-$tr_shell.sh" -u
  trap_run "$tr_shell" "$CAN_TMP/trap-rawu-$tr_shell.sh" "trap-rawu-$tr_shell" || true
  # shellcheck disable=SC2086 # trap_files is a space-separated list of files, split on purpose
  trap_abort_script "$CAN_TMP/trap-abort-$tr_shell.sh" $trap_files
  if tr_want=$(trap_want "$CAN_TMP/trap-raw-$tr_shell.out"); then
    expect_rc "trap: unbound variable aborts with exactly $tr_want (2 if the shell hands the trap 0, else its own status) under $tr_shell" "$tr_want" trap_run "$tr_shell" "$CAN_TMP/trap-abort-$tr_shell.sh" "trap-abort-$tr_shell"
    expect_ok "trap: the abort under $tr_shell is never green" test "$tr_want" -ne 0
  else
    bad "trap: the probe of $tr_shell printed no raw=<status> line ($CAN_TMP/trap-raw-$tr_shell.out)"
  fi
  expect_ok   "trap: shell reports the unbound variable under $tr_shell" grep -q -E 'unbound variable|parameter not set' "$CAN_TMP/trap-abort-$tr_shell.err"
  # Our message appears exactly when this shell hands the trap a 0.
  if grep -q '^raw=0$' "$CAN_TMP/trap-raw-$tr_shell.out"; then
    expect_ok "trap: 'exiting 2' is said under $tr_shell (trap saw 0)" grep -q 'exiting 2' "$CAN_TMP/trap-abort-$tr_shell.err"
  else
    expect_ok "trap: trap saw the real status under $tr_shell" grep -q -E '^raw=[1-9]' "$CAN_TMP/trap-raw-$tr_shell.out"
  fi
done
echo "selftest: trap_status ran under:${trap_ran:- (none)}; not installed:${trap_missing:- (none)}" >&2
if [ -z "$trap_ran" ]; then bad "trap: no shell found to run the abort case"; fi
# run.sh must use it: its teardown re-raises the mapped status, never the raw $?.
run_src=$(cat "$HERE/run.sh") || { echo "selftest: cannot read run.sh" >&2; exit 2; }
# shellcheck disable=SC2329 # called by name through expect_ok and expect_fail
trap_in_teardown() { printf '%s\n' "$1" | awk '/^teardown\(\) \{/ {t=1} t && /rc=\$\(trap_exit_status "\$rc"\)/ {f=1} t && /^\}/ {t=0} END {exit !f}'; }
expect_ok   "trap: run.sh teardown maps the status" trap_in_teardown "$run_src"
# shellcheck disable=SC2016 # the text under test is a script that must stay unexpanded
expect_fail "trap: unmapped teardown is refused" trap_in_teardown 'teardown() {
  rc=$?
  exit "$rc"
}'
# selftest.sh itself: same trap, same bug (run.sh trusts `selftest.sh || die`).
# A scratch copy of the harness gets an unbound variable right after its trap.
st_dir="$CAN_TMP/selftest-copy"
mkdir -p "$st_dir"
cp "$HERE"/*.sh "$st_dir/"
awk '{print} /^trap .* EXIT$/ && !d {print "echo \"$E2E_SELFTEST_UNBOUND_VARIABLE\""; d=1}' "$HERE/selftest.sh" >"$st_dir/selftest.sh"
expect_ok   "trap: planted abort was inserted in the selftest copy" grep -q E2E_SELFTEST_UNBOUND_VARIABLE "$st_dir/selftest.sh"
for tr_shell in $trap_ran; do
  # selftest.sh runs under `set -u` only: the status is what the shell handed the trap, 0 becomes 2.
  if st_want=$(trap_want "$CAN_TMP/trap-rawu-$tr_shell.out"); then
    expect_rc "trap: selftest.sh aborts with exactly $st_want under $tr_shell" "$st_want" trap_run "$tr_shell" "$st_dir/selftest.sh" "st-abort-$tr_shell"
  else
    bad "trap: the -u probe of $tr_shell printed no raw=<status> line"
  fi
  expect_ok "trap: selftest.sh abort names the unbound variable under $tr_shell" grep -q -E 'unbound variable|parameter not set' "$CAN_TMP/st-abort-$tr_shell.err"
done

# ck_flows_ran: F01 and F08a run inside the harness, so a green harness must hold both and the result file of the last
# scan of each (F01: scan-disk.txt, F08a: scan-traffic.txt).
grp flows_ran
FR_DIR=$CAN_TMP/flows-ran
# fr_flow <case> <flow folder> <scan result file>...: the files of a flow that ran, under the case folder.
fr_flow() { fr_case=$1; fr_dir=$2; shift 2; mkdir -p "$FR_DIR/$fr_case/$fr_dir"; : >"$FR_DIR/$fr_case/$fr_dir/node.stdout"; for fr_f in "$@"; do : >"$FR_DIR/$fr_case/$fr_dir/$fr_f"; done; }
mkdir -p "$FR_DIR/none" "$FR_DIR/empty/f01" "$FR_DIR/empty/f08"
fr_flow both f01 scan-disk.txt; fr_flow both f08 scan-traffic.txt
fr_flow f01only f01 scan-disk.txt
fr_flow f08only f08 scan-traffic.txt
fr_flow noscan1 f01; fr_flow noscan1 f08 scan-traffic.txt
fr_flow noscan8 f01 scan-disk.txt; fr_flow noscan8 f08
fr_flow wrongscan f01 scan-traffic.txt; fr_flow wrongscan f08 scan-disk.txt
expect_ok   "flows_ran both flows and their scans, real" ck_flows_ran "$FR_DIR/both" real
expect_ok   "flows_ran stub runs no flow"         ck_flows_ran "$FR_DIR/none" stub
expect_fail "flows_ran real, no flow ran"         ck_flows_ran "$FR_DIR/none" real
expect_fail "flows_ran real, only F01"            ck_flows_ran "$FR_DIR/f01only" real
expect_fail "flows_ran real, only F08a"           ck_flows_ran "$FR_DIR/f08only" real
expect_fail "flows_ran real, F01 has no scan result"   ck_flows_ran "$FR_DIR/noscan1" real
expect_fail "flows_ran real, F08a has no scan result"  ck_flows_ran "$FR_DIR/noscan8" real
expect_fail "flows_ran real, the scan results of the other flow" ck_flows_ran "$FR_DIR/wrongscan" real
expect_fail "flows_ran real, folders without the files" ck_flows_ran "$FR_DIR/empty" real
expect_fail "flows_ran real, folder is a file"    ck_flows_ran "$FR_DIR/both/f01/node.stdout" real
expect_fail "flows_ran empty folder name"         ck_flows_ran "" real
expect_fail "flows_ran missing folder"            ck_flows_ran "$FR_DIR/missing" real
expect_fail "flows_ran unknown mode"              ck_flows_ran "$FR_DIR/both" ""
expect_fail "flows_ran unknown mode name"         ck_flows_ran "$FR_DIR/both" fake

# ------------------------------------------------------------------ result ----
if [ "$CONTROL" = 0 ]; then
  if [ "$BAD" -ne 0 ]; then echo "selftest: $BAD wrong case(s), $PASSED ok" >&2; leave 1; fi
  # shellcheck disable=SC2086 # USED is a space-separated list of group names, split on purpose
  echo "selftest: PASS $PASSED cases in $(printf '%s\n' $USED | wc -l | tr -d ' ') groups" >&2
  leave 0
fi

# Control: the planted-bug matchers are active. Every PLANTED group must have
# been used, and at least one of its cases must have gone wrong.
missed=""
caught=0
for g in $PLANTED; do
  case " $USED " in *" $g "*) ;; *) echo "selftest: control: planted group '$g' has no cases" >&2; missed="$missed $g"; continue ;; esac
  eval "w=\$WRONG_$g"
  # shellcheck disable=SC2154 # w is set by the eval on the line above
  if [ "$w" -gt 0 ]; then caught=$((caught + 1)); echo "selftest: control: bug in $g caught by $w case(s)" >&2
  else missed="$missed $g"; echo "selftest: control: bug in $g NOT caught by any case" >&2; fi
done
if [ -n "$missed" ]; then
  echo "selftest: control FAILED TO CATCH:$missed (cases too weak)" >&2
  leave 3
fi
if [ "$BAD" -eq 0 ]; then
  echo "selftest: control: no case failed with buggy matchers (control is inert)" >&2
  leave 0
fi
echo "selftest: control: all $caught planted bugs caught ($BAD wrong cases); this failure is the expected result" >&2
leave 1
