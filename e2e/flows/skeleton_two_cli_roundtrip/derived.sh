# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow `skeleton`: the stored blob on the recipient node's disk and the
# canaries of derived keys. Functions only, sourced by flow.sh, which provides
# `log`, `pass`, `fail`, `SK_DIR`, `SK_TMP`, `SK_IDNODE`, `sk_cli`, `sk_random`,
# `sk_listed`, `sk_collect_profile`, `sk_plant_profile`, the functions of
# e2e/harness/canary.sh and `scan_control` of e2e/harness/flow_scan.sh (its
# controls run inside `skeleton_scan`, which points F01_DIR and F01_TMP at this
# flow and sets SCAN_RAW_PATTERNS before it calls them).
#
# 1. The stored blob. The node holds a message as ciphertext in a SQLite file of
#    its /data, so the harness cannot search for its bytes. It copies /data
#    before a message is sent, after the send and before the receiver reads it
#    (the confirm of the receiver deletes the blob, so the copy must be
#    taken first), and after the receiver's confirm. The blob is found when
#    - the copy after the send holds at least SK_BLOB_MIN bytes of new non-zero
#      content over the copy before it (ck_blob_stored), and
#    - the confirm removed that content: the copy before the confirm holds at
#      least SK_BLOB_MIN bytes that the copy after it does not (ck_blob_removed),
#      so the bytes are tied to the message and not to other churn of the window;
#    - and no copy holds a `*-journal` file (ck_no_hot_journal): a copy taken in
#      the middle of a transaction says nothing sure. The copy is taken with
#      the node paused and retried on a fresh copy, within a bound, when it
#      holds a journal (sk_snapshot_with); the last refusal stays.
#    The messages of the second and third step carry SK_FILL_CHARS characters of
#    filler, so their padded size is the 13 KiB bucket and the blob is far larger
#    than the other writes of a send (registrations, status file).
#    Controls: a planted blob (new content appended to a copy of the disk before
#    the send) is found, a copy with nothing sent is not, and the copy after the
#    confirm is not (the blob is gone).
# 2. The derived keys. The keys that reach the disk are those of the accounts the
#    flow creates (a and b), and of the account that CLI r recovers from the seed
#    of a (step 4d: the recovery must succeed, so a recovered profile is on the
#    scanned disk). The expected bytes come from the independent oracle of
#    e2e/harness/derive_oracle.py (HKDF-SHA-256 in the Python standard library,
#    the seed on standard input only), which selftest.sh pins to the ADR 0001
#    section 2.4 vectors: never from a product accessor. Per seed: the identity
#    HKDF output, the clamped identity key, the history key and the identity-pq
#    xi. The fixed throwaway seed of the ADR vectors (the seed of
#    pigeon_crypto::mothers) is typed into `recover` against the node, which holds
#    no account for it: that run is refused and writes nothing, an extra case.
#    The scan looks for every secret in every form canary.sh builds, raw bytes
#    included, in the node disks, every container log, the profile volumes and the
#    pcap. A planted copy of each secret in each form and each place must be
#    found first.
# No message of this file holds a byte of a secret or its hex: it names the
# secret, the form and the place.

# The least number of new non-zero bytes the copy of the disk after a send of a
# 13 KiB padded message holds over the copy before it: well under the smallest
# stored blob of that bucket (13 KiB of padded plaintext plus the ciphertext
# overhead), well over the other writes of a send (registrations, the status file).
SK_BLOB_MIN=10240
# The filler that takes the message of a step over the 1 KiB bucket into the
# 13 KiB one (crates/core/src/padding.rs, PADDED_PLAINTEXT_BYTES).
# shellcheck disable=SC2034 # read by flow.sh, which sources this file
SK_FILL_CHARS=2000
# The profile volume of the planted derived key, a throwaway like SK_PROFILE_CONTROL.
SK_PROFILE_CONTROL_KEY="$SK_PREFIX-profile-control-key"
SK_PROFILE_R="$SK_PREFIX-profile-r"
SK_CLI_RECOVER="$SK_PREFIX-cli-recover"
SK_CLI_REFUSED="$SK_PREFIX-cli-refused"
# shellcheck disable=SC2034 # read by flow.sh, which sources this file
SK_IDDATA="$SK_PREFIX-iddata"
# The refusal of `recover` for a seed whose account the node does not hold.
SK_RECOVER_REFUSED='the node holds no identity for this seed; nothing was created'
# The secrets derived from the seeds, one `<name> <hex>` line each (names such as
# a-identity-key); set by sk_derive_secrets. Shell variables only, never printed.
SK_SECRETS=""
# 1 once skeleton_run has found none of the names of this flow in use and may
# create them; skeleton_cleanup removes nothing before that (see
# sk_refuse_leftovers).
# shellcheck disable=SC2034 # read by flow.sh, which sources this file
SK_OWNED=0

# sk_refuse_leftovers: returns 1, naming each container or volume of this flow
# that already exists, so a run never starts on the state of an earlier one (an
# old node database under a new run would change what the scans prove). It
# removes nothing: the leftovers may be another run's, and it is for a person to
# decide. Returns 1 as well when docker cannot list.
sk_refuse_leftovers() {
  srl_names=$(docker ps -a --format '{{.Names}}') || { echo "skeleton: cannot list containers (reason above)" >&2; return 1; }
  srl_volumes=$(docker volume ls -q) || { echo "skeleton: cannot list volumes (reason above)" >&2; return 1; }
  srl_found=""
  for srl_c in "$SK_CLI_A" "$SK_CLI_B" "$SK_CLI_B_REPLY" "$SK_CLI_A_READ" "$SK_CLI_A_PUT" "$SK_CLI_B_READ" \
    "$SK_CLI_RECOVER" "$SK_CLI_REFUSED" "$SK_CLI_ID" "$SK_IDNODE" "$SK_COLLECT" "$SK_PLANT"; do
    if sk_listed "$srl_names" "$srl_c"; then srl_found="$srl_found container:$srl_c"; fi
  done
  # shellcheck disable=SC2153 # the names are set by flow.sh, which sources this file
  for srl_v in "$SK_VOLUME" "$SK_PROFILE_A" "$SK_PROFILE_B" "$SK_PROFILE_R" "$SK_IDDATA" "$SK_IDDATA-key" "$SK_PROFILE_CONTROL" "$SK_PROFILE_CONTROL_KEY"; do
    if sk_listed "$srl_volumes" "$srl_v"; then srl_found="$srl_found volume:$srl_v"; fi
  done
  if [ -n "$srl_found" ]; then
    echo "skeleton: left over from an earlier run, not reused:$srl_found (remove them, then run again)" >&2
    return 1
  fi
  return 0
}

# The disk copy of the identity node is taken with the node paused and retried
# when the copy holds a rollback journal: a pause that lands in the middle of a
# transaction freezes the node with its journal on disk, so the next try
# unpauses, waits and copies a fresh state. The bound is SK_SNAP_TRIES tries,
# SK_SNAP_DELAY seconds apart (4 s of waiting at most). The journal is never
# ignored and the copy is never skipped: the last try that still holds one is
# the refusal.
SK_SNAP_TRIES=5
SK_SNAP_DELAY=1

# sk_idnode_copy <directory> <log file>: one try. Pauses the identity node,
# copies its /data into <directory>, unpauses it (also when the copy failed).
# Returns 1, with the reason on stderr, when a step fails.
sk_idnode_copy() {
  sic_rc=0
  docker pause "$SK_IDNODE" >"$2" 2>&1 || { cat "$2" >&2; return 1; }
  docker cp "$SK_IDNODE:/data/." "$1" >>"$2" 2>&1 || sic_rc=$?
  docker unpause "$SK_IDNODE" >>"$2" 2>&1 || { cat "$2" >&2; return 1; }
  if [ "$sic_rc" -ne 0 ]; then cat "$2" >&2; return 1; fi
}

# sk_snapshot_with <copy function> <name> <tries> <delay>: copies the disk of
# the identity node to $SK_DIR/disk/idnode-<name>, which the scan of the disk
# reads like any node disk. <copy function> <directory> <log file> takes one
# copy (sk_idnode_copy; the controls pass a stand-in). A copy that holds a
# `*-journal` file is thrown away and taken again after <delay> seconds, up to
# <tries> tries. Returns 1, with the reason on stderr, when a copy fails or the
# last try holds a journal as well.
sk_snapshot_with() {
  ssw_dir="$SK_DIR/disk/idnode-$2"
  ssw_try=1
  while :; do
    rm -rf "$ssw_dir" || return 1
    mkdir -p "$ssw_dir" || return 1
    "$1" "$ssw_dir" "$SK_DIR/cp-idnode-$2.log" || return 1
    ssw_rc=0
    ssw_found=$(ck_no_hot_journal "$ssw_dir") || ssw_rc=$?
    if [ "$ssw_rc" -eq 0 ]; then return 0; fi
    if [ "$ssw_rc" -ne 1 ] || [ "$ssw_try" -ge "$3" ]; then
      echo "skeleton: the disk copy $2 holds a rollback journal (taken in the middle of a write) after $ssw_try tries: $ssw_found" >&2
      return 1
    fi
    ssw_try=$((ssw_try + 1))
    sleep "$4"
  done
}

# sk_snapshot_idnode <name>: the disk copy of the identity node, with the pause
# and the bounded retry above.
sk_snapshot_idnode() {
  sk_snapshot_with sk_idnode_copy "$1" "$SK_SNAP_TRIES" "$SK_SNAP_DELAY"
}

# sk_blob_present <what> <snapshot before> <snapshot after>: a failed check
# unless the copy after holds the blob (ck_blob_stored, exit 0). The count of
# new bytes goes in the message: it is a size, not a secret. The other half, that
# the confirm removed it, is sk_blob_gone.
sk_blob_present() {
  sbp_count=$(canary_new_bytes "$SK_DIR/disk/idnode-$2" "$SK_DIR/disk/idnode-$3") || sbp_count="?"
  sbp_rc=0
  ck_blob_stored "$SK_DIR/disk/idnode-$2" "$SK_DIR/disk/idnode-$3" "$SK_BLOB_MIN" || sbp_rc=$?
  if [ "$sbp_rc" -eq 0 ]; then
    pass "skeleton blob: the $1 is stored on the identity node's disk after the send and before the receiver confirms ($sbp_count new bytes, at least $SK_BLOB_MIN)"
  else
    fail "skeleton blob: the $1 was not found on the identity node's disk before the confirm (exit $sbp_rc, $sbp_count new bytes, at least $SK_BLOB_MIN needed)"
  fi
}

# sk_blob_gone <what> <snapshot before the send> <snapshot stored> <snapshot
# confirmed>: after the receiver's confirm the copy holds no blob over the one
# before the send (ck_blob_stored exits 1: the node deleted it), and what
# the confirm took away is what the send added (sk_blob_removed). Not for a
# message whose reading stores a blob of its own: see the reply in flow.sh.
sk_blob_gone() {
  sbg_count=$(canary_new_bytes "$SK_DIR/disk/idnode-$2" "$SK_DIR/disk/idnode-$4") || sbg_count="?"
  sbg_rc=0
  ck_blob_stored "$SK_DIR/disk/idnode-$2" "$SK_DIR/disk/idnode-$4" "$SK_BLOB_MIN" || sbg_rc=$?
  if [ "$sbg_rc" -eq 1 ]; then
    pass "skeleton blob: the $1 is gone from the identity node's disk after the receiver confirmed ($sbg_count new bytes, under $SK_BLOB_MIN)"
  else
    fail "skeleton blob: the $1 is still on the identity node's disk after the confirm, or the copies could not be compared (exit $sbg_rc, $sbg_count new bytes)"
  fi
  sk_blob_removed "$1" "$3" "$4"
}

# sk_blob_removed <what> <snapshot stored> <snapshot confirmed>: the confirm
# took the stored blob away (ck_blob_removed, exit 0).
sk_blob_removed() {
  sbg_removed=$(canary_new_bytes "$SK_DIR/disk/idnode-$3" "$SK_DIR/disk/idnode-$2") || sbg_removed="?"
  sbg_rc=0
  ck_blob_removed "$SK_DIR/disk/idnode-$2" "$SK_DIR/disk/idnode-$3" "$SK_BLOB_MIN" || sbg_rc=$?
  if [ "$sbg_rc" -eq 0 ]; then
    pass "skeleton blob: the confirm of the $1 removed the content the send added ($sbg_removed bytes, at least $SK_BLOB_MIN)"
  else
    fail "skeleton blob: the confirm of the $1 did not remove the stored content (exit $sbg_rc, $sbg_removed bytes, at least $SK_BLOB_MIN needed): the bytes seen after the send are not tied to the message"
  fi
}

# sk_derive_secrets <label> <seed>: appends to SK_SECRETS the four keys of the
# seed as the oracle derives them (canary_derive_oracle: seed on standard input
# only): <label>-identity-okm, -identity-key (clamped), -history-key and
# -identity-pq-xi. Returns 1, with the reason on stderr, when the oracle refuses.
sk_derive_secrets() {
  sds_label=$1
  sds_out=$(canary_derive_oracle "$2") || return 1
  sds_n=0
  for sds_name in identity-okm identity-key history-key identity-pq-xi; do
    sds_n=$((sds_n + 1))
    sds_hex=$(printf '%s\n' "$sds_out" | sed -n "${sds_n}p")
    SK_SECRETS="$SK_SECRETS$sds_label-$sds_name $sds_hex
"
  done
}

# sk_derived_patterns: the patterns of the fixed seed (plain and in groups of
# four) and of every secret of SK_SECRETS, added to $SK_TMP/patterns (text forms)
# and written to $SK_TMP/raw-patterns (raw bytes). The keys go in as hex, never
# as a shell string of bytes.
sk_derived_patterns() {
  f01_form_patterns "$SK_TMP/patterns" "$CANARY_VECTOR_SEED
$(f01_spaced_seed "$CANARY_VECTOR_SEED")" || return 1
  set --
  while IFS=' ' read -r sdp_name sdp_hex; do
    [ -n "$sdp_name" ] || continue
    set -- "$@" "$sdp_hex"
  done <<EOF
$SK_SECRETS
EOF
  canary_bytes_patterns_file "$SK_TMP/patterns" "$SK_TMP/raw-patterns" "$@"
}

# sk_derived_run: step 4d, two runs of `recover` against the identity node. The
# first types the seed of account a and must succeed: it brings a to the profile
# of CLI r as a second device (exit 0, `device-id 2`, r.db and its key file on the
# volume), so the keys of a are in use on a recovered profile. The second types
# the fixed throwaway seed of the ADR vectors, which the node holds no account
# for: it is refused and leaves no file. The logs go to $SK_DIR/logs, where the
# scan reads them. The password and the seed go in on standard input only.
sk_derived_run() {
  sdr_rc=0
  printf '%s\n%s\n' "$SK_PASSWORD_R" "$SK_SEED_A" \
    | sk_cli "$SK_CLI_RECOVER" "$SK_PROFILE_R" "$SK_VOLUME:/share:ro" recover --profile /profile/r.db --node "$SK_ID_ADDR" --one-time-prekeys 5 \
      >"$SK_DIR/logs/cli-recover.stdout" 2>"$SK_DIR/logs/cli-recover.stderr" || sdr_rc=$?
  if [ "$sdr_rc" -eq 0 ] && grep -q -x 'device-id 2' "$SK_DIR/logs/cli-recover.stdout"; then
    pass "skeleton: recover brought the account of cli a to the profile of cli r as device 2 (exit 0)"
  else
    fail "skeleton: recover of the seed of cli a did not succeed (exit $sdr_rc, its log is $SK_DIR/logs/cli-recover.stderr)"
  fi
  sdr_rc=0
  printf '%s\n%s\n' "$SK_PASSWORD_R" "$CANARY_VECTOR_SEED" \
    | sk_cli "$SK_CLI_REFUSED" "$SK_PROFILE_R" "$SK_VOLUME:/share:ro" recover --profile /profile/fixed.db --node "$SK_ID_ADDR" --one-time-prekeys 5 \
      >"$SK_DIR/logs/cli-refused.stdout" 2>"$SK_DIR/logs/cli-refused.stderr" || sdr_rc=$?
  if [ "$sdr_rc" -ne 0 ] && grep -q -F "$SK_RECOVER_REFUSED" "$SK_DIR/logs/cli-refused.stderr"; then
    pass "skeleton: recover with the fixed throwaway seed was refused by the node, which holds no account for it (exit $sdr_rc)"
  else
    fail "skeleton: recover with the fixed seed did not end in the expected refusal (exit $sdr_rc, its log is $SK_DIR/logs/cli-refused.stderr)"
  fi
  if [ -s "$SK_DIR/logs/cli-refused.stdout" ]; then fail "skeleton: the refused recovery printed on standard output ($SK_DIR/logs/cli-refused.stdout)"
  else pass "skeleton: the refused recovery printed nothing on standard output"; fi
}

# sk_control_blob <snapshot before>: the blob check on a planted blob and on a
# disk with nothing sent. $1 is the name of a copy of the disk before a send.
sk_control_blob() {
  scb_dir="$SK_TMP/control/blob-$1"
  mkdir -p "$scb_dir/planted" "$scb_dir/same"
  if ! cp -R "$SK_DIR/disk/idnode-$1/." "$scb_dir/planted/" || ! cp -R "$SK_DIR/disk/idnode-$1/." "$scb_dir/same/"; then
    fail "skeleton blob control: cannot copy the disk copy $1"
    return 0
  fi
  head -c "$SK_BLOB_MIN" /dev/zero | tr '\000' 'x' >"$scb_dir/planted/planted.blob"
  scb_rc=0; ck_blob_stored "$SK_DIR/disk/idnode-$1" "$scb_dir/planted" "$SK_BLOB_MIN" || scb_rc=$?
  if [ "$scb_rc" -eq 0 ]; then pass "skeleton blob control: a planted blob is found on a copy of the disk before the send of the $1 message"
  else fail "skeleton blob control: a planted blob was not found (exit $scb_rc): the check cannot be trusted"; fi
  scb_rc=0; ck_blob_removed "$scb_dir/planted" "$SK_DIR/disk/idnode-$1" "$SK_BLOB_MIN" || scb_rc=$?
  if [ "$scb_rc" -eq 0 ]; then pass "skeleton blob control: the removal of a planted blob is seen"
  else fail "skeleton blob control: the removal of a planted blob was not seen (exit $scb_rc): the check cannot be trusted"; fi
  scb_rc=0; ck_blob_stored "$SK_DIR/disk/idnode-$1" "$scb_dir/same" "$SK_BLOB_MIN" || scb_rc=$?
  if [ "$scb_rc" -eq 1 ]; then pass "skeleton blob control: a copy of the disk with nothing sent holds no blob"
  else fail "skeleton blob control: a copy with nothing sent returned $scb_rc (expected 1): the check cannot be trusted"; fi
  printf 'j\n' >"$scb_dir/planted/node.db-journal"
  scb_rc=0; ck_no_hot_journal "$scb_dir/planted" >/dev/null || scb_rc=$?
  if [ "$scb_rc" -eq 1 ]; then pass "skeleton blob control: a planted rollback journal is refused"
  else fail "skeleton blob control: a planted rollback journal returned $scb_rc (expected 1): the check cannot be trusted"; fi
  sk_control_snapshot_retry
}

# sk_control_snapshot_retry: the retry of sk_snapshot_with with stand-in copies
# (no Docker): a copy that holds a journal on every try is refused after exactly
# the bound; a journal on the first try only is retried and accepted; a clean
# copy takes one try; a failed copy is refused at once. The stand-ins count
# their tries in SK_SNAP_COUNT; the delay is 0 so the control costs no time.
sk_control_snapshot_retry() {
  SK_SNAP_COUNT=0
  scr_rc=0; sk_snapshot_with sk_stand_in_always_journal control-always 3 0 2>/dev/null || scr_rc=$?
  if [ "$scr_rc" -eq 1 ] && [ "$SK_SNAP_COUNT" -eq 3 ]; then pass "skeleton snapshot control: a journal on every try is refused after exactly the bound (3 tries)"
  else fail "skeleton snapshot control: a journal on every try returned $scr_rc after $SK_SNAP_COUNT tries (expected 1 after 3): the check cannot be trusted"; fi
  SK_SNAP_COUNT=0
  scr_rc=0; sk_snapshot_with sk_stand_in_first_journal control-first 3 0 2>/dev/null || scr_rc=$?
  if [ "$scr_rc" -eq 0 ] && [ "$SK_SNAP_COUNT" -eq 2 ] && ! [ -e "$SK_DIR/disk/idnode-control-first/node.db-journal" ]; then
    pass "skeleton snapshot control: a journal on the first try only is retried on a fresh copy and accepted"
  else fail "skeleton snapshot control: a journal on the first try returned $scr_rc after $SK_SNAP_COUNT tries (expected 0 after 2, journal gone)"; fi
  SK_SNAP_COUNT=0
  scr_rc=0; sk_snapshot_with sk_stand_in_failed_copy control-failed 3 0 2>/dev/null || scr_rc=$?
  if [ "$scr_rc" -eq 1 ] && [ "$SK_SNAP_COUNT" -eq 1 ]; then pass "skeleton snapshot control: a failed copy is refused at once, not retried"
  else fail "skeleton snapshot control: a failed copy returned $scr_rc after $SK_SNAP_COUNT tries (expected 1 after 1)"; fi
  rm -rf "$SK_DIR/disk/idnode-control-always" "$SK_DIR/disk/idnode-control-first" "$SK_DIR/disk/idnode-control-failed"
}
sk_stand_in_always_journal() { SK_SNAP_COUNT=$((SK_SNAP_COUNT + 1)); printf 'db\n' >"$1/node.db"; printf 'j\n' >"$1/node.db-journal"; }
sk_stand_in_first_journal() {
  SK_SNAP_COUNT=$((SK_SNAP_COUNT + 1)); printf 'db\n' >"$1/node.db"
  if [ "$SK_SNAP_COUNT" -eq 1 ]; then printf 'j\n' >"$1/node.db-journal"; fi
}
sk_stand_in_failed_copy() { SK_SNAP_COUNT=$((SK_SNAP_COUNT + 1)); return 1; }

# sk_control_derived: a planted copy of each secret of SK_SECRETS in every form
# canary.sh builds (raw bytes, the upper-case hex planted here by `tr` rather
# than taken from the variants under test, and each text spelling), then in each
# place the real scan reads (traffic, logs, disk, profile volume). The profile
# place goes through a real throwaway volume, owned by uid 65532, and comes back
# through the collection of the real profiles.
sk_control_derived() {
  scd_root="$SK_TMP/control/derived"
  mkdir -p "$scd_root/profile" "$scd_root/seed"
  # The fixed seed in a log.
  printf 'log line %s\n' "$CANARY_VECTOR_SEED" >"$scd_root/seed/leaky.log"
  scan_control skeleton "the fixed seed in a log" "$SK_TMP/patterns" "$scd_root/seed"
  # The profile place: every secret planted as a file of one throwaway volume.
  scd_planted=1
  while IFS=' ' read -r scd_name scd_hex; do
    [ -n "$scd_name" ] || continue
    if ! canary_hex_to_bytes "$scd_hex" | sk_plant_profile "$SK_PROFILE_CONTROL_KEY" "planted-$scd_name.bin"; then scd_planted=0; fi
  done <<EOF
$SK_SECRETS
EOF
  if [ "$scd_planted" -eq 0 ] || ! sk_collect_profile "$SK_PROFILE_CONTROL_KEY" "$scd_root/profile"; then
    fail "skeleton canary control: could not plant the derived keys in a profile volume (reason above)"
  fi
  while IFS=' ' read -r scd_name scd_hex; do
    [ -n "$scd_name" ] || continue
    # Every form of the secret.
    mkdir -p "$scd_root/$scd_name-raw" "$scd_root/$scd_name-upper"
    canary_hex_to_bytes "$scd_hex" >"$scd_root/$scd_name-raw/leak.bin"
    scan_control skeleton "the $scd_name as raw bytes" "$SK_TMP/patterns" "$scd_root/$scd_name-raw"
    printf 'log line %s\n' "$(printf '%s' "$scd_hex" | tr 'a-f' 'A-F')" >"$scd_root/$scd_name-upper/leaky.log"
    scan_control skeleton "the $scd_name as upper-case hex" "$SK_TMP/patterns" "$scd_root/$scd_name-upper"
    scd_forms=$(canary_bytes_variants "$scd_hex") || { fail "skeleton canary control: cannot build the forms of the $scd_name (reason above)"; continue; }
    scd_n=0
    while IFS= read -r scd_form; do
      scd_n=$((scd_n + 1))
      mkdir -p "$scd_root/$scd_name-form-$scd_n"
      printf 'log line %s\n' "$scd_form" >"$scd_root/$scd_name-form-$scd_n/leaky.log"
      scan_control skeleton "the $scd_name in text form $scd_n" "$SK_TMP/patterns" "$scd_root/$scd_name-form-$scd_n"
    done <<EOF
$scd_forms
EOF
    # Every place of the real scan.
    mkdir -p "$scd_root/$scd_name-traffic" "$scd_root/$scd_name-logs" "$scd_root/$scd_name-disk"
    if [ -f "$ART/capture.pcap" ]; then cat "$ART/capture.pcap" >"$scd_root/$scd_name-traffic/capture.pcap"; else : >"$scd_root/$scd_name-traffic/capture.pcap"; fi
    canary_hex_to_bytes "$scd_hex" >>"$scd_root/$scd_name-traffic/capture.pcap"
    printf 'log line %s\n' "$scd_hex" >"$scd_root/$scd_name-logs/leaky.log"
    canary_hex_to_bytes "$scd_hex" >"$scd_root/$scd_name-disk/leaky.db"
    scan_control skeleton "the $scd_name planted in the traffic" "$SK_TMP/patterns" "$scd_root/$scd_name-traffic"
    scan_control skeleton "the $scd_name planted in a log" "$SK_TMP/patterns" "$scd_root/$scd_name-logs"
    scan_control skeleton "the $scd_name planted on a disk" "$SK_TMP/patterns" "$scd_root/$scd_name-disk"
    scan_control skeleton "the $scd_name planted in a profile volume" "$SK_TMP/patterns" "$scd_root/profile/planted-$scd_name.bin"
  done <<EOF
$SK_SECRETS
EOF
}
