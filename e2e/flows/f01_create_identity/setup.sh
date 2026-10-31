# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F01, setup (PS-407): the docker-free self-test gate, the preflight that
# refuses names that exist, and the node, CLI and capture images (built from this
# tree and labelled with the digest of their build inputs). Sourced by flow.sh;
# functions only. Needs the variables and helpers of flow.sh, `log`, `die`, `ROOT`
# and `ART`.

# f01_selftests: the docker-free self-test of parse.sh, then its planted-bug
# control, which must exit exactly 1 (every planted bug caught by name; 3 = one
# slipped through, 0 = inert, 2 = setup). The control's report goes to a file
# and is shown when the exit code is not 1.
f01_selftests() {
  e2e/flows/f01_create_identity/selftest.sh || die "F01 parser self-test failed"
  fs_log=$(mktemp "${TMPDIR:-/tmp}/e2e-f01-control.XXXXXX") || die "F01: mktemp failed (reason above)"
  fs_rc=0
  e2e/flows/f01_create_identity/selftest.sh --control >"$fs_log" 2>&1 || fs_rc=$?
  if [ "$fs_rc" -ne 1 ]; then
    cat "$fs_log" >&2
    rm -f "$fs_log"
    die "F01 planted-bug control exited $fs_rc, expected 1 (3 = a planted bug was not caught by name, 0 = inert: the cases are too weak)"
  fi
  rm -f "$fs_log"
}

# f01_preflight: the prefix is valid and none of the names of the run exists.
# Run before anything is created. Dies with exit 2 otherwise.
f01_preflight() {
  f01_prefix_ok "$F01_PREFIX" || die "F01: E2E_F01_PREFIX='$F01_PREFIX' is not usable (reason above)"
  fp_containers=$(docker ps -a --format '{{.Names}}') || die "F01: cannot list containers (reason above)"
  fp_volumes=$(docker volume ls -q) || die "F01: cannot list volumes (reason above)"
  fp_networks=$(docker network ls --format '{{.Name}}') || die "F01: cannot list networks (reason above)"
  for fp_name in "$F01_CLI" "$F01_COLLECT" "$F01_NODE" "$F01_CAPTURE" "$F01_PCAPREAD"; do
    if f01_listed "$fp_containers" "$fp_name"; then die "F01: the container $fp_name exists (another run with prefix $F01_PREFIX? remove it, or pick another E2E_F01_PREFIX)"; fi
  done
  for fp_name in "$F01_VOLUME" "$F01_PROFILE_VOLUME" "$F01_CAPTURE_VOLUME"; do
    if f01_listed "$fp_volumes" "$fp_name"; then die "F01: the volume $fp_name exists (another run with prefix $F01_PREFIX? remove it, or pick another E2E_F01_PREFIX)"; fi
  done
  if f01_listed "$fp_networks" "$F01_NETWORK"; then die "F01: the network $F01_NETWORK exists (another run with prefix $F01_PREFIX? remove it, or pick another E2E_F01_PREFIX)"; fi
}

# f01_image_label <image>: the digest label of an image ("" when it has none).
f01_image_label() {
  docker image inspect -f '{{with .Config.Labels}}{{index . "'"$F01_LABEL_KEY"'"}}{{end}}' "$1"
}

# f01_images_prepare [node-only]: the node and CLI images of the run. Without
# E2E_SKIP_BUILD both are built from the tree and labelled with the digest of
# its build inputs (f01_inputs_digest). With E2E_SKIP_BUILD=1 they are reused
# only when their label is that digest: an image from an older tree (the
# 2026-10-25 images lacked `recover` and failed 8 checks) is refused with exit 2,
# or accepted with a warning when E2E_ALLOW_STALE_IMAGES=1. A cached rebuild
# keeps its old creation time but gets the new label, which is why a digest and
# not a clock decides. The digest is taken again after each build: a source edited
# while the build read its context would otherwise get an image labelled with a
# tree it was not built from (exit 2).
f01_images_prepare() {
  fi_digest=$(f01_inputs_digest "$ROOT") || die "F01: cannot hash the image inputs (reason above)"
  fi_images="$F01_NODE_IMAGE"
  if [ "${1:-}" != node-only ]; then fi_images="$fi_images $F01_CLI_IMAGE"; fi
  if [ "${E2E_SKIP_BUILD:-0}" = 1 ]; then
    for fi_image in $fi_images; do
      docker image inspect "$fi_image" >/dev/null || die "E2E_SKIP_BUILD=1 but image $fi_image is missing"
      fi_label=$(f01_image_label "$fi_image") || die "F01: cannot read the label of $fi_image (reason above)"
      if f01_label_ok "$fi_digest" "$fi_label"; then
        log "image $fi_image was built from this tree (inputs sha256 $fi_digest)"
      elif [ "${E2E_ALLOW_STALE_IMAGES:-0}" = 1 ]; then
        log "WARNING: image $fi_image was not built from this tree (label '$fi_label', tree $fi_digest); E2E_ALLOW_STALE_IMAGES=1: running it anyway"
      else
        die "image $fi_image was not built from this tree (label '$fi_label', tree $fi_digest): rebuild without E2E_SKIP_BUILD=1 (or set E2E_ALLOW_STALE_IMAGES=1 to run it anyway)"
      fi
    done
    return 0
  fi
  log "building $F01_NODE_IMAGE (Dockerfile at the repo root; full log: $ART/build-node.log)"
  docker build --progress=plain --label "$F01_LABEL_KEY=$fi_digest" -t "$F01_NODE_IMAGE" . >"$ART/build-node.log" 2>&1 \
    || { tail -n 150 "$ART/build-node.log" >&2; die "node image build failed (last 150 lines above, full log $ART/build-node.log)"; }
  f01_digest_unchanged "$fi_digest" "$F01_NODE_IMAGE"
  if [ "${1:-}" = node-only ]; then return 0; fi
  log "building $F01_CLI_IMAGE (e2e/cli/Dockerfile; full log: $ART/build-cli.log)"
  docker build --progress=plain --label "$F01_LABEL_KEY=$fi_digest" -f e2e/cli/Dockerfile -t "$F01_CLI_IMAGE" . >"$ART/build-cli.log" 2>&1 \
    || { tail -n 150 "$ART/build-cli.log" >&2; die "CLI image build failed (last 150 lines above, full log $ART/build-cli.log)"; }
  f01_digest_unchanged "$fi_digest" "$F01_CLI_IMAGE"
}

# f01_digest_unchanged <digest taken before the build> <image>: the build inputs
# still have that digest. Dies with exit 2 when they changed during the build.
f01_digest_unchanged() {
  fd_now=$(f01_inputs_digest "$ROOT") || die "F01: cannot hash the image inputs after the build (reason above)"
  if [ "$fd_now" != "$1" ]; then die "F01: the build inputs changed while $2 was built (digest $1 before, $fd_now after): the label would not describe the image; run again"; fi
}

# f01_ensure_capture_image: the tcpdump sidecar image exists (the harness builds
# it with compose before the flow; a standalone run builds it here).
f01_ensure_capture_image() {
  fe_id=$(docker images -q "$F01_CAP_IMAGE") || die "F01: cannot list images (reason above)"
  if [ -n "$fe_id" ]; then return 0; fi
  if [ "${E2E_SKIP_BUILD:-0}" = 1 ]; then die "E2E_SKIP_BUILD=1 but image $F01_CAP_IMAGE is missing"; fi
  log "building $F01_CAP_IMAGE (e2e/tcpdump; full log: $ART/build-tcpdump.log)"
  docker build --progress=plain -t "$F01_CAP_IMAGE" e2e/tcpdump >"$ART/build-tcpdump.log" 2>&1 \
    || { tail -n 150 "$ART/build-tcpdump.log" >&2; die "tcpdump image build failed (last 150 lines above, full log $ART/build-tcpdump.log)"; }
}
