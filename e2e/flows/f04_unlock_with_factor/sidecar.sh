# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F04: the Secret Service sidecar (card PS-023, holder SL-HOLD-PS959 S1 to S3,
# ADR 0008 section 2.3 rule 5 (d)): its image, its container, the oracle that
# reads and changes the keyring past the product, and its clean-up. Functions only,
# sourced by flow.sh. Needs `log`, `die`, `ROOT` and `ART`, the names of flow.sh and
# `f01_wait_for`.
#
# The sidecar is a test image (e2e/secret-service): `dbus-daemon` and
# `gnome-keyring-daemon` as uid 65532 on a pinned Debian base, no network, a
# read-only root, every capability dropped, no-new-privileges, pids and memory
# caps. Its bus socket is on a named volume (never a bind mount) that CLI runs mount
# read-only at /run/user/65532; its keyring home is a second volume that no CLI
# run mounts; its login password is drawn at start and never leaves the container.

# What this run created of the sidecar's: names, one per `f04_own`.
F04_OWNED=" "

# f04_own <name>: this run created that container or volume.
f04_own() {
  F04_OWNED="$F04_OWNED$1 "
}

# f04_owns <name>: this run created it.
f04_owns() {
  case "$F04_OWNED" in *" $1 "*) return 0 ;; esac
  return 1
}

# f04_sidecar_digest: the sha256 of the build inputs of the sidecar image, in a
# fixed order (its Dockerfile, bus configuration, process 1 and the oracle). A
# label of the image carries it, so a stale image is refused (as F01 does for the
# node and CLI images).
f04_sidecar_digest() {
  fsd4_files="e2e/secret-service/Dockerfile e2e/secret-service/session.conf e2e/secret-service/sidecar.py tools/dev/secret-service/control.py"
  for fsd4_file in $fsd4_files; do
    [ -f "$ROOT/$fsd4_file" ] || { echo "f04_sidecar_digest: $fsd4_file is missing" >&2; return 2; }
  done
  (
    cd "$ROOT" || exit 2
    # shellcheck disable=SC2086 # the paths have no space
    cat $fsd4_files | { sha256sum 2>/dev/null || shasum -a 256; } | awk '{ print $1 }'
  )
}

# f04_sidecar_image_prepare: builds the sidecar image (or, with E2E_SKIP_BUILD=1,
# checks the one that exists was built from this tree), as F01 does for the
# others. The oracle comes in as the named build context `oracle`.
f04_sidecar_image_prepare() {
  fsi4_digest=$(f04_sidecar_digest) || die "F04: cannot hash the sidecar image inputs (reason above)"
  if [ "${E2E_SKIP_BUILD:-0}" = 1 ]; then
    docker image inspect "$F04_SIDECAR_IMAGE" >/dev/null || die "E2E_SKIP_BUILD=1 but image $F04_SIDECAR_IMAGE is missing"
    fsi4_label=$(f01_image_label "$F04_SIDECAR_IMAGE") || die "F04: cannot read the label of $F04_SIDECAR_IMAGE (reason above)"
    if [ "$fsi4_label" = "$fsi4_digest" ]; then
      log "image $F04_SIDECAR_IMAGE was built from this tree (inputs sha256 $fsi4_digest)"
    elif [ "${E2E_ALLOW_STALE_IMAGES:-0}" = 1 ]; then
      log "WARNING: image $F04_SIDECAR_IMAGE was not built from this tree (label '$fsi4_label', tree $fsi4_digest); E2E_ALLOW_STALE_IMAGES=1: running it anyway"
    else
      die "image $F04_SIDECAR_IMAGE was not built from this tree (label '$fsi4_label', tree $fsi4_digest): rebuild without E2E_SKIP_BUILD=1"
    fi
    return 0
  fi
  log "building $F04_SIDECAR_IMAGE (e2e/secret-service; full log: $ART/build-secret-service.log)"
  docker build --progress=plain --label "$F01_LABEL_KEY=$fsi4_digest" \
    --build-context "oracle=$ROOT/tools/dev/secret-service" \
    -f e2e/secret-service/Dockerfile -t "$F04_SIDECAR_IMAGE" e2e/secret-service >"$ART/build-secret-service.log" 2>&1 \
    || { tail -n 150 "$ART/build-secret-service.log" >&2; die "sidecar image build failed (last 150 lines above, full log $ART/build-secret-service.log)"; }
}

# f04_preflight: none of the sidecar's names exists. Run before anything is created.
f04_preflight() {
  fp4_containers=$(docker ps -a --format '{{.Names}}') || die "F04: cannot list containers (reason above)"
  fp4_volumes=$(docker volume ls -q) || die "F04: cannot list volumes (reason above)"
  if f01_listed "$fp4_containers" "$F04_SIDECAR"; then die "F04: the container $F04_SIDECAR exists (another run with prefix $F01_PREFIX? remove it, or pick another E2E_F04_PREFIX)"; fi
  for fp4_name in "$F04_BUS_VOLUME" "$F04_KEYRING_VOLUME"; do
    if f01_listed "$fp4_volumes" "$fp4_name"; then die "F04: the volume $fp4_name exists (another run with prefix $F01_PREFIX? remove it, or pick another E2E_F04_PREFIX)"; fi
  done
}

f04_sidecar_healthy() {
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$F04_SIDECAR")" = healthy ]
}

# f04_start_sidecar: the two volumes and the container, then waits for its
# healthcheck (the default collection of the keyring exists, so the first item
# can be stored).
f04_start_sidecar() {
  docker volume create --label "$E2E_VOLUME_LABEL" "$F04_BUS_VOLUME" >"$F01_DIR/bus-volume-create.log" 2>&1 \
    || { cat "$F01_DIR/bus-volume-create.log" >&2; die "F04: cannot create the bus volume"; }
  f04_own "$F04_BUS_VOLUME"
  docker volume create --label "$E2E_VOLUME_LABEL" "$F04_KEYRING_VOLUME" >"$F01_DIR/keyring-volume-create.log" 2>&1 \
    || { cat "$F01_DIR/keyring-volume-create.log" >&2; die "F04: cannot create the keyring volume"; }
  f04_own "$F04_KEYRING_VOLUME"
  docker run -d --name "$F04_SIDECAR" --network none --init \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 64 --memory 256m \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m,uid=65532,gid=65532,mode=0700 \
    -v "$F04_BUS_VOLUME:/run/user/65532" -v "$F04_KEYRING_VOLUME:/keyring-home" \
    "$F04_SIDECAR_IMAGE" >"$F01_DIR/sidecar-run.log" 2>&1 \
    || { cat "$F01_DIR/sidecar-run.log" >&2; die "F04: cannot start the sidecar"; }
  f04_own "$F04_SIDECAR"
  if ! f01_wait_for "the sidecar to be ready" 90 f04_sidecar_healthy; then
    docker logs "$F04_SIDECAR" >&2 || echo "e2e: (also: could not read the sidecar logs)" >&2
    die "F04: the sidecar did not become healthy"
  fi
  log "F04: the Secret Service sidecar is ready"
}

# f04_oracle <command> <argument>...: a command of tools/dev/secret-service/control.py
# run in the sidecar, as the sidecar's uid, against its bus. It shares no code with
# the product's adapter, so a bug of the adapter cannot hide itself. Prints the
# command's output; exits with its status.
f04_oracle() {
  docker exec -e DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/65532/bus "$F04_SIDECAR" \
    python3 -I /opt/oracle/control.py "$@"
}

# f04_cleanup: removes only what this run created, containers first, then volumes;
# returns 1, after trying everything, when a removal failed. Safe to call twice.
f04_cleanup() {
  fc4_rc=0
  if [ "$F04_OWNED" = " " ]; then return 0; fi
  fc4_names=$(docker ps -a --format '{{.Names}}') || { log "F04 cleanup: cannot list containers (reason above)"; return 1; }
  if f01_listed "$fc4_names" "$F04_SIDECAR" && f04_owns "$F04_SIDECAR"; then
    docker rm -f -v "$F04_SIDECAR" >/dev/null || { log "F04 cleanup: could not remove container $F04_SIDECAR"; fc4_rc=1; }
  fi
  fc4_volumes=$(docker volume ls -q) || { log "F04 cleanup: cannot list volumes (reason above)"; return 1; }
  for fc4_volume in "$F04_BUS_VOLUME" "$F04_KEYRING_VOLUME"; do
    if f01_listed "$fc4_volumes" "$fc4_volume" && f04_owns "$fc4_volume"; then
      docker volume rm "$fc4_volume" >/dev/null || { log "F04 cleanup: could not remove volume $fc4_volume"; fc4_rc=1; }
    fi
  done
  F04_OWNED=" "
  return "$fc4_rc"
}

# f04_leftover_count: how many of the sidecar's names still exist, whoever owns them.
f04_leftover_count() {
  fl4_containers=$(docker ps -a --format '{{.Names}}') || return 2
  fl4_volumes=$(docker volume ls -q) || return 2
  fl4_n=0
  if f01_listed "$fl4_containers" "$F04_SIDECAR"; then fl4_n=$((fl4_n + 1)); fi
  for fl4_name in "$F04_BUS_VOLUME" "$F04_KEYRING_VOLUME"; do
    if f01_listed "$fl4_volumes" "$fl4_name"; then fl4_n=$((fl4_n + 1)); fi
  done
  printf '%s\n' "$fl4_n"
}
