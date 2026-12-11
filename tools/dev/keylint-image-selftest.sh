#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the key-type lint image selection: tools/dev/keylint-image.sh
# and its use in ./dev. Run: bash tools/dev/keylint-image-selftest.sh   (exit 0 = every check holds)
#
# A fake `docker` answers `image inspect` from a file. Every check also runs against a planted copy
# of the selection that always says yes, and the control section requires the check to reject it. Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }

# --- a fake docker: the label of every image is the content of $work/label (no file: no image) ----
mkdir -p "$work/bin"
cat >"$work/bin/docker" <<'SH'
#!/bin/sh
[ "$1 $2" = "image inspect" ] || { echo "fake docker: unexpected call $*" >&2; exit 9; }
[ -f "$FAKE_DOCKER_LABEL" ] || exit 1
cat "$FAKE_DOCKER_LABEL"
SH
chmod +x "$work/bin/docker"
export FAKE_DOCKER_LABEL="$work/label"
export PATH="$work/bin:$PATH"

# Runs a library file in a subshell. <library> <command...>
unset DEV_KEYLINT KEYLINT_IMAGE_REPO
# shellcheck disable=SC1090 # the library is chosen by the caller: the real one or a planted copy
under() { local lib=$1; shift; ( . "$lib"; "$@" ); }

# --- the checks: <library> -----------------------------------------------------------------------
assertions() {
    local lib=$1 rc tag want
    wanted() { under "$lib" keylint_image_wanted "$@" && echo yes || echo "no$?"; }
    [[ $(wanted just guards) == yes ]] || fail "just guards must select the image"
    [[ $(wanted just guards-card) == yes ]] || fail "just guards-card must select the image (case 46)"
    [[ $(wanted just guards-keylint) == yes ]] || fail "just guards-keylint must select the image (case 46)"
    [[ $(wanted just guards-scan) == no1 ]] || fail "just guards-scan runs no lint and must keep the main image"
    [[ $(wanted just guards-self-tests) == no1 ]] || fail "just guards-self-tests runs no lint and must keep the main image"
    [[ $(wanted just ci) == yes ]] || fail "just ci must select the image"
    [[ $(wanted just ci-crate pigeon-crypto) == yes ]] || fail "just ci-crate must select the image"
    [[ $(wanted just reuse) == no1 ]] || fail "just reuse must keep the main image"
    [[ $(wanted cargo test) == no1 ]] || fail "cargo test must keep the main image"
    [[ $(wanted) == no1 ]] || fail "no arguments must keep the main image"
    [[ $(DEV_KEYLINT=1 wanted cargo test) == yes ]] || fail "DEV_KEYLINT=1 must force the image"
    [[ $(DEV_KEYLINT=0 wanted just guards) == no1 ]] || fail "DEV_KEYLINT=0 must forbid the image"
    [[ $(DEV_KEYLINT=2 wanted just guards 2>/dev/null) == no2 ]] || fail "a bad DEV_KEYLINT must be an error"

    want=$(under "$lib" keylint_recipe_hash "$root/tools/guards/keylint")
    [[ ${#want} == 16 ]] || fail "the recipe hash is 16 hex characters, got '$want'"
    tag=$(under "$lib" keylint_image_tag pigeon-dev:abc123)
    [[ $tag == pigeon-keylint-nightly:abc123 ]] || fail "image tag: $tag"
    tag=$(KEYLINT_IMAGE_REPO=other under "$lib" keylint_image_tag pigeon-dev:abc123-linux-amd64)
    [[ $tag == other:abc123-linux-amd64 ]] || fail "image tag with repo and platform: $tag"

    rm -f "$work/label"
    if out=$(under "$lib" keylint_require_image pigeon-dev:abc123 "$root" 2>"$work/why"); then
        fail "a missing image must stop the command (printed '$out')"
    elif ! grep -q 'bash tools/guards/keylint/image.sh' "$work/why"; then
        fail "the message for a missing image must name 'bash tools/guards/keylint/image.sh': $(cat "$work/why")"
    fi
    printf '%s\n' "0000000000000000" >"$work/label"
    if out=$(under "$lib" keylint_require_image pigeon-dev:abc123 "$root" 2>"$work/why"); then
        fail "an image built from another recipe must stop the command (printed '$out')"
    elif ! grep -q 'bash tools/guards/keylint/image.sh' "$work/why"; then
        fail "the message for a stale image must name 'bash tools/guards/keylint/image.sh'"
    fi
    printf '%s\n' "$want" >"$work/label"
    rc=0
    out=$(under "$lib" keylint_require_image pigeon-dev:abc123 "$root" 2>/dev/null) || rc=$?
    [[ $rc == 0 && $out == pigeon-keylint-nightly:abc123 ]] || fail "a current image must be used (rc $rc, '$out')"
}

# --- ./dev uses the selection, before the wasm image -----------------------------------------------
dev_wiring() {
    local dev_file=$1 call wasm
    call=$(grep -n 'keylint_image_wanted "\$@"' "$dev_file" | head -n 1 | cut -d: -f1 || true)
    wasm=$(grep -n 'wasm_image_wanted "\$@"' "$dev_file" | head -n 1 | cut -d: -f1 || true)
    [[ -n $call ]] || { echo "dev does not call keylint_image_wanted"; return 1; }
    [[ -n $wasm && $call -lt $wasm ]] || { echo "dev must choose the lint image before the wasm image"; return 1; }
    # shellcheck disable=SC2016 # the text searched for contains a literal $IMAGE
    grep -q 'keylint_require_image "\$IMAGE"' "$dev_file" || { echo "dev does not require the image"; return 1; }
}

echo "== image selection against the real functions =="
assertions "$here/keylint-image.sh"
dev_wiring "$root/dev" || fail "./dev wiring: $(dev_wiring "$root/dev" 2>&1 || true)"

echo "== negative controls: planted bugs must be caught =="
planted_ok() {  # a selection that always says yes and never checks the image
    mkdir -p "$work/planted"
    cat >"$work/planted/always.sh" <<'SH'
keylint_image_wanted() { return 0; }
keylint_recipe_hash() { printf '0000000000000000\n'; }
keylint_image_tag() { printf 'pigeon-keylint-nightly:%s\n' "${1#*:}"; }
keylint_require_image() { keylint_image_tag "$1"; }
SH
}
planted_ok
before=$failures
assertions "$work/planted/always.sh" 2>/dev/null
if [[ $failures -eq $before ]]; then fail "the planted always-yes selection was NOT caught (the checks are vacuous)"; else failures=$before; echo "ok: planted bug caught: always-yes-selection"; fi

sed 's/keylint_image_wanted "\$@"/true/' "$root/dev" >"$work/planted/dev-no-call"
if dev_wiring "$work/planted/dev-no-call" >/dev/null 2>&1; then fail "a ./dev without the selection was NOT caught"; else echo "ok: planted bug caught: dev-without-selection"; fi
python3 -I - "$root/dev" "$work/planted/dev-late" <<'PY'
import sys
text = open(sys.argv[1], encoding="utf-8").read()
call = 'keylint_image_wanted "$@"'
wasm = 'wasm_image_wanted "$@"'
# swap the two probes: the lint image is then chosen after the wasm image
text = text.replace(call, "@@").replace(wasm, call).replace("@@", wasm)
open(sys.argv[2], "w", encoding="utf-8").write(text)
PY
if dev_wiring "$work/planted/dev-late" >/dev/null 2>&1; then fail "a ./dev choosing the lint image after the wasm image was NOT caught"; else echo "ok: planted bug caught: dev-selection-after-wasm"; fi

if [[ $failures -ne 0 ]]; then echo "keylint-image selftest: $failures FAILED" >&2; exit 1; fi
echo "keylint-image selftest: all checks passed"
