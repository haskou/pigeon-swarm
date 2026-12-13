#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: cargo tree and cargo metadata give the data, but no standard tool compares the resolved packages, versions and features of two workspaces.
# The checks of the fuzz harness (docs/security/fuzzing.md), sourced by run.sh, check.sh and selftest.sh.
#
# Parity: the parser under test must be the shipped one, so
# - every package of the product closure of fuzz/Cargo.lock (every package a product crate `pigeon-*`
#   of the fuzz lock reaches, the product crates and zbus included) is in the root Cargo.lock with the
#   same version, source and checksum (lock text only), and each lock holds exactly one zbus;
# - the resolved features of zbus are the same in both workspaces, every product crate resolves with
#   no feature but the pair `pigeon-platform:tokio-timer` in the fuzz workspace (no test-support: the
#   fuzzed code is the product build), and every
#   other package both workspaces resolve has the same features in both, but for the reviewed
#   product-only pairs of FUZZ_PRODUCT_ONLY_FEATURES (an unlisted or a stale pair fails);
# - no manifest or cargo config of the repository sets a panic abort (the known-panic rows rely on the
#   product unwinding to the adapter's scope join).
# Run judgement (cases 31 to 34): a nonzero fuzzer exit, a log without final stats, fewer executed
# units than seeds, or no seed at all fails the run.
#
# Every function prints why it fails on stderr and returns nonzero; none swallows a command's stderr.
# `FUZZ_CARGO` replaces the cargo executable (the self-test passes a fake).

# The targets `just fuzz-run` accepts.
FUZZ_TARGETS=(
    zbus_message secret_service_reply canary
    mailbox_wire directory_wire identity_records message_layers grants_and_proofs
    linking contact_card webp_image session_message opened_payload key_files yamux_frames
)

# The product-only features (`<package>:<feature>`): what the product workspace resolves and the fuzz
# workspace does not, measured on 2026-12-13, each with why it reaches no fuzzed parser. The features
# half of the parity fails on a product-only pair that is not listed here (a product member may have
# switched on a feature that changes a parser the harness fuzzes without it) and on a listed pair that
# is no longer product-only (stale). Every other package resolves the same features in both workspaces.
FUZZ_PRODUCT_ONLY_FEATURES=(
    # Float functions through libm instead of std; the users here (asn1-rs, der-parser, the bignum
    # crates) parse integers and bytes, not floats.
    num-traits:libm
    # The DFA engines of regex, used only by the build tools bindgen, prost-build and protobuf-codegen;
    # no shipped parser runs a regex.
    regex-automata:dfa-build regex-automata:dfa-search
    # Update hooks and WAL helpers of the database layer (pigeon-store); the harness opens no database.
    rusqlite:hooks rusqlite:wal
    # The pseudo-terminal calls of the terminal module and its tests; no parser.
    rustix:pty
    # `alloc`, or a `default` that is `std`, beside the `std` both workspaces resolve: no code of its own.
    base64:default serde:alloc serde_core:alloc serde_json:alloc tracing-core:default
    # Dev-dependency of the pigeon-sdk tests for the paused clock; resolver 3 keeps it out of normal
    # builds, and no fuzzed parser runs a tokio timer.
    tokio:test-util
    # Serde impls of TOML datetimes for proc-macro-crate, a build-time macro helper; no shipped parser.
    toml_datetime:serde
    # The GTK client. `std`: Error, io and file path impls and boxed results. smallvec: memory layout and
    # const constructors. stable_deref_trait: marker impls. Serde impls of flag sets and byte buffers.
    crypto-common:std digest:alloc digest:std form_urlencoded:std futures-executor:default getrandom:std
    idna:std rand_core:alloc rand_core:std siphasher:default siphasher:std url:default url:std
    smallvec:const_new smallvec:union stable_deref_trait:alloc stable_deref_trait:default
    stable_deref_trait:std bitflags:serde bitflags:serde_core bytes:serde
    # Source positions of build-time macros, and the bindings of browser and Windows calls: no parser.
    proc-macro2:span-locations web-sys:{ExtendableEvent,FetchEvent,Request,Response,ResponseType}
    web-sys:{Window,console} windows-sys:Win32_Globalization
)

fuzz_fail() {
    echo "fuzz: $*" >&2
    return 1
}

# fuzz_parity_locks <root Cargo.lock> <fuzz Cargo.lock>
fuzz_parity_locks() {
    python3 -I - "$1" "$2" <<'PY'
import sys, tomllib
from collections import deque

def load(path):
    try:
        with open(path, "rb") as handle:
            packages = tomllib.load(handle).get("package")
    except (OSError, tomllib.TOMLDecodeError) as error:
        sys.exit(f"fuzz: parity: {path} cannot be read as a lockfile: {error}")
    if not isinstance(packages, list) or not packages:
        sys.exit(f"fuzz: parity: {path} lists no package")
    return packages

root, fuzz = load(sys.argv[1]), load(sys.argv[2])
# The closure is walked in the fuzz lock from every product crate it holds (`pigeon-*`, the harness
# itself excepted): what the harness builds of the product. The root lock may list more (members the
# harness does not build); the resolved features are compared by fuzz_parity_features.
by_name = {}
for package in fuzz:
    by_name.setdefault(package["name"], []).append(package)

def resolve(dependency):
    parts = dependency.split(" ")
    candidates = by_name.get(parts[0], [])
    if len(parts) > 1:
        candidates = [package for package in candidates if package["version"] == parts[1]]
    if len(candidates) != 1:
        sys.exit(f"fuzz: parity: the fuzz lock does not name one package for {dependency!r}")
    return candidates[0]

if len(by_name.get("zbus", [])) != 1:
    sys.exit("fuzz: parity: the fuzz lock does not hold exactly one zbus")
products = [package for package in fuzz
            if package["name"].startswith("pigeon-") and package["name"] != "pigeon-fuzz"]
if not any(package["name"] == "pigeon-platform" for package in products):
    sys.exit("fuzz: parity: the fuzz lock holds no pigeon-platform, the crate of the fuzzed adapter")
closure, queue = {}, deque(products)
while queue:
    package = queue.popleft()
    key = (package["name"], package["version"])
    if key in closure:
        continue
    closure[key] = package
    queue.extend(resolve(dependency) for dependency in package.get("dependencies", []))

in_root = {(package["name"], package["version"]): package for package in root}
failures = []
if sum(1 for package in root if package["name"] == "zbus") != 1:
    failures.append("the root lock does not hold exactly one zbus")
for key, package in sorted(closure.items()):
    other = in_root.get(key)
    if other is None:
        names = sorted(p["version"] for p in root if p["name"] == key[0])
        failures.append(f"{key[0]} {key[1]} of the fuzz lock is not in the root lock (it has {names or 'none'})")
    elif other.get("checksum") != package.get("checksum") or other.get("source") != package.get("source"):
        failures.append(f"{key[0]} {key[1]} has another checksum or source in the fuzz lock")
for failure in failures:
    print(f"fuzz: parity: {failure}", file=sys.stderr)
if failures:
    sys.exit(1)
print(f"fuzz: parity: {len(closure)} packages of the product closure ({len(products)} product crates) "
      "equal in version and checksum")
PY
}

# fuzz_parity_features <root features> <fuzz features>: files of fuzz_features rows.
fuzz_parity_features() {
    python3 -I - "$1" "$2" "${FUZZ_PRODUCT_ONLY_FEATURES[*]}" <<'PY'
import sys

failures = []

def resolved(path, label):
    # A row is `<name> v<version> [(<source>)]|<features>`. The host and target rows of one package are
    # joined; a name and version from two sources is refused, so no second entry goes unread.
    found = {}
    try:
        with open(path, encoding="utf-8") as handle:
            rows = [row.partition("|") for row in handle.read().splitlines()]
    except OSError as error:
        sys.exit(f"fuzz: parity: {path} cannot be read: {error}")
    for package, bar, features in rows:
        if bar:
            name, version, *source = package.replace(" (proc-macro)", "").split()
            found.setdefault((name, version[1:]), {}).setdefault(" ".join(source), set()).update(
                filter(None, features.removesuffix(" (*)").split(",")))
    for (name, version), each in sorted(found.items()):
        if len(each) != 1:
            failures.append(f"the {label} workspace resolves {name} {version} {len(each)} times")
    return {key: set().union(*each.values()) for key, each in found.items()}

root, fuzz = resolved(sys.argv[1], "product"), resolved(sys.argv[2], "fuzz")
allowed = set()
for pair in sys.argv[3].split():
    name, _, feature = pair.partition(":")
    if not name or not feature:
        sys.exit(f"fuzz: parity: {pair!r} of FUZZ_PRODUCT_ONLY_FEATURES is not <package>:<feature>")
    allowed.add((name, feature))
for label, packages in (("product", root), ("fuzz", fuzz)):
    count = sum(1 for (name, _) in packages if name == "zbus")
    if count != 1:
        sys.exit(f"fuzz: parity: the {label} workspace resolves {count} packages named zbus")
product_zbus = next(features for (name, _), features in root.items() if name == "zbus")
harness_zbus = next(features for (name, _), features in fuzz.items() if name == "zbus")
if product_zbus != harness_zbus:
    failures.append(f"zbus features differ: product {sorted(product_zbus)}, fuzz {sorted(harness_zbus)}")
# Every product crate is built as the product builds it: with no feature but the one pair below (none has
# a default, and `test-support` is for tests only). Every other package both workspaces resolve has the same features in
# both, but for the listed product-only pairs: the harness never builds a feature the product lacks, and
# the product builds no feature the harness lacks that nobody reviewed.
# The one pair a product crate resolves here: `pigeon-sdk` enables it, as the product build does.
product_resolved = {("pigeon-platform", "tokio-timer")}
shared, seen = 0, set()
for (name, version), features in sorted(fuzz.items()):
    if name.startswith("pigeon-") and name != "pigeon-fuzz":
        unlisted = sorted(f for f in features if (name, f) not in product_resolved)
        if unlisted:
            failures.append(f"{name} resolves features {unlisted} in the fuzz workspace")
        continue
    if (name, version) not in root:
        continue
    shared += 1
    product = root[(name, version)]
    extra = sorted(features - product)
    if extra:
        failures.append(f"{name} {version} resolves features {extra} in the fuzz workspace only")
    for feature in sorted(product - features):
        if (name, feature) in allowed:
            seen.add((name, feature))
        else:
            failures.append(f"{name} {version} resolves feature {feature!r} in the product only, and it is "
                            "not in FUZZ_PRODUCT_ONLY_FEATURES")
for name, feature in sorted(allowed - seen):
    failures.append(f"{name}:{feature} of FUZZ_PRODUCT_ONLY_FEATURES is no longer product-only (stale)")
for failure in failures:
    print(f"fuzz: parity: {failure}", file=sys.stderr)
if failures:
    sys.exit(1)
print(f"fuzz: parity: zbus features equal ({', '.join(sorted(product_zbus)) or 'none'}); no product crate "
      f"has a feature; {shared} shared packages resolve the same features, the {len(allowed)} listed "
      "product-only pairs apart")
PY
}

# fuzz_no_panic_abort <repository root>
fuzz_no_panic_abort() {
    local root=$1 hits status=0
    # A folder with no manifest is a search that found nothing to read, never a pass (BSD grep answers
    # 1, not 2, for a missing folder).
    local first=""
    if [[ -d $root ]]; then
        first=$(find "$root" -name Cargo.toml -type f -print -quit) || {
            fuzz_fail "parity: the search for a manifest under '$root' failed"
            return 1
        }
    fi
    if [[ -z $first ]]; then
        fuzz_fail "parity: no manifest under '$root' to search for a panic abort"
        return 1
    fi
    # grep: 0 a hit, 1 none, anything else an error (never read as none). Every `config` and
    # `config.toml` is read, not only those under `.cargo/`: a superset.
    hits=$(grep -rnE --include=Cargo.toml --include=config.toml --include=config \
        --exclude-dir=target --exclude-dir=node_modules --exclude-dir=.git \
        "panic[[:space:]]*=[[:space:]]*[\"']abort[\"']|panic=abort" "$root") || status=$?
    case $status in
    0)
        fuzz_fail "parity: a manifest sets a panic abort, the known-panic rows no longer hold: $hits"
        return 1
        ;;
    1) echo "fuzz: parity: no manifest or cargo config sets a panic abort" ;;
    *)
        fuzz_fail "parity: the search for a panic abort failed (grep exit $status)"
        return 1
        ;;
    esac
}

# fuzz_features <manifest> <output>: one row per package and target kind of every workspace member, with
# the features it resolves; cargo tree marks a repeated row with ` (*)`.
fuzz_features() {
    "${FUZZ_CARGO:-cargo}" tree --workspace --target all --locked --offline --prefix none \
        -e normal,build,dev -f '{p}|{f}' --manifest-path "$1" >"$2"
}

# fuzz_parity <repository root>: the lock half always, the feature half with cargo.
fuzz_parity() {
    local root=$1 work status=0
    fuzz_parity_locks "$root/Cargo.lock" "$root/fuzz/Cargo.lock" || status=1
    fuzz_no_panic_abort "$root" || status=1
    # The callers run this under `if` or `||`, where errexit never fires: every substitution of these
    # checks is checked by hand.
    work=$(mktemp -d) || {
        fuzz_fail "parity: no temporary folder"
        return 1
    }
    if fuzz_features "$root/Cargo.toml" "$work/root.txt" &&
        fuzz_features "$root/fuzz/Cargo.toml" "$work/fuzz.txt"; then
        fuzz_parity_features "$work/root.txt" "$work/fuzz.txt" || status=1
    else
        fuzz_fail "parity: cargo tree failed" || status=1
    fi
    rm -rf "$work"
    return "$status"
}

# fuzz_same_lock <checked lock> <lock the build used>: cargo-fuzz builds a copy of the repository, so
# the lock it built with must be the one the parity checked, byte for byte.
fuzz_same_lock() {
    if ! cmp -s "$1" "$2"; then
        fuzz_fail "the fuzz build used another lock than the checked one ($2 differs from $1)"
        return 1
    fi
}

# fuzz_check_seconds <seconds>: a positive integer, no default.
fuzz_check_seconds() {
    if [[ ! ${1-} =~ ^[1-9][0-9]*$ ]]; then
        fuzz_fail "seconds must be a positive integer, got '${1-}'"
        return 1
    fi
}

# fuzz_check_target <target>
fuzz_check_target() {
    local known
    for known in "${FUZZ_TARGETS[@]}"; do
        [[ ${1-} == "$known" ]] && return 0
    done
    fuzz_fail "unknown target '${1-}' (known: ${FUZZ_TARGETS[*]})"
}

# fuzz_warm_base_image <dev>: print the base image tag of the fuzz image and make sure that image is
# there, with `dev @build` only when it is absent. run.sh calls this inside `$(...)`, where errexit does
# not apply (bash 3.2), so each call here ends in `|| return 1`: a failing daemon, `dev @image` or
# `dev @build` reaches stderr and stops the run, never read as "absent" and never swallowed.
# `dev @image` and `dev @build` return before any `docker run`, so no call here starts a container: an
# extra `dev true` would create the card worktree's target volume (pigeon-target-<card>) empty, and the
# card tier would pay a cold build.
fuzz_warm_base_image() {
    local dev=$1 base present
    base=$("$dev" @image) || return 1
    # `image ls -q` prints the id of a present image and nothing for an absent one. Taken on a line of
    # its own with `|| return 1`, so a daemon error reaches stderr and stops the run, never read as
    # "absent".
    present=$(docker image ls -q "$base") || return 1
    if [[ -z $present ]]; then
        # Its output goes to stderr: the tag is this function's stdout.
        "$dev" @build >&2 || return 1
    fi
    printf '%s\n' "$base"
}

# fuzz_judge_run <fuzzer exit status> <log> <corpus folder> <artifact folder>
fuzz_judge_run() {
    local status=$1 log=$2 corpus=$3 artifacts=$4 seeds units found
    if [[ $status -ne 0 ]]; then
        # A missing artifact folder is an answer of its own, never a silent empty list.
        if [[ -d $artifacts ]]; then
            found=$(find "$artifacts" -type f | tr '\n' ' ') || found="(the artifact folder $artifacts cannot be listed)"
        else
            found="(no artifact folder $artifacts)"
        fi
        fuzz_fail "the fuzzer exited $status; artifacts: $found"
        return 1
    fi
    if [[ ! -d $corpus ]]; then
        fuzz_fail "the seed folder $corpus does not exist: the run started from nothing"
        return 1
    fi
    seeds=$(find "$corpus" -maxdepth 1 -type f -name 'seed-*' | wc -l | tr -d ' ') || {
        fuzz_fail "the seed folder $corpus cannot be listed"
        return 1
    }
    if [[ $seeds -eq 0 ]]; then
        fuzz_fail "the seed folder $corpus is empty: the run started from nothing"
        return 1
    fi
    units=$(sed -n 's/^stat::number_of_executed_units:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$log" | tail -n 1) || {
        fuzz_fail "the log $log cannot be read"
        return 1
    }
    if [[ -z $units ]]; then
        fuzz_fail "the log $log has no final stats (stat::number_of_executed_units)"
        return 1
    fi
    if [[ $units -lt $seeds ]]; then
        fuzz_fail "$units executed units for $seeds seeds: the seeds did not all run"
        return 1
    fi
    echo "fuzz: run passed: $units executed units, $seeds seeds; last status line:"
    # A report line, not a check: a log without a status line already passed on its final stats.
    grep -E '^#[0-9]+' "$log" | tail -n 1 || true
}

# fuzz_output_fix: the fix of an output volume the run user cannot write. `FUZZ_OUT_VOLUME` is the
# name of the volume, which run.sh passes into the container.
fuzz_output_fix() {
    local volume=${FUZZ_OUT_VOLUME:-pigeon-fuzz-out}
    echo "the volume $volume is not writable by uid $(id -u) (Docker gives a volume the mode of the" \
        "image's /fuzz-out only while it is empty; one filled elsewhere keeps its root owner); fix:" \
        "\`docker volume rm $volume\` on the host (it holds fuzz output only, every run empties it)" \
        "and run again"
}

# fuzz_check_output_folder <output folder>: the run user can make and remove a folder there. Checked
# before the snapshot and the parity, so a run that cannot keep its output costs nothing.
fuzz_check_output_folder() {
    local folder=$1 probe
    if [[ ! -d $folder ]]; then
        fuzz_fail "the output folder $folder does not exist; $(fuzz_output_fix)"
        return 1
    fi
    # A unique name: a probe left by a killed run (the container shell is often pid 1) never reads as an
    # unwritable folder. mktemp and rmdir print their own reason on stderr; nothing is hidden.
    if ! probe=$(mktemp -d "$folder/.pigeon-fuzz-write-probe.XXXXXX"); then
        fuzz_fail "the output folder $folder is not writable; $(fuzz_output_fix)"
        return 1
    fi
    if ! rmdir "$probe"; then
        fuzz_fail "the probe folder $probe cannot be removed; $(fuzz_output_fix)"
        return 1
    fi
}

# fuzz_run_target <target> <seconds> <output folder> <fuzz dir>
fuzz_run_target() {
    local target=$1 seconds=$2 out=$3/$1 fuzz_dir=$4 status
    [[ -n $3 && -n $1 ]] || { fuzz_fail "fuzz_run_target needs a target and an output folder"; return 1; }
    # Every run starts from an empty folder: the seeds the target writes are the whole corpus, and the
    # artifacts are this run's only (docs/security/fuzzing.md, "Running"). The callers run this under
    # `||`, where errexit never fires: a folder that cannot be emptied or made stops the run here, before
    # the fuzzer starts without its seed folder.
    rm -rf "${out:?}" || {
        fuzz_fail "the output folder $out of an earlier run cannot be removed; $(fuzz_output_fix)"
        return 1
    }
    mkdir -p "$out/corpus" "$out/artifacts" || {
        fuzz_fail "the output folder $out cannot be made; $(fuzz_output_fix)"
        return 1
    }
    # The fuzzer's output goes to the caller unchanged (tee) and to the log the judgement reads; its exit
    # status is kept apart from the pipeline's, so neither `pipefail` nor `tee` can hide it.
    # `if` keeps `set -e` of a caller from ending the group before the status is written.
    {
        if PIGEON_FUZZ_SEED_DIR=$out/corpus "${FUZZ_CARGO:-cargo}" fuzz run --sanitizer none \
            --debug-assertions --fuzz-dir "$fuzz_dir" "$target" "$out/corpus" -- \
            -max_total_time="$seconds" -timeout=30 -rss_limit_mb=2048 -print_final_stats=1 \
            -artifact_prefix="$out/artifacts/" 2>&1; then
            echo 0 >"$out/status"
        else
            echo "$?" >"$out/status"
        fi
    } | tee "$out/run.log"
    # No status file means the group ended before the fuzzer returned: 125, a failure, said aloud.
    if [[ -f $out/status ]]; then
        status=$(<"$out/status") || {
            fuzz_fail "the status file in $out cannot be read"
            return 1
        }
    else
        echo "fuzz: no status file in $out: the fuzzer did not return" >&2
        status=125
    fi
    fuzz_judge_run "$status" "$out/run.log" "$out/corpus" "$out/artifacts"
}
