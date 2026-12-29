#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: cargo cannot report which features a finished artifact was built with; no standard tool proves a shipped build carries no `test-support` code.
#
# Why: `pigeon-crypto` and `pigeon-platform` have a `test-support` feature that
# adds test-only constructors and helpers (`TemporaryIdentity::
# generate_with_registration_id`, the clock doubles, the key-file mode helpers).
# The dev-dependencies of `pigeon-node`, `pigeon-sdk` and `pigeon-store` switch
# it on. Cargo unifies features per build: a recipe that builds tests in the same
# invocation as the product (`--tests`, `--all-targets`, `--test <name>`) would
# compile the feature into the shipped library. The static rules in
# `tools/guards` watch the dependency edges; this script watches the build
# itself, so a wrong recipe is caught even when the manifests are right.
#
# Seven subcommands (the seventh, `notices`, is the third-party notices check of the
# products; it shares this file because `just product` runs one checker, and is not
# about `test-support`):
#   check   <cargo-json-file> <package>...   a `cargo build --message-format=json`
#           log: every `compiler-artifact` line carries a package id and a
#           readable features array (anything else fails: a changed cargo
#           format must not pass silently); no workspace artifact was built with
#           the feature `test-support`; every listed package was built as a
#           workspace package (an empty log must not pass); and no workspace
#           library or binary file contains the symbol name of a `test-support`
#           item (PAC_MARKERS);
#   scan    <recipe-file>...                 no build line of a recipe (justfile,
#           Dockerfile) asks for tests, benches, examples, all features or the
#           feature. A build line is `cargo [+toolchain|-option]... b|build|
#           install|rustc|r|run` or a call of this script's `build`; `\`
#           continuation lines are joined and comment lines are ignored;
#   wiring  <root>                           the recipes of <root> really run the
#           checks: `product` is a stage, its recipe body runs `build`, `scan`
#           and `sync`, each alone on its line with plain arguments (no `||`,
#           `;`, `&`, `$`), plus `product-member-check.sh` alone on its line
#           without arguments and `notices check` exactly once (a `notices write`
#           before it would make the check always green), and no other line; each
#           product Dockerfile is a closed list: only the instructions of
#           PAC_DOCKERFILE_INSTRUCTIONS, no exec-form RUN, no `cargo` word in a
#           RUN or a non-comment line, and every RUN has a shape of
#           PAC_DOCKERFILE_RUN_PATTERNS / PAC_DOCKERFILE_RUN_EXACT (the build
#           RUN is `build --release -p <package>` then `&& install`, nothing else).
#           A mention in a comment never counts;
#   sync    [root]                           every item that `cfg` gates on
#           `test-support` in crates/core, crates/crypto, crates/crypto-base, crates/crypto-primitives, crates/fsio, crates/key-protection, crates/keys, crates/platform, crates/sdk, crates/secret-bus, crates/sqlcipher and crates/store is named in
#           PAC_MARKERS or in PAC_SYNC_EXCLUDED with a reason, and no other
#           crate defines the feature, so a new test-only item cannot go
#           unscanned. A gated statement is refused, except the one-line calls
#           of a closed list of hook modules, each counted as its module:
#           `crate::work_count::<hook>(<plain arguments>);`,
#           `crate::kdf_timing::<hook>(<plain arguments>);`,
#           `crate::call_seam::<hook>(<plain arguments>);` and
#           `crate::argon2_group::<hook>();` with no argument;
#   build   [cargo build args...]            runs `cargo build --locked
#           --message-format=json-render-diagnostics <args>` through clippy-driver with
#           `CLIPPY_ARGS=-Dwarnings` and then `check` on its log with the packages of PAC_REQUIRED (default
#           `pigeon-crypto pigeon-platform`). The negative control passes
#           `--all-targets` here and expects exit 1;
#   wrap    <command...>                      runs the command (a release test or measurement
#           build) with the wrapper and flag of `build`, and no log check; any other release
#           build of a binary crate is a compile error (its main.rs);
#   notices write|check [root]               the third-party notices of PAC_NOTICES_PACKAGES,
#           written by cargo-about (about.toml, about.hbs) offline and locked. `write` replaces the files
#           (`just notices`). `check` (`just notices-check`, stage `product`)
#           regenerates them into a temporary folder and fails, naming the file,
#           when a committed file is missing or differs; when a required text is
#           missing (PAC_NOTICES_REQUIRED: a section of the file that lists the
#           crate and holds the text); or when about.toml `accepted` differs from
#           the deny.toml `[licenses]` allow list, or its per-crate `accepted`
#           tables from the deny.toml `exceptions` (as sets, the order of
#           `accepted` is cargo-about's priority).
#
# Use:   bash tools/dev/product-artifact-check.sh build --release -p pigeon-node
# Or source it and call the `pac_*` functions.
# Self-test with planted bugs, docker-free: `bash tools/dev/product-artifact-check-selftest.sh`.
#
# Exit codes: 0 clean, 1 a finding, an unusable input or a missing argument, 2 unknown
# subcommand.

# The feature that must never reach a product artifact.
PAC_FEATURE="test-support"

# Names of the items that exist only in code gated by that feature. A file is
# searched for the MANGLED form of a name, the decimal length followed by the
# name (`21widen_permission_bits`, as in `_ZN...21widen_permission_bits17h..E`
# and in v0 symbols), which only compiled code carries. The plain name is not
# evidence: the metadata (`rmeta`, inside every `.rlib`) records the names of
# items that `cfg` removed, with the `test-support` feature that would bring
# them back, and the doc comments of the crates repeat type names. The type
# names (`10FixedClock`, `11ManualClock`) catch the generic method names of the
# clock doubles (`at`, `advance`) that cannot be searched alone. `sync` compares
# this list with the gated items of the source.
PAC_MARKERS=(
    generate_with_registration_id
    permission_bits
    permission_bits_of
    widen_permission_bits
    at_unix_secs
    FixedClock
    ManualClock
    # The monotonic clock double: the one `MonotonicClock`
    # besides the platform clock, which the trait seal otherwise keeps unique. Its
    # constructors (`stopped`, `stepping`) are too generic to search alone.
    ManualMonotonicClock
    # The module of the operation counters; every symbol of its hooks
    # and of its thread-local carries `10work_count` in its path.
    work_count
    # The module of the unlock timing hook, `#[inline(never)]`, so its symbol carries the name.
    kdf_timing
    # The module of the test mothers: every public item is a non-generic `#[inline(never)]`
    # function, so its symbol carries the name; the seed bytes are private constants.
    mothers
    # The module of the log-secret check: its public
    # functions and methods are non-generic, so their symbols carry `9log_forms`
    # in their path; it holds no key, only the forms a test searches a log for.
    log_forms
    # The runtime holder of the `argon2-heavy` nextest group; its hook is
    # `#[inline(never)]`, so its symbol carries `12argon2_group` in its path.
    argon2_group
    # The reader of the private bytes of the mailbox, write and received write keys for the F07
    # canary scan: every public item is a non-generic `#[inline(never)]` function, as above.
    canary_bytes
    # The OS-only device authentication key constructor for tests; the
    # product constructors are `generate_hedged` and `open_sealed`.
    generate_for_tests
    # The test constructor and the two counts of the signature gate; the
    # product constructor is `VerificationGate::new`, which the node calls once.
    for_tests
    permits_out_for_tests
    queued_for_tests
    # The writer of a session row with no check of its bytes (`pigeon-store`); the
    # product writes rows only through `SessionRows`.
    plant_row_for_a_test
    # The raw-bytes writer and remover of contact rows, the row type of the planter above, and the
    # acceptance of an account that reads no trust record (`pigeon-store`).
    plant_bytes_for_a_test remove_row_for_a_test add_for_a_test PlantedRow
    # The reader of a test double of the session store; the product makes one per read
    # inside `pigeon-crypto`.
    for_a_store_double
    # The test-only signers of a conflicting record (ADR 0012 section 2.8):
    # their module, the two associated
    # functions of `RecordSigner` in it and the unpaired signing body; the
    # product signs only through `RecordSigner::new` and `dual_sign`, which
    # refuse a PQ key of another seed.
    conflicting_signer
    conflicting_identity_doc_for_tests
    conflicting_device_list_for_tests
    dual_sign_unpaired
    # The test-cost Argon2id policy (ADR 0002 section 2.3, amendment 2026-11-10):
    # its module, whose rules are `#[inline(never)]` free
    # functions so every symbol of it carries `9test_cost` in its path, and the
    # hook-free derivation it calls in `kdf/derivation.rs`.
    test_cost
    derive_at_test_cost
    # The test factor of the primitive layer (`pigeon-crypto-primitives`): its constructor from bytes
    # and its reader; the product makes a factor only from the adapter's raw output.
    from_test_bytes
    test_bytes
    # The planting hooks of the hedged draw (`pigeon-crypto-primitives`): the scope, its cell, the overwrite
    # of the fresh `R` and the two derives with a given `R`; the product draws `R` from the OS only.
    with_planted_r PLANTED_R plant_r derive_with derive_pieces_with
    # The test-only helpers of the data directory: the permission setter
    # and the `0700` temporary directory the node accepts as its data directory.
    # The product opens a data directory only through
    # `data_dir::prepare` and `data_dir::check`.
    set_permission_bits set_mode_for_a_test
    private_tempdir
    # The accessors of the SDK (device key, intro signer, mailboxes, send permit, received grants,
    # own-device rows) and the device key of the device state of `pigeon-store`, for their tests
    # (ADR 0028 section 2.5): the product reaches a key only inside its crate.
    auth_key_for_tests device_key_for_test intro_signer_for_test mailbox_for_test create_mailbox_for_test rotate_mailbox_for_test registered_version_for_test due_rotation_round_count mark_registered_for_test send_permit_for_test received_grants_for_test rows_for_test
    # The module of the core-limit denying runner (ADR 0004 decision 1): its two
    # non-generic `#[inline(never)]` functions `core_limit_program` and
    # `target_architecture` keep a symbol, so it carries `7denying` in its path; the
    # runner itself is generic and emits a symbol only in the crate that calls it.
    denying
    # The call seam of the Secret Service daemon tests (`pigeon-secret-bus`): its hooks are
    # non-generic `#[inline(never)]` functions, so each symbol carries `9call_seam` in its path.
    call_seam
    # The planting hooks of `pigeon-sqlcipher` for the tests of `pigeon-store` (module `test_hooks`).
    test_hooks
    # The feature-gated `test_support` modules: `pigeon-sdk` (setters of settings, the in-memory network and the own-device scene of tests), `pigeon-key-protection` (file system and lock
    # doubles), `pigeon-keys` (key helpers for the `pigeon-crypto` tests), `pigeon-crypto-base` (the wiped-on-drop probe) and `pigeon-core`
    # (the signed prekey batch of tests); `wire_base_key` is the `pigeon-keys` reader of a first message's key; `software_chip` is the software chip of `pigeon-crypto` and `pigeon-keys`.
    test_support software_chip
    wire_base_key
    # The test-only items that other crates' tests call instead of a banned product function: the
    # file calls of the platform tests (`pigeon-fsio`, module `test_files`), the signer of a test
    # `DeviceList` (`pigeon-crypto`, module `test_signer` and its three methods), the exclusive
    # create of a database (`pigeon-store`), the first records (`pigeon-core`), the device key signature (`pigeon-crypto`).
    test_files test_signer device_list_for_tests device_list_replacing_for_tests device_list_with_intent_for_tests create_for_tests first_records_for_tests sign_for_tests
    # The test-only items of `pigeon-key-protection`: the database key of a probe database, and the
    # prekey keeper of the sdk tests.
    scratch_database_key_for_tests keep_prekeys_for_tests password_only_for_tests for_a_test
    # The unlocks of the tests of `pigeon-store`, which bans the product functions (`pigeon-crypto`).
    unlock_password_only_for_tests unlock_with_factor_for_tests create_password_only_for_tests
    seal_network_key_for_tests # the one sealer of a private network key, in both crypto layers
    # The reader of the held admission token of a profile for the CLI and SDK tests (`pigeon-sdk`): a
    # non-generic function, so its symbol carries the name; the product reads it only through the vault.
    admission_held_for_test
    # Of `pigeon-store`: the smallest sent row of the history tests, which lists a copy no outbox holds,
    # and the writer of a damaged record of the setting that refuses strangers.
    to_one_device plant_stranger_setting_for_a_test
)

# Gated items that are not in PAC_MARKERS, each as `name:reason`. A reason is
# required: an exclusion without one fails `sync`.
PAC_SYNC_EXCLUDED=(
    "test:the test cost tuple of the primitive layer, `#[inline(never)]`, whose one caller is derive_at_test_cost; its name is too short to search without false hits"
    "WIDENED_MODE:a constant, it emits no symbol"
    "ALL_PERMISSION_BITS:a constant, it emits no symbol"
    "widen:a private helper of widen_permission_bits, its name is too short to search without false hits"
    "set_mode:the off-unix body of set_mode_for_a_test, its name is too short to search without false hits"
    "test_opening:a module with one empty trait and a blanket impl, it emits no symbol; the feature list of the artifact line is its check"
    "record:the prekey readers of the key adapter stores, crate-private; the name is too short to search without false hits"
    "save:the unchecked Kyber prekey save of the key adapter; the name is too short to search without false hits"
    "registration_id:a key adapter accessor named like libsignal's own product method, so its symbol name is in every product build"
    "archive_current_state:a key adapter wrapper named like libsignal's own product method, so its symbol name is in every product build"
    "CreationWitness:the product type of the creation witness; its gated impl block holds one function, for_tests, which is in PAC_MARKERS, and the capability scan of creation.rs refuses an attribute on a function, so the cfg stays on the impl"
)

# The crates whose source `sync` reads, relative to the root.
PAC_SYNC_DIRS=(crates/core/src crates/crypto/src crates/crypto-base/src crates/crypto-primitives/src crates/fsio/src crates/key-protection/src crates/keys/src crates/platform/src crates/sdk/src crates/secret-bus/src crates/sqlcipher/src crates/store/src)

# Cargo flags that build code other than the product, or switch the feature on,
# on a build line.
PAC_BUILD_FLAGS=(--all-targets --all-features --tests --test --benches --bench --examples --example)

# The products, each as `package|manifest|notices file|options of cargo-about` (paths relative to the root). The
# client names its Linux and macOS targets (ADR 0020 section 3.2); the other two take those of about.toml.
PAC_NOTICES_PACKAGES=(
    "pigeon-node|crates/node/Cargo.toml|notices/pigeon-node.txt"
    "pigeon-cli|crates/cli/Cargo.toml|notices/pigeon-cli.txt"
    "pigeon-client|apps/client/Cargo.toml|notices/pigeon-client.txt|--target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --target aarch64-apple-darwin --target x86_64-apple-darwin"
)

# The texts a notices file must hold, each as `file|crate|text`: some section of the file lists the crate and
# contains the text. A dropped `clarify` entry of about.toml would leave the canonical text without its holder.
# - `ZETETIC LLC`: SQLCipher itself (sqlcipher/LICENSE-sqlcipher of `sqlcipher-src`), in the store;
# - `https://www.apache.org/licenses/`: OpenSSL 3 (`openssl-src`); the Apache text of other crates says `http://`;
# - `AWS Libcrypto (AWS-LC)`: the composite LICENSE of `aws-lc-sys`, linked into every product through rustls;
# - `objc2-app-kit`: a crate of the macOS client only, so the file cannot lose the macOS targets.
PAC_NOTICES_REQUIRED=(
    "notices/pigeon-cli.txt|sqlcipher-src|ZETETIC LLC"
    "notices/pigeon-cli.txt|openssl-src|https://www.apache.org/licenses/"
    "notices/pigeon-cli.txt|aws-lc-sys|AWS Libcrypto (AWS-LC)"
    "notices/pigeon-node.txt|aws-lc-sys|AWS Libcrypto (AWS-LC)"
    "notices/pigeon-client.txt|sqlcipher-src|ZETETIC LLC"
    "notices/pigeon-client.txt|openssl-src|https://www.apache.org/licenses/"
    "notices/pigeon-client.txt|aws-lc-sys|AWS Libcrypto (AWS-LC)"
    "notices/pigeon-client.txt|objc2-app-kit|Permission is hereby granted"
)

# The line that opens each section of a notices file (the template, about.hbs, prints it).
PAC_NOTICES_RULE=$(printf '=%.0s' {1..80})

pac_say() { printf 'product-artifact-check: %s\n' "$*" >&2; }

# True when <id> names a package of this workspace (a path source); cargo prints
# `path+file:///dir#name@1.2.3`.
pac_is_workspace_package() { [[ $1 == path+file://* ]]; }

# True when <id> names a package from outside the workspace.
pac_is_external_package() { [[ $1 == registry+* || $1 == sparse+* || $1 == git+* ]]; }

# True when the cargo `package_id` <id> is the package named <name>
# (`path+file:///dir#name@1.2.3`, or `path+file:///dir/name#1.2.3` when the folder has the package's name).
pac_package_is() {
    local id=$1 name=$2
    [[ $id == *"#$name@"* || $id == *"/$name#"* ]]
}

# Prints each quoted string of the JSON array text <text>, one per line.
pac_array_items() {
    local rest=$1 item
    local string_pattern='"([^"]*)"'
    while [[ $rest =~ $string_pattern ]]; do
        item=${BASH_REMATCH[1]}
        printf '%s\n' "$item"
        rest=${rest#*"${BASH_REMATCH[0]}"}
    done
}

# True when the text between the brackets of a JSON array is a list of quoted
# strings (or empty).
pac_is_string_list() {
    local list_pattern='^[[:space:]]*("[^"]*"[[:space:]]*(,[[:space:]]*"[^"]*"[[:space:]]*)*)?$'
    [[ $1 =~ $list_pattern ]]
}

# pac_scan_file <path>: reports the first marker name inside <path>. Returns 1
# when one is found or the file cannot be read.
pac_scan_file() {
    local path=$1 marker
    if [[ ! -f $path || ! -r $path ]]; then
        pac_say "cannot read the built file $path"
        return 1
    fi
    for marker in "${PAC_MARKERS[@]}"; do
        if grep -aqF -e "${#marker}$marker" "$path"; then
            pac_say "FAIL: $path contains the symbol name '$marker', so $PAC_FEATURE code was compiled in"
            return 1
        fi
    done
}

# pac_check_artifact_line <line>: checks one `compiler-artifact` line. Prints
# the package name of a workspace package that passed to `pac_seen` (a global
# array), returns 1 on a finding.
pac_check_artifact_line() {
    local line=$1
    local id_pattern='"package_id"[[:space:]]*:[[:space:]]*"([^"]*)"'
    local features_pattern='"features"[[:space:]]*:[[:space:]]*\[([^]]*)\]'
    local files_pattern='"filenames"[[:space:]]*:[[:space:]]*\[([^]]*)\]'
    local exe_pattern='"executable"[[:space:]]*:[[:space:]]*"([^"]*)"'
    local id features item path status=0

    if [[ ! $line =~ $id_pattern ]]; then
        pac_say "FAIL: a compiler-artifact line has no package_id: ${line:0:120}"
        return 1
    fi
    id=${BASH_REMATCH[1]}
    if [[ ! $line =~ $features_pattern ]]; then
        pac_say "FAIL: $id: the compiler-artifact line has no readable features array"
        return 1
    fi
    features=${BASH_REMATCH[1]}
    if ! pac_is_string_list "$features"; then
        pac_say "FAIL: $id: the features array is not a list of strings: ${features:0:120}"
        return 1
    fi
    if pac_is_external_package "$id"; then
        # A registry crate may have a feature of that name for its own reasons.
        return 0
    fi
    if ! pac_is_workspace_package "$id"; then
        pac_say "FAIL: $id: unrecognised package_id format, so it cannot be told from a workspace package"
        return 1
    fi
    while IFS= read -r item; do
        if [[ $item == "$PAC_FEATURE" ]]; then
            pac_say "FAIL: $id was built with the feature $PAC_FEATURE"
            status=1
        fi
    done < <(pac_array_items "$features")
    if [[ $line =~ $files_pattern ]]; then
        while IFS= read -r path; do
            pac_scan_file "$path" || status=1
        done < <(pac_array_items "${BASH_REMATCH[1]}")
    fi
    if [[ $line =~ $exe_pattern ]]; then
        pac_scan_file "${BASH_REMATCH[1]}" || status=1
    fi
    if [[ $status -eq 0 ]]; then
        pac_seen+=("$id")
    fi
    return "$status"
}

# pac_check_stream <json-file> <package>... : see the header, check `check`.
pac_check_stream() {
    if [[ $# -lt 2 ]]; then
        pac_say "usage: check <cargo-json-file> <package>..."
        return 1
    fi
    local file=$1
    shift
    if [[ ! -f $file || ! -r $file ]]; then
        pac_say "cannot read the cargo log $file"
        return 1
    fi
    local -a wanted=("$@")
    pac_seen=()
    local reason_pattern='"reason"[[:space:]]*:[[:space:]]*"compiler-artifact"'
    local line artifacts=0 status=0 name id found

    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        [[ -z $line ]] && continue
        if [[ $line != \{*\} ]]; then
            pac_say "FAIL: a line of the cargo log is not a JSON object: ${line:0:120}"
            status=1
            continue
        fi
        [[ $line =~ $reason_pattern ]] || continue
        artifacts=$((artifacts + 1))
        pac_check_artifact_line "$line" || status=1
    done <"$file"

    if [[ $artifacts -eq 0 ]]; then
        pac_say "FAIL: no compiler-artifact line in $file (nothing was built, nothing was checked)"
        return 1
    fi
    for name in "${wanted[@]}"; do
        found=0
        for id in ${pac_seen[@]+"${pac_seen[@]}"}; do
            pac_package_is "$id" "$name" && found=1
        done
        if [[ $found -eq 0 ]]; then
            pac_say "FAIL: $name was not built as a checked workspace package, so its features are unchecked"
            status=1
        fi
    done
    [[ $status -eq 0 ]] && pac_say "ok: $artifacts artifacts, none with $PAC_FEATURE, no marker name in a workspace file"
    return "$status"
}

# pac_logical_lines <file>: the lines of a recipe file as one command per line:
# comment lines are dropped (also inside a continued command) and a trailing
# `\` joins the next line.
pac_logical_lines() {
    awk '
        /^[[:space:]]*#/ { next }
        {
            if (sub(/\\[[:space:]]*$/, "")) { buffer = buffer $0 " " }
            else { print buffer $0; buffer = "" }
        }
        END { if (buffer != "") { print buffer } }
    ' "$1"
}

# pac_scan_recipes <file>... : see the header, check `scan`.
pac_scan_recipes() {
    if [[ $# -eq 0 ]]; then
        pac_say "usage: scan <recipe-file>..."
        return 1
    fi
    local recipe status=0 line flag
    local build_pattern='(^|[^[:alnum:]_.-])cargo[[:space:]]+([^|;&]*[[:space:]])?(b|build|install|rustc|r|run)([[:space:]]|$)'
    local checker_pattern='product-artifact-check\.sh[[:space:]]+build([[:space:]]|$)'
    for recipe in "$@"; do
        if [[ ! -f $recipe || ! -r $recipe ]]; then
            pac_say "cannot read the recipe file $recipe"
            status=1
            continue
        fi
        while IFS= read -r line; do
            [[ $line =~ $build_pattern || $line =~ $checker_pattern ]] || continue
            for flag in "${PAC_BUILD_FLAGS[@]}"; do
                if [[ $line =~ (^|[[:space:]])$flag([[:space:]=]|$) ]]; then
                    pac_say "FAIL: $recipe builds the product with $flag: ${line:0:160}"
                    status=1
                fi
            done
            if [[ $line == *"$PAC_FEATURE"* ]]; then
                pac_say "FAIL: $recipe builds the product with $PAC_FEATURE: ${line:0:160}"
                status=1
            fi
        done < <(pac_logical_lines "$recipe")
    done
    return "$status"
}

# pac_recipe_body <justfile> <recipe>: the non-comment lines of the recipe.
pac_recipe_body() {
    awk -v name="$2" '
        $0 ~ "^" name ":" { inside = 1; next }
        inside && /^[^[:space:]]/ { inside = 0 }
        inside && !/^[[:space:]]*#/ { print }
    ' "$1"
}

# The instructions a product Dockerfile may use. ADD, SHELL and ONBUILD can
# fetch, re-route or defer a command, so they are refused, not reviewed.
PAC_DOCKERFILE_INSTRUCTIONS=" FROM ARG ENV WORKDIR COPY USER LABEL VOLUME EXPOSE ENTRYPOINT CMD HEALTHCHECK RUN "

# The RUN lines a product Dockerfile may have, a closed list: a RUN that matches
# none of them fails, so a build step cannot hide in a shape the cargo-word rule
# does not read (a variable holding the program name, a command substitution,
# `|| true` after the checker). Adding a RUN means adding its shape here, in a
# reviewed change. A shape is matched against the whole RUN line after its
# `--mount=` options are removed and its white space is collapsed.
PAC_DOCKERFILE_RUN_PATTERNS=(
    # The build: the checker with `--release -p <package>`, then the copy out of
    # the cache-mounted target directory, joined by `&&` and nothing else.
    '^bash tools/dev/product-artifact-check\.sh build --release -p [a-z-]+ && install -D -m 0755 target/release/[a-z-]+ /out/[a-z-]+$'
    '^rustup toolchain install --no-self-update$'
    '^install -d -m 0700 -o 65532 -g 65532 /out/[a-z]+$'
    '^apt-get update && apt-get install -y --no-install-recommends [a-z0-9 .+-]+ && rm -rf /var/lib/apt/lists/\*$'
)
PAC_DOCKERFILE_RUN_EXACT=(
    $'channel="$(sed -n \'s/^channel *= *"\\(.*\\)"/\\1/p\' rust-toolchain.toml)" && rustc --version | grep -q "rustc ${channel} " || { echo "rust-toolchain.toml channel != image toolchain: $(rustc --version)" >&2; exit 1; }'
)

# pac_run_matches_allowlist <run-body>: 0 when it has a shape of the closed list.
pac_run_matches_allowlist() {
    local body=$1 pattern exact
    for pattern in "${PAC_DOCKERFILE_RUN_PATTERNS[@]}"; do
        [[ $body =~ $pattern ]] && return 0
    done
    for exact in "${PAC_DOCKERFILE_RUN_EXACT[@]}"; do
        [[ $body == "$exact" ]] && return 0
    done
    return 1
}

# pac_check_dockerfile <path>: the Dockerfile builds only through the checker,
# inside a shell-form RUN of a shape on the closed list, and copies the checker
# into the build.
pac_check_dockerfile() {
    local path=$1 status=0 line instruction body
    local cargo_pattern='(^|[^[:alnum:]_.-])cargo([[:space:]]|$)'
    local run_cargo_pattern='(^|[^[:alnum:]_.-])cargo($|[^[:alnum:]_-])'
    local option_pattern='^--mount=[^[:space:];|&$`()]+[[:space:]]+'
    local exec_pattern='^\['
    local builder_pattern=${PAC_DOCKERFILE_RUN_PATTERNS[0]}
    local copy_pattern='^COPY tools/dev/product-artifact-check\.sh '
    local runs=0 copies=0
    if [[ ! -r $path ]]; then
        pac_say "cannot read the Dockerfile $path"
        return 1
    fi
    while IFS= read -r line; do
        line=${line//$'\t'/ }
        while [[ $line == " "* ]]; do line=${line# }; done
        while [[ $line == *"  "* ]]; do line=${line//  / }; done
        [[ -n $line ]] || continue
        instruction=$(printf '%s' "${line%% *}" | tr '[:lower:]' '[:upper:]')
        if [[ $PAC_DOCKERFILE_INSTRUCTIONS != *" $instruction "* ]]; then
            pac_say "FAIL: $path has the instruction or script line '${instruction:0:40}', which a product Dockerfile does not use: ${line:0:160}"
            status=1
            continue
        fi
        if [[ $instruction != RUN ]]; then
            if [[ $line =~ $cargo_pattern ]]; then
                pac_say "FAIL: $path has a cargo command outside the checker: ${line:0:160}"
                status=1
            fi
            [[ $line =~ $copy_pattern ]] && copies=$((copies + 1))
            continue
        fi
        body=${line#* }
        while [[ $body =~ $option_pattern ]]; do body=${body#"${BASH_REMATCH[0]}"}; done
        if [[ $body =~ $exec_pattern ]]; then
            pac_say "FAIL: $path has an exec-form RUN, which hides the command from every check: ${line:0:160}"
            status=1
            continue
        fi
        if [[ $body =~ $run_cargo_pattern ]]; then
            pac_say "FAIL: $path has a cargo command outside the checker: ${line:0:160}"
            status=1
        fi
        if [[ $body =~ $builder_pattern ]]; then
            runs=$((runs + 1))
        elif [[ $body == *product-artifact-check.sh* ]]; then
            pac_say "FAIL: $path has a checker line that is not '<checker> build --release -p <package> && install ...' alone (a '||', ';' or a variable could skip or change the build): ${line:0:160}"
            status=1
        elif ! pac_run_matches_allowlist "$body"; then
            pac_say "FAIL: $path has a RUN outside the closed list (PAC_DOCKERFILE_RUN_PATTERNS): ${line:0:160}"
            status=1
        fi
    done < <(pac_logical_lines "$path")
    if [[ $runs -eq 0 ]]; then
        pac_say "FAIL: $path has no RUN that builds through product-artifact-check.sh"
        status=1
    fi
    if [[ $copies -eq 0 ]]; then
        pac_say "FAIL: $path does not copy product-artifact-check.sh into the build"
        status=1
    fi
    return "$status"
}

# pac_check_wiring <root>: see the header, check `wiring`.
pac_check_wiring() {
    if [[ $# -ne 1 ]]; then
        pac_say "usage: wiring <root>"
        return 1
    fi
    local root=$1 status=0 dockerfile subcommand body line
    local body_pattern='^[[:space:]]+bash[[:space:]]+tools/dev/product-(artifact|member)-check(-selftest)?\.sh([[:space:]][A-Za-z0-9_./ -]*)?$'
    if ! grep -E '^ci_stages := ' "$root/justfile" | grep -w 'product' >/dev/null; then
        pac_say "FAIL: 'product' is not in ci_stages of $root/justfile"
        status=1
    fi
    body=$(pac_recipe_body "$root/justfile" product)
    for subcommand in build scan sync; do
        # The arguments are plain words: a `||`, `;`, `&`, `$` or backtick after
        # the checker could skip it or add flags that the scan cannot read.
        if ! grep -qE "^[[:space:]]+bash tools/dev/product-artifact-check\\.sh $subcommand( [A-Za-z0-9_./ -]*)?\$" <<<"$body"; then
            pac_say "FAIL: the body of the 'product' recipe does not run 'product-artifact-check.sh $subcommand' alone on a line (plain arguments, no '||', ';', '&', '\$')"
            status=1
        fi
    done
    # The member-by-member check runs without arguments (every member), alone on its line.
    if ! grep -qE '^[[:space:]]+bash tools/dev/product-member-check\.sh$' <<<"$body"; then
        pac_say "FAIL: the body of the 'product' recipe does not run 'product-member-check.sh' alone on a line (no arguments, no '||', ';', '&', '\$')"
        status=1
    fi
    # The notices check: `notices check` alone on its line and no other `notices` line, because a
    # `notices write` (it rewrites the files) before it would make the comparison always green.
    if ! grep -qE '^[[:space:]]+bash tools/dev/product-artifact-check\.sh notices check$' <<<"$body"; then
        pac_say "FAIL: the body of the 'product' recipe does not run 'product-artifact-check.sh notices check' alone on a line (no other arguments, no '||', ';', '&', '\$')"
        status=1
    fi
    if [[ $(grep -cE 'product-artifact-check\.sh[[:space:]]+notices' <<<"$body" || true) -gt 1 ]]; then
        pac_say "FAIL: the body of the 'product' recipe has more than one 'product-artifact-check.sh notices' line, only 'notices check' may run there"
        status=1
    fi
    # Every line of the body is the self-test or a checker call, so a `true`, an
    # `exit 0` or a `|| true` line cannot cancel the checks above.
    while IFS= read -r line; do
        [[ -n ${line//[[:space:]]/} ]] || continue
        if [[ ! $line =~ $body_pattern ]]; then
            pac_say "FAIL: the body of the 'product' recipe has a line that is not a checker call: ${line:0:160}"
            status=1
        fi
    done <<<"$body"
    for dockerfile in Dockerfile e2e/cli/Dockerfile; do
        pac_check_dockerfile "$root/$dockerfile" || status=1
    done
    if ! grep -qxF '!tools/dev/product-artifact-check.sh' "$root/.dockerignore"; then
        pac_say "FAIL: .dockerignore does not let product-artifact-check.sh into the build context"
        status=1
    fi
    return "$status"
}

# pac_notices_generate <root> <folder>: writes the notices file of every package of
# PAC_NOTICES_PACKAGES under <folder>, with cargo-about run inside <root>, `--frozen` (offline and locked: a crate
# missing from the registry cache fails). Its messages stay visible, also the expected warning for `pigeon-node`.
pac_notices_generate() {
    local root=$1 folder=$2 entry package manifest file options
    for entry in "${PAC_NOTICES_PACKAGES[@]}"; do
        IFS='|' read -r package manifest file options <<<"$entry"
        read -ra options <<<"$options"
        mkdir -p "$folder/${file%/*}" || return 1
        if ! (cd "$root" && cargo about generate --frozen --config about.toml --manifest-path "$manifest" "${options[@]}" about.hbs) >"$folder/$file"; then
            pac_say "FAIL: cargo about generate failed for $package (its messages are above)"
            return 1
        fi
    done
}

# pac_notices_compare <root> <generated-folder>: 0 when every committed notices file of <root> equals
# the generated one; a missing or different file is named with the way to fix it.
pac_notices_compare() {
    local root=$1 generated=$2 entry package manifest file status=0
    for entry in "${PAC_NOTICES_PACKAGES[@]}"; do
        IFS='|' read -r package manifest file _ <<<"$entry"
        if [[ ! -f $root/$file ]]; then
            pac_say "FAIL: $file is missing: run 'just notices' and commit it"
            status=1
        elif ! cmp -s "$root/$file" "$generated/$file"; then
            pac_say "FAIL: $file is stale, it differs from what cargo-about generates now: run 'just notices' and commit it"
            diff -u "$root/$file" "$generated/$file" | head -n 20 >&2 || true
            status=1
        fi
    done
    return "$status"
}

# pac_notices_section_has <file> <crate> <text>: 0 when one section of the notices file (the lines up to
# the next PAC_NOTICES_RULE line) lists the crate (a line `  - <crate> <version>`) and holds the text.
pac_notices_section_has() {
    awk -v crate="$2" -v needle="$3" -v rule="$PAC_NOTICES_RULE" '
        function close_section() { if (listed && found) ok = 1; listed = 0; found = 0 }
        $0 == rule { close_section(); next }
        index($0, "  - " crate " ") == 1 { listed = 1 }
        index($0, needle) > 0 { found = 1 }
        END { close_section(); exit ok ? 0 : 1 }
    ' "$1"
}

# pac_notices_required <root>: 0 when every PAC_NOTICES_REQUIRED text is in its committed file.
pac_notices_required() {
    local root=$1 entry file crate text status=0
    for entry in "${PAC_NOTICES_REQUIRED[@]}"; do
        IFS='|' read -r file crate text <<<"$entry"
        if [[ ! -f $root/$file ]]; then
            pac_say "FAIL: $file is missing, so its required text '$text' of $crate is missing"
            status=1
        elif ! pac_notices_section_has "$root/$file" "$crate" "$text"; then
            pac_say "FAIL: $file has no section that lists $crate and holds the required text '$text'"
            status=1
        fi
    done
    return "$status"
}

# pac_notices_policy <about.toml> <deny.toml>: 0 when the licences cargo-about accepts are the licences
# cargo-deny allows, as sets: about.toml `accepted` equals deny.toml `[licenses] allow`, and each
# per-crate `accepted` table of about.toml equals the `allow` of one deny.toml exception of the same
# crate, with no table or exception left over. The order of `accepted` is cargo-about's priority and is
# not compared. cargo-deny stays the policy: this only keeps the notices file from drifting from it.
pac_notices_policy() {
    if [[ $# -ne 2 ]]; then
        pac_say "usage: pac_notices_policy <about.toml> <deny.toml>"
        return 1
    fi
    python3 -I - "$1" "$2" <<'PY'
import sys
import tomllib

problems = []


def load(path):
    try:
        with open(path, "rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        problems.append(f"cannot read {path}: {error}")
        return {}


def licences(value, where):
    if not isinstance(value, list) or not value or not all(isinstance(item, str) for item in value):
        problems.append(f"{where} is not a non-empty list of strings")
        return []
    if len(set(value)) != len(value):
        problems.append(f"{where} lists a licence twice")
    return value


def compare(left_name, left, right_name, right, where):
    if set(left) != set(right):
        problems.append(
            f"{where}: only in {left_name}: {sorted(set(left) - set(right))}, "
            f"only in {right_name}: {sorted(set(right) - set(left))}"
        )


about = load(sys.argv[1])
deny = load(sys.argv[2])
deny_licenses = deny.get("licenses", {})
allow = licences(deny_licenses.get("allow"), "deny.toml [licenses] allow")
accepted = licences(about.get("accepted"), "about.toml accepted")
compare("about.toml accepted", accepted, "deny.toml allow", allow, "the global licence list")

excepted = {}
for entry in deny_licenses.get("exceptions", []):
    if not isinstance(entry, dict) or set(entry) != {"crate", "allow"} or not isinstance(entry["crate"], str):
        problems.append(f"deny.toml [licenses] exceptions has an entry that is not exactly {{ crate, allow }}: {entry!r}")
        continue
    if entry["crate"] in excepted:
        problems.append(f"deny.toml has two exceptions for {entry['crate']}")
    excepted[entry["crate"]] = licences(entry["allow"], f"deny.toml exception of {entry['crate']}")

scoped = {
    name: licences(table["accepted"], f"about.toml [{name}] accepted")
    for name, table in about.items()
    if isinstance(table, dict) and "accepted" in table
}
for name in sorted(set(excepted) | set(scoped)):
    if name not in scoped:
        problems.append(f"deny.toml excepts {name}, about.toml has no [{name}] accepted table")
    elif name not in excepted:
        problems.append(f"about.toml accepts {scoped[name]} for {name} only, deny.toml has no exception for it")
    else:
        compare(f"about.toml [{name}]", scoped[name], f"deny.toml exception of {name}", excepted[name], f"the licences of {name}")

for problem in problems:
    print(f"product-artifact-check: FAIL: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
PY
}

# pac_notices_write [root]: regenerates the notices files in place (`just notices`). Nothing is
# replaced unless every file was generated.
pac_notices_write() {
    local root=${1:-.} folder entry package manifest file status=0
    folder=$(mktemp -d "${TMPDIR:-/tmp}/product-artifact-notices.XXXXXX") || return 1
    if pac_notices_generate "$root" "$folder"; then
        for entry in "${PAC_NOTICES_PACKAGES[@]}"; do
            IFS='|' read -r package manifest file _ <<<"$entry"
            mkdir -p "$root/${file%/*}" && cp "$folder/$file" "$root/$file" || status=1
        done
    else
        status=1
    fi
    rm -rf "$folder"
    if [[ $status -eq 0 ]]; then
        pac_say "ok: wrote ${#PAC_NOTICES_PACKAGES[@]} notices files"
    fi
    return "$status"
}

# pac_notices_check [root]: the check `notices check` of the header.
pac_notices_check() {
    local root=${1:-.} folder status=0
    pac_notices_policy "$root/about.toml" "$root/deny.toml" || status=1
    folder=$(mktemp -d "${TMPDIR:-/tmp}/product-artifact-notices.XXXXXX") || return 1
    if pac_notices_generate "$root" "$folder"; then
        pac_notices_compare "$root" "$folder" || status=1
    else
        status=1
    fi
    rm -rf "$folder"
    pac_notices_required "$root" || status=1
    if [[ $status -eq 0 ]]; then
        pac_say "ok: ${#PAC_NOTICES_PACKAGES[@]} notices files equal what cargo-about generates, hold the required texts, and about.toml equals deny.toml"
    fi
    return "$status"
}

# pac_notices <write|check> [root]: see the header, check `notices`.
pac_notices() {
    case "${1:-}" in
        write) pac_notices_write "${2:-.}" ;;
        check) pac_notices_check "${2:-.}" ;;
        *)
            pac_say "usage: notices write|check [root]"
            return 1
            ;;
    esac
}

# pac_gated_items <rust-file>: prints one `name` per item that the file gates
# on the feature, and `ERROR file:line message` for a gate it cannot judge.
# Handles `#[cfg(feature = "x")]`, `all(...)` with the feature as an operand,
# `any(...)` whose operands are only `test` and the feature, attributes between
# the gate and the item, and an item on the line of the gate.
pac_gated_items() {
    awk -v feature="$PAC_FEATURE" -v file="$1" '
        function fail(message) { printf "ERROR %s:%d %s\n", file, NR, message }
        function trim(text) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", text); return text }
        # Splits `text` at commas of depth zero into operands[1..count].
        function split_top(text,    depth, index_, character, current) {
            count = 0; depth = 0; current = ""
            for (index_ = 1; index_ <= length(text); index_++) {
                character = substr(text, index_, 1)
                if (character == "(") depth++
                if (character == ")") depth--
                if (character == "," && depth == 0) { operands[++count] = trim(current); current = "" }
                else current = current character
            }
            operands[++count] = trim(current)
        }
        # Returns "gated", "plain" (does not need the feature) or "unknown".
        function classify(expression,    index_, literal, other, inner) {
            literal = "feature = \"" feature "\""
            expression = trim(expression)
            gsub(/feature[ \t]*=[ \t]*"/, "feature = \"", expression)
            if (expression == literal) return "gated"
            if (expression ~ /^all\(.*\)$/) {
                inner = substr(expression, 5, length(expression) - 5)
                split_top(inner)
                other = 0
                for (index_ = 1; index_ <= count; index_++) {
                    if (operands[index_] == literal) other = -1000
                    else if (index(operands[index_], feature) > 0) return "unknown"
                }
                return (other < 0) ? "gated" : "plain"
            }
            if (expression ~ /^any\(.*\)$/) {
                inner = substr(expression, 5, length(expression) - 5)
                split_top(inner)
                other = 0
                for (index_ = 1; index_ <= count; index_++) {
                    if (index(operands[index_], feature) > 0 && operands[index_] != literal) return "unknown"
                    if (operands[index_] != literal && operands[index_] != "test") other = 1
                }
                return other ? "plain" : "gated"
            }
            return "unknown"
        }
        # The name of the item on `text`, or "" when it cannot be judged.
        function item_name(text,    name) {
            if (match(text, /impl[^{]* for [A-Za-z_][A-Za-z0-9_]*/)) {
                name = substr(text, RSTART, RLENGTH); sub(/.* for /, "", name); return name
            }
            if (match(text, /(^|[ \t])impl(<[^>]*>)?[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
                name = substr(text, RSTART, RLENGTH); sub(/.*impl(<[^>]*>)?[ \t]+/, "", name); return name
            }
            if (match(text, /(^|[ \t])fn[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
                name = substr(text, RSTART, RLENGTH); sub(/^[ \t]*fn[ \t]+/, "", name); return name
            }
            if (match(text, /(^|[ \t])(struct|enum|union|trait|type|mod|static|const)[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
                name = substr(text, RSTART, RLENGTH); sub(/^[ \t]*(struct|enum|union|trait|type|mod|static|const)[ \t]+/, "", name); return name
            }
            return ""
        }
        function emit_item(text,    name) {
            if (text ~ /^(pub(\([a-z]+\))?[ \t]+)?use[ \t]/) return   # a `use` makes no symbol
            # The gated statements that are read, a closed list of one-line calls
            # of a hook of a marked module; each compiles to a call into that
            # module, so it counts as that module. Any other statement is refused.
            # - `crate::work_count::<name>(<args>);`. The arguments may
            #   hold only names, paths, field and method paths, `&`, `+`, commas,
            #   spaces and empty calls `()` such as `len()`: no closure, block,
            #   macro, string, turbofish or call with arguments.
            # - `crate::kdf_timing::<name>(<args>);`, the same
            #   argument rule as `work_count`.
            # - `crate::argon2_group::<name>();`, with no argument at all.
            # - `crate::call_seam::<name>(<args>);`, the same argument rule as `work_count`.
            # - `crate::random::hedge::plant_r(r);`, the overwrite of the fresh `R`.
            if (text ~ /^crate::work_count::[a-z_][a-z0-9_]*\(([A-Za-z0-9_.:&+, ]|\(\))*\);$/) { print "work_count"; return }
            if (text ~ /^crate::kdf_timing::[a-z_][a-z0-9_]*\(([A-Za-z0-9_.:&+, ]|\(\))*\);$/) { print "kdf_timing"; return }
            if (text ~ /^crate::argon2_group::[a-z_][a-z0-9_]*\(\);$/) { print "argon2_group"; return }
            if (text ~ /^crate::call_seam::[a-z_][a-z0-9_]*\(([A-Za-z0-9_.:&+, ]|\(\))*\);$/) { print "call_seam"; return }
            if (text ~ /^crate::random::hedge::plant_r\(r\);$/) { print "plant_r"; return }
            name = item_name(text)
            if (name == "") fail("cannot read the gated item: " text)
            else print name
        }
        BEGIN { pending = 0; attribute_depth = 0 }
        {
            line = trim($0)
            if (line == "") next
            if (line ~ /^\/\//) next
            if (attribute_depth > 0) {
                opened = gsub(/\[/, "[", line); closed = gsub(/\]/, "]", line)
                attribute_depth += opened - closed
                next
            }
            if (line ~ /^#!\[cfg/ && index(line, feature) > 0) { fail("an inner cfg attribute names the feature, it gates a whole module"); next }
            if (line ~ /cfg_attr/ && index(line, feature) > 0) { fail("a cfg_attr names the feature"); next }
            if (line ~ /^#\[cfg\(/) {
                if (index(line, feature) == 0) { next }
                if (line !~ /\)\]/) { fail("a cfg attribute on several lines names the feature"); next }
                expression = line
                sub(/^#\[cfg\(/, "", expression)
                position = 0
                for (index_ = length(expression) - 1; index_ >= 1; index_--) {
                    if (substr(expression, index_, 2) == ")]") { position = index_; break }
                }
                rest = trim(substr(expression, position + 2))
                expression = substr(expression, 1, position - 1)
                kind = classify(expression)
                if (kind == "unknown") { fail("cannot judge the cfg expression: " expression); next }
                if (kind == "gated") {
                    if (rest != "") emit_item(rest)
                    else pending = 1
                }
                next
            }
            if (!pending) {
                if (line !~ /^#/ && line ~ /cfg!\(/ && index(line, feature) > 0) fail("cfg! names the feature")
                next
            }
            if (line ~ /^#\[/) {
                opened = gsub(/\[/, "[", line); closed = gsub(/\]/, "]", line)
                attribute_depth = opened - closed
                if (attribute_depth < 0) attribute_depth = 0
                next
            }
            emit_item(line)
            pending = 0
        }
        END { if (pending) fail("a cfg attribute is the last line of the file") }
    ' "$1"
}

# pac_in_list <name> <array-entry>...: true when <name> is one entry, or the
# part before the first `:` of one.
pac_in_list() {
    local name=$1 entry
    shift
    for entry in "$@"; do
        [[ ${entry%%:*} == "$name" ]] && return 0
    done
    return 1
}

# pac_sync_markers [root]: see the header, check `sync`.
pac_sync_markers() {
    local root=${1:-.} status=0 entry directory file name total=0 manifest crate
    for entry in ${PAC_SYNC_EXCLUDED[@]+"${PAC_SYNC_EXCLUDED[@]}"}; do
        if [[ $entry != *:?* ]]; then
            pac_say "FAIL: the exclusion '$entry' has no reason"
            status=1
        fi
    done
    for directory in "${PAC_SYNC_DIRS[@]}"; do
        if [[ ! -d $root/$directory ]]; then
            pac_say "FAIL: $root/$directory does not exist, nothing was compared"
            status=1
            continue
        fi
        while IFS= read -r file; do
            while IFS= read -r name; do
                if [[ $name == "ERROR "* ]]; then
                    pac_say "FAIL: ${name#ERROR }"
                    status=1
                    continue
                fi
                total=$((total + 1))
                if ! pac_in_list "$name" "${PAC_MARKERS[@]}" &&
                    ! pac_in_list "$name" ${PAC_SYNC_EXCLUDED[@]+"${PAC_SYNC_EXCLUDED[@]}"}; then
                    pac_say "FAIL: $file gates '$name' on $PAC_FEATURE, but it is neither in PAC_MARKERS nor in PAC_SYNC_EXCLUDED"
                    status=1
                fi
            done < <(pac_gated_items "$file")
        done < <(find "$root/$directory" -name '*.rs' | LC_ALL=C sort)
    done
    if [[ $total -eq 0 && $status -eq 0 ]]; then
        pac_say "FAIL: no $PAC_FEATURE item found in ${PAC_SYNC_DIRS[*]}: the scan reads nothing"
        status=1
    fi
    # No other crate may define the feature without a review of this list.
    for manifest in "$root"/crates/*/Cargo.toml "$root"/apps/*/Cargo.toml; do
        [[ -f $manifest ]] || continue
        if grep -qE "^${PAC_FEATURE}[[:space:]]*=" "$manifest"; then
            crate=${manifest%/Cargo.toml}
            crate=${crate#"$root"/}
            if [[ $crate != crates/core && $crate != crates/crypto && $crate != crates/crypto-base && $crate != crates/crypto-primitives && $crate != crates/fsio && $crate != crates/key-protection && $crate != crates/keys && $crate != crates/platform && $crate != crates/sdk && $crate != crates/secret-bus && $crate != crates/sqlcipher && $crate != crates/store ]]; then
                pac_say "FAIL: $crate defines the feature $PAC_FEATURE, which this check does not read (PAC_SYNC_DIRS)"
                status=1
            fi
        fi
    done
    [[ $status -eq 0 ]] && pac_say "ok: $total gated items, each in PAC_MARKERS or excluded with a reason"
    return "$status"
}

# pac_wrap <command...>: runs the command through clippy-driver (every workspace unit is linted by the
# compiler that builds it, so a `cfg(not(clippy))` split cannot ship). The wrapper and `-Dwarnings` (no
# space: `-D warnings` is an unknown lint, clippy exits 0) are set here and nowhere else.
# Registry crates and the vendored `yamux` are built by plain `rustc`.
pac_wrap() {
    [[ $# -gt 0 ]] || { pac_say "usage: wrap <command...>"; return 1; }
    env RUSTC_WORKSPACE_WRAPPER=clippy-driver CLIPPY_ARGS=-Dwarnings "$@"
}

# pac_run_build [cargo build args...]: `cargo build` through `pac_wrap`, then checks the log.
pac_run_build() {
    local log status=0
    log=$(mktemp "${TMPDIR:-/tmp}/product-artifact-build.XXXXXX") || return 1
    # The JSON goes to the log, rendered diagnostics to stderr (visible, not hidden).
    if ! pac_wrap cargo build --locked --message-format=json-render-diagnostics "$@" >"$log"; then
        pac_say "FAIL: cargo build $* failed"
        rm -f "$log"
        return 1
    fi
    local -a required
    read -r -a required <<<"${PAC_REQUIRED:-pigeon-crypto pigeon-platform}"
    pac_check_stream "$log" "${required[@]}" || status=1
    rm -f "$log"
    return "$status"
}

# Executed directly (not sourced): run the subcommand given as first argument.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -euo pipefail
    command=${1:-}
    [[ $# -gt 0 ]] && shift
    case "$command" in
        check) pac_check_stream "$@" ;;
        scan) pac_scan_recipes "$@" ;;
        wiring) pac_check_wiring "$@" ;;
        sync) pac_sync_markers "$@" ;;
        build) pac_run_build "$@" ;;
        wrap) pac_wrap "$@" ;;
        notices) pac_notices "$@" ;;
        *)
            pac_say "usage: product-artifact-check.sh check <json-file> <package>... | scan <recipe-file>... | wiring <root> | sync [root] | build [cargo args...] | wrap <command...> | notices write|check [root]"
            exit 2
            ;;
    esac
fi
