#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The negative control of the zbus, rustix and nix bans of crates/platform/clippy.toml (every read of the peer
# credentials that builds a rustix `Pid`, through `SO_PEERCRED` or `SCM_CREDENTIALS`;
# every_secret_service_ban_fires_once): each entry fires on forbidden_zbus_calls.rs exactly as often as that file
# names it, and the entries of the table and of clippy.toml are the same, both ways. The file is linted in a crate of
# its own under a throwaway directory, with a copy of clippy.toml, the root Cargo.lock, the root pins of zbus and nix
# and the root version of rustix with `net`: no member gains a feature that compiles code which must never build, and
# a negative control neither writes the card's target folder nor reads the compiler cache
# (.studio/guides/mutation-controls.md). The two reviewed `expect` sites of the library are the other half:
# `clippy -D warnings` of the clippy stage fails when they stop firing.
#
# A shell script and not a Rust test: a Rust test would hold the name of the lint tool in a string literal,
# which the atom-strings table refuses without a reviewed row (tools/guards/src/clippycfg/atomstrings.rs).
#
# Sourced by run.sh and selftest.sh. Exit codes: 0 every ban fires, 1 a finding.

# entry:count. The count is what forbidden_zbus_calls.rs names: one plain call, and a second shape (a `use` rename, a
# type alias, a `<T>::` path, a function value) for the nine entries the file names twice.
SS_BAN_ENTRIES=(
    nix::sys::socket::setsockopt:2
    rustix::net::recvmsg:2
    rustix::net::sockopt::set_socket_passcred:2
    rustix::net::sockopt::socket_peercred:2
    zbus::address::Address::session:1
    zbus::address::Address::system:1
    zbus::connection::Builder::address:2
    zbus::connection::Builder::authenticated_socket:1
    zbus::connection::Builder::session:2
    zbus::connection::Builder::socket:1
    zbus::connection::Builder::system:2
    zbus::connection::Builder::tcp_stream:1
    zbus::connection::Builder::unix_stream:2
    zbus::connection::Connection::call_method:1
    zbus::connection::Connection::peer_creds:2
    zbus::connection::Connection::send:1
    zbus::connection::Connection::send_all:1
    zbus::connection::Connection::session:1
    zbus::connection::Connection::system:1
)

# ss_ban_table_matches_config <clippy.toml>: the zbus, rustix and nix entries of the file equal the table, both ways.
# The `rustix::fs::` entries are left out: they are the file bans of the durability barrier (the `durability barrier file bans`
# block of crates/platform/clippy.toml), whose control is the fixture member platform-file-bans of
# every_platform_file_row_fires_exactly_once_on_its_planted_use in tools/guards/tests/clippy_bans.rs. The `rustix::rand::`
# entries are left out too: they are the randomness bans, and the rustix of the control crate has the `net` feature only,
# so they cannot fire here; their control is the fixture of tools/guards/tests/clippy_bans.rs
# (the_fixture_reports_every_entry_exactly_once and every_spelling_of_a_randomness_ban_is_reported). Every other
# rustix entry, and every zbus and nix entry, stays compared.
ss_ban_table_matches_config() {
    local config=$1 entry listed wanted
    listed=$(grep -oE 'path = "(zbus|rustix|nix)::[^"]+"' "$config" | sed -e 's/path = "//' -e 's/"$//' \
        | grep -Ev '^rustix::(fs|rand)::' | LC_ALL=C sort || true)
    wanted=$(for entry in "${SS_BAN_ENTRIES[@]}"; do printf '%s\n' "${entry%:*}"; done | LC_ALL=C sort)
    if [[ -z $listed ]]; then
        echo "secret-service: $config has no zbus, rustix or nix entry" >&2
        return 1
    fi
    if [[ $listed != "$wanted" ]]; then
        echo "secret-service: the zbus, rustix and nix entries of $config differ from SS_BAN_ENTRIES" >&2
        diff <(printf '%s\n' "$wanted") <(printf '%s\n' "$listed") >&2 || true
        return 1
    fi
}

# ss_ban_output_matches <lint output file>: each entry is reported as often as the table says, the output
# reports nothing else, and it names no unusable configuration entry.
ss_ban_output_matches() {
    local output=$1 entry name wanted seen total=0 reported
    for entry in "${SS_BAN_ENTRIES[@]}"; do
        name=${entry%:*}
        wanted=${entry##*:}
        seen=$(grep -cF "disallowed method \`$name\`" "$output" || true)
        if [[ $seen -ne $wanted ]]; then
            echo "secret-service: $name fired $seen times, the control names it $wanted times" >&2
            return 1
        fi
        total=$((total + wanted))
    done
    reported=$(grep -c 'use of a disallowed method' "$output" || true)
    if [[ $reported -ne $total ]]; then
        echo "secret-service: $reported errors for $total named calls" >&2
        return 1
    fi
    if grep -qF 'clippy.toml' "$output"; then
        echo "secret-service: an entry of clippy.toml is unusable" >&2
        return 1
    fi
}

# ss_write_control_crate <directory>: the crate of the control, with the bans, the pinned zbus and nix of the
# workspace and its rustix version with `net`, the feature of `socket_peercred`, `set_socket_passcred` and
# `recvmsg` (the root row has `std` and `process` only).
ss_write_control_crate() {
    local directory=$1 pin nix_pin rustix_version
    pin=$(grep -E '^zbus = ' Cargo.toml || true)
    if [[ -z $pin ]]; then
        echo "secret-service: the root Cargo.toml pins no zbus" >&2
        return 1
    fi
    nix_pin=$(grep -E '^nix = ' Cargo.toml || true)
    if [[ -z $nix_pin || $nix_pin == *$'\n'* ]]; then
        echo "secret-service: the root Cargo.toml has no single nix row" >&2
        return 1
    fi
    rustix_version=$(sed -n -E 's/^rustix = \{ version = "([^"]+)".*/\1/p' Cargo.toml)
    if [[ -z $rustix_version || $rustix_version == *$'\n'* ]]; then
        echo "secret-service: the root Cargo.toml has no single rustix row with a version" >&2
        return 1
    fi
    mkdir -p "$directory/src"
    cp "$(dirname "${BASH_SOURCE[0]}")/forbidden_zbus_calls.rs" "$directory/src/main.rs"
    cp crates/platform/clippy.toml "$directory/clippy.toml"
    cp Cargo.lock "$directory/Cargo.lock"
    printf '[package]\nname = "secret-service-ban-control"\nversion = "0.0.0"\nedition = "2024"\n\n[workspace]\n\n[dependencies]\n%s\n%s\n%s\n' \
        "$pin" "$nix_pin" "rustix = { version = \"$rustix_version\", default-features = false, features = [\"std\", \"net\"] }" \
        >"$directory/Cargo.toml"
}

# every_secret_service_ban_fires_once: runs the lint on the control crate and checks its output.
every_secret_service_ban_fires_once() {
    local work output status=0
    ss_ban_table_matches_config crates/platform/clippy.toml || return 1
    work=$(mktemp -d)
    output=$work/output
    ss_write_control_crate "$work/control" || {
        rm -rf "$work"
        return 1
    }
    env -u RUSTC_WRAPPER -u CARGO_BUILD_RUSTC_WRAPPER CARGO_TERM_COLOR=never CARGO_TARGET_DIR="$work/target" \
        cargo clippy --offline --manifest-path "$work/control/Cargo.toml" \
        -- -A warnings -D clippy::disallowed_methods >"$output" 2>&1 || status=$?
    if [[ $status -eq 0 ]]; then
        cat "$output" >&2
        rm -rf "$work"
        echo "secret-service: the control compiled clean: the bans forbid nothing" >&2
        return 1
    fi
    if ! ss_ban_output_matches "$output"; then
        cat "$output" >&2
        rm -rf "$work"
        return 1
    fi
    rm -rf "$work"
    echo "secret-service: every zbus, rustix and nix ban fires (${#SS_BAN_ENTRIES[@]} entries)"
}
