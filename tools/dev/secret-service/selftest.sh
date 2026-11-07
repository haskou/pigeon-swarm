#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the checks of `just secret-service` (PS-839, holder case G5,
# the_recipe_fails_on_zero_or_fewer_tests), each with a planted bug.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/secret-service/count-check.sh
source "$here/count-check.sh"
# shellcheck source=tools/dev/secret-service/ban-control.sh
source "$here/ban-control.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
log=$work/log

fail() {
    echo "secret-service selftest: FAIL: $*" >&2
    exit 1
}

accepts() {
    printf '%s\n' "$2" >"$log"
    ss_check_count "$log" "$1" >"$work/err" 2>&1 || fail "refused a good summary: $2: $(cat "$work/err")"
}

refuses() {
    printf '%s\n' "$2" >"$log"
    if ss_check_count "$log" "$1" >"$work/err" 2>&1; then
        fail "accepted: $2"
    fi
    [[ -s $work/err ]] || fail "refused without a message: $2"
}

# The count check on real nextest summary lines.
accepts 33 '     Summary [  31.112s] 33 tests run: 33 passed, 4123 skipped'
accepts 33 '     Summary [  31.112s] 33 tests run: 33 passed'
accepts 1 '     Summary [   1.000s] 1 test run: 1 passed, 2 skipped'
# Planted: zero tests.
refuses 33 '     Summary [   0.001s] 0 tests run: 0 passed, 4123 skipped'
# Planted: fewer tests.
refuses 33 '     Summary [  30.000s] 32 tests run: 32 passed, 4124 skipped'
# Planted: more tests than the recipe names.
refuses 33 '     Summary [  30.000s] 34 tests run: 34 passed'
# Planted: a skip, a failure, a flaky pass, a leak.
refuses 33 '     Summary [  30.000s] 32 tests run: 32 passed, 1 skipped'
refuses 33 '     Summary [  30.000s] 33 tests run: 32 passed, 1 failed, 4123 skipped'
refuses 33 '     Summary [  30.000s] 33 tests run: 33 passed (1 flaky), 4123 skipped'
refuses 33 '     Summary [  30.000s] 33 tests run: 33 passed (1 leaky), 4123 skipped'
# Planted: no summary, an empty log, two summaries, a missing log.
refuses 33 'no summary here'
: >"$log"
if ss_check_count "$log" 33 >/dev/null 2>"$work/err"; then fail "accepted an empty log"; fi
printf '%s\n%s\n' '     Summary [ 1.0s] 33 tests run: 33 passed' '     Summary [ 1.0s] 33 tests run: 33 passed' >"$log"
if ss_check_count "$log" 33 >/dev/null 2>"$work/err"; then fail "accepted two summaries"; fi
if ss_check_count "$work/none" 33 >/dev/null 2>"$work/err"; then fail "accepted a missing log"; fi

# The name prefix of cross-ns.sh (PS-982): the studio form only.
for good in pigeon-ps982 pigeon-ps982-r2; do
    ss_cross_ns_prefix_ok "$good" || fail "refused the prefix $good"
done
for bad in '' ps982 pigeon- pigeon-PS982 'pigeon-ps982 x' pigeon-ps/982 pigeon--ps982 pigeon-ps982- '-pigeon-ps982'; do
    if ss_cross_ns_prefix_ok "$bad"; then fail "accepted the prefix '$bad'"; fi
done

# The table of the bans against clippy.toml, both ways.
config=$work/clippy.toml
for entry in "${SS_BAN_ENTRIES[@]}"; do
    printf '{ path = "%s", reason = "r" },\n' "${entry%:*}"
done >"$config"
ss_ban_table_matches_config "$config" || fail "refused a matching table"
grep -v 'send_all' "$config" >"$work/short.toml"
if ss_ban_table_matches_config "$work/short.toml" >/dev/null 2>"$work/err"; then fail "accepted a missing entry"; fi
# Planted (PS-982): each ban of a read of the peer credentials is checked like the zbus entries.
for dropped in 'rustix::net::sockopt::socket_peercred' 'zbus::connection::Connection::peer_creds' \
    'rustix::net::sockopt::set_socket_passcred' 'nix::sys::socket::setsockopt' 'rustix::net::recvmsg'; do
    grep -vF "\"$dropped\"" "$config" >"$work/short.toml"
    if ss_ban_table_matches_config "$work/short.toml" >/dev/null 2>"$work/err"; then fail "accepted a config without $dropped"; fi
done
{
    cat "$config"
    printf '{ path = "zbus::Extra::call", reason = "r" },\n'
} >"$work/long.toml"
if ss_ban_table_matches_config "$work/long.toml" >/dev/null 2>"$work/err"; then fail "accepted an extra entry"; fi
: >"$work/empty.toml"
if ss_ban_table_matches_config "$work/empty.toml" >/dev/null 2>"$work/err"; then fail "accepted an empty file"; fi

# The lint output against the table.
output=$work/output
good_output() {
    local entry index wanted
    for entry in "${SS_BAN_ENTRIES[@]}"; do
        wanted=${entry##*:}
        for ((index = 0; index < wanted; index++)); do
            printf 'error: use of a disallowed method \140%s\140\n' "${entry%:*}"
        done
    done
}
good_output >"$output"
ss_ban_output_matches "$output" || fail "refused a good lint output"
grep -v 'Builder::socket' "$output" >"$work/lost"
if ss_ban_output_matches "$work/lost" >/dev/null 2>"$work/err"; then fail "accepted a ban that did not fire"; fi
grep -v 'socket_peercred' "$output" >"$work/lost"
if ss_ban_output_matches "$work/lost" >/dev/null 2>"$work/err"; then fail "accepted a rustix ban that did not fire"; fi
awk '/peer_creds/ && !seen { seen = 1; next } { print }' "$output" >"$work/lost"
if ss_ban_output_matches "$work/lost" >/dev/null 2>"$work/err"; then fail "accepted a ban that fired in one shape of two"; fi
{
    cat "$output"
    printf 'error: use of a disallowed method \140zbus::Other::call\140\n'
} >"$work/extra"
if ss_ban_output_matches "$work/extra" >/dev/null 2>"$work/err"; then fail "accepted an unlisted ban"; fi
{
    cat "$output"
    printf 'warning: unusable entry in clippy.toml\n'
} >"$work/unusable"
if ss_ban_output_matches "$work/unusable" >/dev/null 2>"$work/err"; then fail "accepted an unusable entry"; fi
: >"$work/none-fired"
if ss_ban_output_matches "$work/none-fired" >/dev/null 2>"$work/err"; then fail "accepted an empty lint output"; fi

# The crate of the control: the pin comes from the root manifest, and a manifest without one is refused.
mkdir -p "$work/root/crates/platform"
printf 'zbus = { version = "=1.2.3" }\nnix = { version = "=7.8.9", features = ["socket"] }\nrustix = { version = "4.5.6", features = ["std"] }\nother = "1"\n' >"$work/root/Cargo.toml"
: >"$work/root/Cargo.lock"
: >"$work/root/crates/platform/clippy.toml"
(cd "$work/root" && ss_write_control_crate "$work/control") || fail "refused a root manifest with a pin"
grep -qxF 'zbus = { version = "=1.2.3" }' "$work/control/Cargo.toml" || fail "the control lost the pin of zbus"
grep -qxF 'nix = { version = "=7.8.9", features = ["socket"] }' "$work/control/Cargo.toml" || fail "the control lost the pin of nix"
grep -qxF 'rustix = { version = "4.5.6", default-features = false, features = ["std", "net"] }' "$work/control/Cargo.toml" ||
    fail "the control lost the rustix version or its net feature"
if grep -qF 'other' "$work/control/Cargo.toml"; then fail "the control took another row of the manifest"; fi
for wanted in clippy.toml Cargo.lock src/main.rs; do
    [[ -f "$work/control/$wanted" ]] || fail "the control has no $wanted"
done
printf 'other = "1"\n' >"$work/root/Cargo.toml"
if (cd "$work/root" && ss_write_control_crate "$work/no-pin") >/dev/null 2>"$work/err"; then
    fail "accepted a root manifest without a pin"
fi
printf 'zbus = { version = "=1.2.3" }\nrustix = { version = "4.5.6" }\nother = "1"\n' >"$work/root/Cargo.toml"
if (cd "$work/root" && ss_write_control_crate "$work/no-nix") >/dev/null 2>"$work/err"; then
    fail "accepted a root manifest without a nix row"
fi
printf 'zbus = { version = "=1.2.3" }\nnix = { version = "=7.8.9" }\nother = "1"\n' >"$work/root/Cargo.toml"
if (cd "$work/root" && ss_write_control_crate "$work/no-rustix") >/dev/null 2>"$work/err"; then
    fail "accepted a root manifest without a rustix row"
fi

# The stage covers the T1 profile of the sdk (PS-959, holder H14 and G3), both ways: the real run.sh passes, a
# copy without the filter clause or without the package fails.
ss_stage_covers_the_sdk "$here/run.sh" || fail "refused the real run.sh"
grep -vF -- "$SS_SDK_CLAUSE" "$here/run.sh" >"$work/no-clause.sh"
if ss_stage_covers_the_sdk "$work/no-clause.sh" >/dev/null 2>"$work/err"; then
    fail "accepted a stage filter without the sdk daemon tests"
fi
python3 -I -c 'import sys; text = open(sys.argv[1]).read(); open(sys.argv[2], "w").write(text.replace("-p pigeon-sdk ", ""))' \
    "$here/run.sh" "$work/no-package.sh"
if ss_stage_covers_the_sdk "$work/no-package.sh" >/dev/null 2>"$work/err"; then
    fail "accepted a stage that does not build pigeon-sdk"
fi

# The same for the create-identity daemon tests of the cli (PS-994).
ss_stage_covers_the_cli "$here/run.sh" || fail "refused the real run.sh for the cli"
grep -vF -- "$SS_CLI_CLAUSE" "$here/run.sh" >"$work/no-cli-clause.sh"
if ss_stage_covers_the_cli "$work/no-cli-clause.sh" >/dev/null 2>"$work/err"; then
    fail "accepted a stage filter without the cli daemon tests"
fi
python3 -I -c 'import sys; text = open(sys.argv[1]).read(); open(sys.argv[2], "w").write(text.replace("-p pigeon-cli ", ""))' \
    "$here/run.sh" "$work/no-cli-package.sh"
if ss_stage_covers_the_cli "$work/no-cli-package.sh" >/dev/null 2>"$work/err"; then
    fail "accepted a stage that does not build pigeon-cli"
fi

echo "secret-service selftest: ok"
