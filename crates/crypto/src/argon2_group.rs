// SPDX-License-Identifier: AGPL-3.0-only
//! The runtime check of the `argon2-heavy` nextest group.
//!
//! Why: the development VM has 7.5 GiB, and every Argon2id derivation of the
//! password KDF allocates its matrix (256 MiB or more, ADR 0002 section 2.4).
//! `.config/nextest.toml` caps the derivations that run at once by putting
//! every test that derives into the group `argon2-heavy` (`max-threads = 2`).
//! A source scan (`tools/dev/nextest-groups-check.py`) can only guess which
//! tests reach the KDF; nextest itself knows the group of the running test and
//! tells it through the environment. So the entry that builds the KDF's
//! Argon2id (`kdf::derivation::argon2id`, behind every product-tuple password
//! derivation and the 1 MiB vectors) asks this module first, and a test that
//! derives outside its group fails with a message that names the group. The
//! test-cost derivation of ADR 0002 section 2.3 (amendment 2026-11-10,
//! `kdf::cost::test_cost`, 16 MiB and `t` = 1) does not ask: it reaches the
//! hook-free `argon2id_core` through `derive_at_test_cost`, so it runs outside
//! the group, while a production derivation outside the group is still refused.
//!
//! The one other builder of `argon2::Argon2` in the crate is the RFC 9106
//! vector `rfc9106_argon2id_vector_with_own_buffer` in `kdf/vectors.rs`
//! (`Argon2::new_with_secret`, 32 KiB): it skips the hook, needs no memory
//! bound, and is grouped anyway (`kdf::vectors`). No new builder can appear
//! outside `kdf`: `clippy.toml` forbids the `argon2` types elsewhere and the
//! `lint-suppression` guard forbids an `allow` of that lint.
//!
//! # Verdict
//!
//! Read from the two variables nextest sets for every test (nextest 0.9.90 or
//! later, `NEXTEST_TEST_GROUP`; the pinned version is newer):
//! - `NEXTEST` unset: not a nextest run (plain `cargo test`, which runs one
//!   test binary at a time and has no groups): allowed.
//! - `NEXTEST` set and `NEXTEST_TEST_GROUP` is `argon2-heavy`: allowed.
//! - `NEXTEST` set and `NEXTEST_TEST_GROUP` is `nested-cargo`: allowed. A test
//!   that both derives and starts a nested `cargo` lands in `nested-cargo`
//!   (`max-threads = 1`), because the first matching override of
//!   `.config/nextest.toml` wins and that override comes first on purpose: it is
//!   the stricter group, and its memory is in the budget of that file.
//! - `NEXTEST` set and `NEXTEST_TEST_GROUP` is `cli-kdf`: allowed. That group
//!   holds the `pigeon-cli` `notices` tests (`.config/nextest.toml`,
//!   `max-threads = 2`, the slot count of the cli KDF lock). Each of them spawns
//!   the cli binary, which inherits the variable and, built for the tests with
//!   the `test-support` feature, carries this hook: the derivation of that
//!   process is the one the group bounds.
//! - `NEXTEST` set and `NEXTEST_TEST_GROUP` anything else (`@global` outside
//!   every group, another group, or missing as with an older nextest):
//!   refused, the test panics. Missing fails closed, so a runner that
//!   stops setting the variable cannot switch the check off.
//!
//! # Invariants
//!
//! - Compiled only under `cfg(test)` or the `test-support` feature, which a
//!   product build never enables: `tools/dev/product-artifact-check.sh` lists
//!   this module in `PAC_MARKERS` and fails a product build whose artifacts
//!   carry its symbols. The hook is `#[inline(never)]` so its mangled path
//!   (`12argon2_group`) survives in every artifact that contains it.
//! - The refusal message holds the group names and the value of
//!   `NEXTEST_TEST_GROUP`, nothing derived from the password, the salt or the
//!   parameters of the derivation.
//! - The check never changes a result: it returns, or the test panics before
//!   any matrix is allocated.

use std::ffi::OsStr;

/// The nextest group of the tests that run Argon2id (`.config/nextest.toml`).
pub(crate) const ARGON2_GROUP: &str = "argon2-heavy";

/// The stricter nextest group a test lands in when it also starts a nested
/// `cargo` (`.config/nextest.toml`, first matching override wins).
pub(crate) const NESTED_CARGO_GROUP: &str = "nested-cargo";

/// The group of the `pigeon-cli` `notices` tests (`.config/nextest.toml`): the
/// tests that spawn the product binary behind the 2-slot cli KDF lock.
pub(crate) const CLI_KDF_GROUP: &str = "cli-kdf";

/// The variable nextest sets to `1` for every test it runs.
const NEXTEST_RUNNER_VARIABLE: &str = "NEXTEST";

/// The variable that holds the test group of the running test, `@global`
/// outside every group.
const TEST_GROUP_VARIABLE: &str = "NEXTEST_TEST_GROUP";

/// Panics when the running test derives with Argon2id under nextest outside
/// the groups that bound its memory (see the module documentation).
#[inline(never)]
pub(crate) fn refuse_outside_group() {
    let runner = std::env::var_os(NEXTEST_RUNNER_VARIABLE);
    let group = std::env::var_os(TEST_GROUP_VARIABLE);
    if let Some(message) = refusal(runner.as_deref(), group.as_deref()) {
        panic!("{message}");
    }
}

/// The refusal message for a run with `runner` (`NEXTEST`) and `group`
/// (`NEXTEST_TEST_GROUP`), or `None` when the derivation may run.
pub(crate) fn refusal(runner: Option<&OsStr>, group: Option<&OsStr>) -> Option<String> {
    runner?;
    let seen = match group {
        None => "unset".to_owned(),
        Some(value)
            if value == ARGON2_GROUP || value == NESTED_CARGO_GROUP || value == CLI_KDF_GROUP =>
        {
            return None;
        }
        Some(value) => format!("`{}`", value.to_string_lossy()),
    };
    Some(format!(
        "Argon2id ran in a nextest test outside the group `{ARGON2_GROUP}` \
         ({TEST_GROUP_VARIABLE} is {seen}): add the test to the `{ARGON2_GROUP}` \
         override of `.config/nextest.toml`"
    ))
}

#[cfg(test)]
mod tests {
    //! The verdict over every shape of the two variables. The environment of
    //! the running test is not changed (`set_var` needs `unsafe`, which this
    //! crate forbids); the end-to-end refusals are the planted tests in
    //! `kdf::derivation::tests` and `local_protection::engine::test_cost_tests`.

    use super::*;

    fn set(value: &str) -> &OsStr {
        OsStr::new(value)
    }

    #[test]
    fn a_plain_cargo_test_run_may_derive_whatever_the_group_variable_says() {
        assert_eq!(refusal(None, None), None);
        assert_eq!(refusal(None, Some(set("@global"))), None);
    }

    #[test]
    fn a_nextest_test_in_the_argon2_group_may_derive() {
        assert_eq!(refusal(Some(set("1")), Some(set("argon2-heavy"))), None);
    }

    #[test]
    fn a_nextest_test_in_the_nested_cargo_group_may_derive() {
        assert_eq!(refusal(Some(set("1")), Some(set("nested-cargo"))), None);
    }

    #[test]
    fn a_nextest_test_in_the_cli_kdf_group_may_derive() {
        assert_eq!(refusal(Some(set("1")), Some(set("cli-kdf"))), None);
    }

    #[test]
    fn a_nextest_test_outside_every_group_is_refused_naming_the_group() {
        let message = refusal(Some(set("1")), Some(set("@global"))).expect("refused");
        assert!(message.contains("`argon2-heavy`"), "{message}");
        assert!(
            message.contains("NEXTEST_TEST_GROUP is `@global`"),
            "{message}"
        );
    }

    #[test]
    fn a_nextest_test_in_another_group_is_refused() {
        let message = refusal(Some(set("1")), Some(set("argon2-heavy-extra"))).expect("refused");
        assert!(message.contains("`argon2-heavy-extra`"), "{message}");
        assert!(refusal(Some(set("1")), Some(set("Argon2-Heavy"))).is_some());
        let message = refusal(Some(set("1")), Some(set("cli-kdf-extra"))).expect("refused");
        assert!(message.contains("`cli-kdf-extra`"), "{message}");
        assert!(refusal(Some(set("1")), Some(set("Cli-Kdf"))).is_some());
        assert!(refusal(Some(set("1")), Some(set(""))).is_some());
    }

    #[test]
    fn a_nextest_run_without_the_group_variable_fails_closed() {
        let message = refusal(Some(set("1")), None).expect("refused");
        assert!(message.contains("NEXTEST_TEST_GROUP is unset"), "{message}");
    }

    #[test]
    fn any_value_of_the_runner_variable_counts_as_a_nextest_run() {
        assert!(refusal(Some(set("0")), Some(set("@global"))).is_some());
        assert!(refusal(Some(set("")), None).is_some());
    }
}
