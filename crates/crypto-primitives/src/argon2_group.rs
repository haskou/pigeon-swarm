// SPDX-License-Identifier: AGPL-3.0-only
//! The runtime check of the `argon2-heavy` nextest group:
//! `password::argon2id` asks this module first, so a test that derives the
//! password key at the product cost outside its group (`.config/nextest.toml`)
//! fails with a message that names the group. The test cost (`Cost::test`)
//! does not ask.
//!
//! Verdict from `NEXTEST` and `NEXTEST_TEST_GROUP`: not a nextest run, or the
//! group `argon2-heavy`, `nested-cargo` or `cli-kdf`, is allowed; any other
//! group, or a missing variable, is refused (fails closed).
//!
//! Invariants: compiled only under `cfg(test)` or the `test-support` feature
//! (`PAC_MARKERS` of `tools/dev/product-artifact-check.sh`,
//! `#[inline(never)]`); the refusal message names only groups and the variable,
//! nothing of the derivation; the check never changes a result. The reasons and
//! each verdict: ADR 0002 section 2.12.2, `argon2_group.rs`.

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
    //! `password::tests` and `local_protection::engine::test_cost_tests` of `pigeon-crypto`.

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
