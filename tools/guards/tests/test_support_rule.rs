// SPDX-License-Identifier: AGPL-3.0-only
//! The `test-support` rule against one merged fixture workspace (`fixtures/bad-test-support`):
//! every crate that declares the feature is guarded and none is named by a rule. Reported: a
//! plain, a workspace-inherited build and a target-specific entry outside `[dev-dependencies]`,
//! a renamed entry that reaches the feature through another one, a feature forward (also through
//! the rename), and a guarded crate whose own `default` enables the feature (with or without a
//! dependent). Not reported: the dev entry and the own-feature forward of `pigeon-okay`.

use pigeon_guards::{Options, Rule, check_workspace};
use std::path::Path;

#[test]
fn a_guarded_crate_no_rule_names_is_red_on_every_planted_edge_and_green_on_the_allowed_ones() {
    let manifest =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/bad-test-support/Cargo.toml");
    let report = check_workspace(&manifest, &Options::default())
        .unwrap_or_else(|error| panic!("guard could not run on the fixture: {error}"));
    let lines: Vec<String> = report
        .violations
        .iter()
        .filter(|violation| matches!(violation.rule, Rule::TestSupport(_)))
        .map(ToString::to_string)
        .collect();

    for expected in [
        "[zeta-test-support] pigeon-user: Cargo.toml: enables pigeon-zeta feature `test-support` (normal)",
        "[zeta-test-support] pigeon-user: Cargo.toml: enables pigeon-zeta feature `test-support` (build)",
        "[zeta-test-support] pigeon-user: Cargo.toml: enables pigeon-zeta feature `test-support` (normal under [target.'cfg(unix)'])",
        "[zeta-test-support] pigeon-user: Cargo.toml: feature `fast` forwards `pigeon-zeta/test-support`",
        "[zeta-test-support] pigeon-alias: Cargo.toml: enables pigeon-zeta feature `sim` (normal)",
        "[zeta-test-support] pigeon-alias: Cargo.toml: feature `fast` forwards `clock/test-support`",
        "[zeta-test-support] pigeon-zeta: Cargo.toml: its `default` feature enables `test-support`",
        "[relay-test-support] pigeon-relay: Cargo.toml: its `default` feature enables `test-support`",
    ] {
        assert!(
            lines.iter().any(|line| line.starts_with(expected)),
            "missing `{expected}` in:\n{}",
            lines.join("\n")
        );
    }
    assert!(
        !lines.iter().any(|line| line.contains("pigeon-okay")),
        "{}",
        lines.join("\n")
    );
    assert_eq!(lines.len(), 8, "{}", lines.join("\n"));
}
