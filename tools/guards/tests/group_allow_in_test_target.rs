// SPDX-License-Identifier: AGPL-3.0-only
//! A group `allow` in an integration test target is a finding (card PS-868,
//! SL-HOLD-PS868 case 9): `allow` of the whole lint group in a file under a
//! crate's `tests/` lowers `disallowed_methods` and `disallowed_types`, and with
//! them the file bans of the member configuration files, for the whole target.
//! The rule is `Rule::LintSuppression`, which already reads every target of a
//! member; this test holds it for the test target shape.
//!
//! The fixture `fixtures/bad-lint-suppression` is copied to a scratch directory,
//! once as it is (the control: nothing names the planted file) and once with the
//! planted file `tests-group-allow.rs.planted` renamed to `tests/group_allow.rs`.
//! The planted file is no Rust source in the fixture, so the fixture counts of
//! `tests/fixtures.rs` do not change.

use pigeon_guards::{Options, Rule, check_workspace};
use std::fs;
use std::path::{Path, PathBuf};

const PLANTED_NAME: &str = "tests-group-allow.rs.planted";
const PLANTED_TARGET: &str = "tests/group_allow.rs";

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/bad-lint-suppression")
}

/// A scratch copy of the fixture, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("td-ps868-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        copy_directory(&fixture(), &root);
        Self(root)
    }

    fn crypto(&self) -> PathBuf {
        self.0.join("crates/crypto")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_directory(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create directory");
    for entry in fs::read_dir(from).expect("read directory") {
        let entry = entry.expect("directory entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_directory(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}

/// The lint-suppression findings of the scratch workspace that name the planted
/// target.
fn findings_naming_the_planted_target(scratch: &Scratch) -> Vec<String> {
    let report = check_workspace(
        &scratch.0.join("Cargo.toml"),
        &Options {
            require_all_members: false,
            ..Options::default()
        },
    )
    .expect("the guards run on the fixture");
    report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::LintSuppression)
        .map(ToString::to_string)
        .filter(|text| text.contains(PLANTED_TARGET))
        .collect()
}

#[test]
fn a_group_allow_in_an_integration_test_is_reported() {
    let control = Scratch::new("group-allow-control");
    assert_eq!(
        findings_naming_the_planted_target(&control),
        Vec::<String>::new(),
        "the control names the planted target before it exists"
    );

    let planted = Scratch::new("group-allow-planted");
    fs::create_dir_all(planted.crypto().join("tests")).expect("create the tests directory");
    fs::copy(
        planted.crypto().join(PLANTED_NAME),
        planted.crypto().join(PLANTED_TARGET),
    )
    .expect("plant the integration test target");

    let findings = findings_naming_the_planted_target(&planted);

    assert_eq!(
        findings.len(),
        1,
        "the group allow in the test target is one finding: {findings:?}"
    );
}
