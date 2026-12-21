// SPDX-License-Identifier: AGPL-3.0-only
//! `deny.toml` bans the `fs` feature of `tokio` and its `process` feature
//! (ADR 0004 section 12): with the feature off, `tokio::fs` does not exist
//! in any member, so the mutators of `tokio::fs` need no `clippy.toml` entry
//! (entries for a path that does not resolve warn, and the warning does not fail
//! `-D warnings`). As in `tests/deny_ml_dsa_bans.rs`, the policy is read and run:
//! `cargo deny check bans` on scratch workspaces outside the repository whose
//! crate is a path stub named `tokio` with the feature names the policy mentions;
//! a stub user that asks for `fs` must fail, and one that does not must pass (the
//! positive control, so a broken harness cannot report "denied" for every input).

#[path = "support/policy_without_allow.rs"]
mod policy_without_allow;

use policy_without_allow::{Scratch, text};
use std::fs;
use std::path::{Path, PathBuf};

fn root_policy() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deny.toml")
}

/// The `tokio` stub: the feature names the workspace uses and `fs`.
fn tokio_stub(scratch: &Scratch) {
    scratch.krate_with_features("tokio", "fs = []\nprocess = []\nrt = []\nnet = []\n", &[]);
}

fn tokio_user(features: &[&str]) -> String {
    let quoted: Vec<String> = features
        .iter()
        .map(|feature| format!("\"{feature}\""))
        .collect();
    format!(
        "tokio = {{ path = \"../tokio\", default-features = false, features = [{}] }}",
        quoted.join(", ")
    )
}

#[test]
fn the_root_policy_denies_the_fs_feature_of_tokio() {
    let policy = fs::read_to_string(root_policy()).expect("deny.toml");
    let table = policy
        .split("[[bans.features]]")
        .skip(1)
        .find(|table| table.trim_start().starts_with("crate = \"tokio\""))
        .expect("a [[bans.features]] table for tokio");
    assert!(
        table.contains("deny = [\"fs\", \"process\"]"),
        "the tokio table does not deny `fs` and `process`:\n{table}"
    );
}

#[test]
fn a_tokio_with_fs_fails_the_deny_policy() {
    let scratch = Scratch::new("with-fs");
    tokio_stub(&scratch);
    scratch.krate("ours", &[tokio_user(&["rt", "fs"])]);
    let output = scratch.check_bans("ours", &root_policy());
    let report = text(&output);
    assert!(!output.status.success(), "tokio with fs passed:\n{report}");
    assert!(
        report.contains("feature 'fs' for crate 'tokio = 0.0.0' is explicitly denied"),
        "{report}"
    );
}

#[test]
fn a_tokio_with_process_fails_the_deny_policy() {
    let scratch = Scratch::new("with-process");
    tokio_stub(&scratch);
    scratch.krate("ours", &[tokio_user(&["rt", "process"])]);
    let output = scratch.check_bans("ours", &root_policy());
    let report = text(&output);
    assert!(
        !output.status.success(),
        "tokio with process passed:\n{report}"
    );
    assert!(
        report.contains("feature 'process' for crate 'tokio = 0.0.0' is explicitly denied"),
        "{report}"
    );
}

/// Positive control: the features the workspace uses pass.
#[test]
fn a_tokio_without_fs_passes_the_deny_policy() {
    let scratch = Scratch::new("without-fs");
    tokio_stub(&scratch);
    scratch.krate("ours", &[tokio_user(&["rt", "net"])]);
    let output = scratch.check_bans("ours", &root_policy());
    assert!(
        output.status.success(),
        "tokio without fs fails:\n{}",
        text(&output)
    );
}
