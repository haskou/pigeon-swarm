// SPDX-License-Identifier: AGPL-3.0-only
//! `deny.toml` bans the `fs` feature of `tokio` (card PS-868, holder decision
//! SL-HOLD-PS868 amendment A1) and its `process` feature (card PS-778, ADR 0004 section 12): with the feature off, `tokio::fs` does not exist
//! in any member, so the mutators of `tokio::fs` need no `clippy.toml` entry
//! (entries for a path that does not resolve warn, and the warning does not fail
//! `-D warnings`). As in `tests/deny_ml_dsa_bans.rs`, the policy is read and run:
//! `cargo deny check bans` on scratch workspaces outside the repository whose
//! crate is a path stub named `tokio` with the feature names the policy mentions;
//! a stub user that asks for `fs` must fail, and one that does not must pass (the
//! positive control, so a broken harness cannot report "denied" for every input).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn root_policy() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deny.toml")
}

/// A scratch workspace under the system temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "pigeon-guards-tokio-fs-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        Self(path)
    }

    /// A library crate `name` with `[features]` lines and `[dependencies]` lines.
    fn krate(&self, name: &str, features: &str, dependencies: &[String]) {
        let directory = self.0.join(name);
        fs::create_dir_all(directory.join("src")).expect("create crate directory");
        fs::write(directory.join("src/lib.rs"), "").expect("write lib.rs");
        let manifest = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2024\"\nlicense = \"AGPL-3.0-only\"\npublish = false\n\n[workspace]\n\n[features]\n{features}\n[dependencies]\n{}\n",
            dependencies.join("\n")
        );
        fs::write(directory.join("Cargo.toml"), manifest).expect("write Cargo.toml");
    }

    /// The `tokio` stub: the feature names the workspace uses and `fs`.
    fn tokio_stub(&self) {
        self.krate("tokio", "fs = []\nprocess = []\nrt = []\nnet = []\n", &[]);
    }

    fn check_bans(&self, name: &str) -> Output {
        let manifest = self.0.join(name).join("Cargo.toml");
        let lock = Command::new("cargo")
            .args(["generate-lockfile", "--offline", "--manifest-path"])
            .arg(&manifest)
            .output()
            .expect("run cargo generate-lockfile");
        assert!(
            lock.status.success(),
            "{}",
            String::from_utf8_lossy(&lock.stderr)
        );
        Command::new("cargo")
            .args(["deny", "--manifest-path"])
            .arg(&manifest)
            .arg("--config")
            .arg(root_policy())
            .args(["check", "bans"])
            .output()
            .expect("cargo-deny is part of the ./dev image; run this test through ./dev")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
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
    scratch.tokio_stub();
    scratch.krate("ours", "", &[tokio_user(&["rt", "fs"])]);
    let output = scratch.check_bans("ours");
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
    scratch.tokio_stub();
    scratch.krate("ours", "", &[tokio_user(&["rt", "process"])]);
    let output = scratch.check_bans("ours");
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
    scratch.tokio_stub();
    scratch.krate("ours", "", &[tokio_user(&["rt", "net"])]);
    let output = scratch.check_bans("ours");
    assert!(
        output.status.success(),
        "tokio without fs fails:\n{}",
        text(&output)
    );
}
