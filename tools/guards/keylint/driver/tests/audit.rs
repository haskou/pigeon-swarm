// SPDX-License-Identifier: AGPL-3.0-only
//! Negative controls of the audit clippy pass (PS-796 criterion 12): the pass compiles the adapter with
//! `--cfg pigeon_keys_audit` against the generated configuration, so what the lint-wide suppression of
//! `src/keys/mod.rs` hides in the normal pass is reported here. Each test runs the real command of
//! `pigeon_keylint_support::audit` on a scratch copy of `fixtures/audit`.

mod common;

use common::Scratch;
use pigeon_keylint_support::audit::{self, Pass};
use std::fs;
use std::path::Path;
use std::process::Output;

/// The run most tests use: the adapter's feature in the dev profile.
const TEST_SUPPORT_DEV: Pass = Pass {
    features: Some(audit::AUDIT_FEATURES),
    release: false,
};

/// Runs one audit run on the scratch workspace with the configuration in `configuration`.
fn run_clippy(workspace: &Path, configuration: &Path, target: &Path) -> Output {
    audit::clippy_command(workspace, configuration, TEST_SUPPORT_DEV)
        .env("CARGO_TARGET_DIR", target)
        .output()
        .expect("cargo clippy starts")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The pass as `pigeon-keylint audit-pass` runs it: generated configuration, audit cfg.
fn audit_pass(scratch: &Scratch, workspace: &Path, name: &str) -> Output {
    let configuration = scratch.folder(&format!("{name}-configuration"));
    audit::write_configuration(workspace, &configuration).expect("the fixture file filters");
    run_clippy(
        workspace,
        &configuration,
        &scratch.folder(&format!("{name}-target")),
    )
}

fn adapter_file(workspace: &Path, name: &str) -> std::path::PathBuf {
    workspace.join("crates/crypto/src/keys").join(name)
}

fn append(path: &Path, text: &str) {
    let mut content = fs::read_to_string(path).expect("read");
    content.push_str(text);
    fs::write(path, content).expect("write");
}

#[test]
fn the_clean_adapter_passes_and_a_row_tagged_for_the_adapter_is_not_enforced_there() {
    let scratch = Scratch::new("audit-clean");
    let workspace = scratch.workspace("audit");
    let output = audit_pass(&scratch, &workspace, "clean");
    assert!(output.status.success(), "{}", stderr_of(&output));
}

/// Ways to reach a banned item that a text scan could miss: (name, planted source, what clippy names).
const BANNED_SHAPES: [(&str, &str, &str); 5] = [
    (
        "direct path",
        "pub fn planted() {\n    let _ = std::time::SystemTime::now();\n}\n",
        "SystemTime::now",
    ),
    (
        "alias",
        "use std::time::SystemTime as Clock;\npub fn planted() {\n    let _ = Clock::now();\n}\n",
        "SystemTime::now",
    ),
    (
        "qualified path",
        "pub fn planted() {\n    let _ = <std::time::SystemTime>::now();\n}\n",
        "SystemTime::now",
    ),
    (
        "method syntax",
        "pub fn planted(started: std::time::Instant) {\n    let _ = started.elapsed();\n}\n",
        "Instant::elapsed",
    ),
    (
        "macro of a dependency",
        "pub fn planted() {\n    let _ = pigeon_platform::wall_clock!();\n}\n",
        "SystemTime::now",
    ),
];

#[test]
fn every_shape_of_a_banned_call_that_is_not_a_key_row_is_reported_by_the_audit_pass_only() {
    for (shape, source, banned) in BANNED_SHAPES {
        let scratch = Scratch::new("audit-banned");
        let workspace = scratch.workspace("audit");
        append(&adapter_file(&workspace, "uses.rs"), &format!("\n{source}"));
        let output = audit_pass(&scratch, &workspace, "banned");
        let stderr = stderr_of(&output);
        assert!(
            !output.status.success(),
            "{shape}: the audit pass is silent\n{stderr}"
        );
        assert!(stderr.contains(banned), "{shape}: {stderr}");
        assert!(stderr.contains("src/keys/uses.rs"), "{shape}: {stderr}");
        // The normal pass sees none of them: `mod.rs` allows both lints for the whole adapter.
        let normal = std::process::Command::new("cargo")
            .current_dir(&workspace)
            .args([
                "clippy",
                "--locked",
                "-p",
                audit::PACKAGE,
                "--",
                "-D",
                "warnings",
            ])
            .env("CARGO_TARGET_DIR", scratch.folder("normal-target"))
            .output()
            .expect("cargo clippy starts");
        assert!(normal.status.success(), "{shape}: {}", stderr_of(&normal));
    }
}

/// The call the crypto configuration bans, planted in a function of `source_file` (a path below the
/// scratch workspace).
fn plant_banned_call(source_file: &Path) {
    append(
        source_file,
        "\npub fn planted() {\n    let _ = std::time::SystemTime::now();\n}\n",
    );
}

#[test]
fn a_banned_call_in_a_workspace_dependency_is_not_judged_by_the_audit_pass() {
    // The pass checks `src/keys` of the crypto package under the crypto configuration. A path dependency
    // has its own rules and its own configuration; judging it here would fire on the platform crate's own
    // legitimate calls (PS-868 R1).
    let scratch = Scratch::new("audit-dependency");
    let workspace = scratch.workspace("audit");
    plant_banned_call(&workspace.join("crates/platform/src/lib.rs"));
    let output = audit_pass(&scratch, &workspace, "dependency");
    assert!(output.status.success(), "{}", stderr_of(&output));
}

#[test]
fn a_banned_call_in_the_adapter_is_reported_beside_one_in_a_workspace_dependency() {
    let scratch = Scratch::new("audit-both");
    let workspace = scratch.workspace("audit");
    plant_banned_call(&workspace.join("crates/platform/src/lib.rs"));
    plant_banned_call(&adapter_file(&workspace, "uses.rs"));
    let output = audit_pass(&scratch, &workspace, "both");
    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("src/keys/uses.rs"), "{stderr}");
    assert!(!stderr.contains("platform/src/lib.rs"), "{stderr}");
}

#[test]
fn a_filter_that_keeps_the_tagged_rows_makes_the_audit_pass_fail() {
    // Row filter control: with the committed file as it is, the tagged row is enforced in the adapter.
    let scratch = Scratch::new("audit-unfiltered");
    let workspace = scratch.workspace("audit");
    let configuration = scratch.folder("unfiltered-configuration");
    fs::copy(
        workspace.join(audit::CLIPPY_TOML),
        configuration.join("clippy.toml"),
    )
    .expect("copy the committed file");
    let output = run_clippy(
        &workspace,
        &configuration,
        &scratch.folder("unfiltered-target"),
    );
    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("curve::generate"), "{stderr}");
}

#[test]
fn the_whole_pass_succeeds_on_the_clean_adapter_and_fails_on_a_banned_call() {
    // `audit::run` is what `pigeon-keylint audit-pass` calls: generation, then clippy with the cfg.
    let scratch = Scratch::new("audit-run");
    let workspace = scratch.workspace("audit");
    let outcome = audit::run(&workspace, &scratch.folder("run-configuration"));
    let generated = outcome.expect("the clean adapter passes the pass");
    assert_eq!((generated.kept, generated.removed), (2, 1));
    append(
        &adapter_file(&workspace, "uses.rs"),
        "\npub fn planted() {\n    let _ = std::time::SystemTime::now();\n}\n",
    );
    let outcome = audit::run(&workspace, &scratch.folder("run-configuration"));
    assert!(
        matches!(outcome, Err(audit::AuditError::Io(_))),
        "{outcome:?}"
    );
}

/// Plants a banned call behind `gate` in the adapter, runs the whole pass (`audit::run`) and returns the
/// message of the failure, which names every run that failed.
fn failure_with_gate(name: &str, gate: &str) -> String {
    // One scratch folder per test: the tests run in parallel and a folder name is shared by process.
    let scratch = Scratch::new(&format!("audit-gate-{name}"));
    let workspace = scratch.workspace("audit");
    append(
        &adapter_file(&workspace, "uses.rs"),
        &format!(
            "\n#[cfg({gate})]\npub fn planted() {{\n    let _ = std::time::SystemTime::now();\n}}\n"
        ),
    );
    let outcome = audit::run(&workspace, &scratch.folder("gate-configuration"));
    match outcome {
        Err(audit::AuditError::Io(message)) => message,
        other => panic!("the pass must fail for `{gate}`: {other:?}"),
    }
}

#[test]
fn a_banned_call_only_in_the_default_feature_branch_is_reported_by_the_default_runs() {
    // `not(feature = "test-support")` is the shipped product: the test-support runs never compile it
    // (SL-PS796-r4 N2). Dropping the default runs from the pass makes this test fail.
    let message = failure_with_gate("default", "not(feature = \"test-support\")");
    assert!(message.contains("default dev"), "{message}");
    assert!(message.contains("default release"), "{message}");
    assert!(!message.contains("test-support dev"), "{message}");
    assert!(!message.contains("test-support release"), "{message}");
}

#[test]
fn a_banned_call_only_in_the_test_support_branch_is_reported_by_the_test_support_runs() {
    let message = failure_with_gate("support", "feature = \"test-support\"");
    assert!(message.contains("test-support dev"), "{message}");
    assert!(message.contains("test-support release"), "{message}");
    assert!(!message.contains("default"), "{message}");
}

#[test]
fn a_banned_call_only_in_the_release_branch_is_reported_by_the_release_runs() {
    // `cfg(not(debug_assertions))` exists only when the profile has debug assertions off (criterion 15).
    // Dropping the release runs from the pass makes this test fail.
    let message = failure_with_gate("release", "not(debug_assertions)");
    assert!(message.contains("default release"), "{message}");
    assert!(message.contains("test-support release"), "{message}");
    assert!(!message.contains(" dev"), "{message}");
}

#[test]
fn a_banned_call_in_a_unit_test_of_the_adapter_is_reported_by_the_test_support_runs_only() {
    // The default runs lint the library alone, the shipped product; `cfg(test)` code is built by the test
    // targets, which only the test-support runs lint (PS-964).
    let message = failure_with_gate("unit-test", "test");
    assert!(message.contains("test-support dev"), "{message}");
    assert!(message.contains("test-support release"), "{message}");
    assert!(!message.contains("default"), "{message}");
}

/// The line of the real adapter crate that makes every run with a dev unit compile it with `test-support`.
const SELF_DEV_DEPENDENCY: &str = "pigeon-crypto = { path = \".\", features = [\"test-support\"] }";

/// The lines of the `[dev-dependencies]` table of a manifest.
fn dev_dependency_lines(manifest: &str) -> Vec<&str> {
    manifest
        .lines()
        .skip_while(|line| line.trim() != "[dev-dependencies]")
        .skip(1)
        .take_while(|line| !line.trim_start().starts_with('['))
        .map(str::trim)
        .collect()
}

#[test]
fn the_audit_fixture_carries_the_self_dev_dependency_of_the_real_crate() {
    // Without it the fixture builds the library with the feature off in every run, and the tests of the
    // gates above prove nothing about the unification the real tree has.
    let scratch = Scratch::new("audit-self-dev-dependency");
    let workspace = scratch.workspace("audit");
    let manifest =
        fs::read_to_string(workspace.join("crates/crypto/Cargo.toml")).expect("manifest");
    assert!(
        dev_dependency_lines(&manifest).contains(&SELF_DEV_DEPENDENCY),
        "{manifest}"
    );
    let lock = fs::read_to_string(workspace.join("Cargo.lock")).expect("lock");
    assert!(
        lock.contains(" \"pigeon-crypto\",\n"),
        "the lock lists the edge: {lock}"
    );
    // The real manifest, when this folder sits in the repository, still holds the line the fixture copies.
    let real = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../crates/crypto/Cargo.toml");
    if let Ok(real) = fs::read_to_string(real) {
        assert!(dev_dependency_lines(&real).contains(&SELF_DEV_DEPENDENCY));
    }
}

/// `cargo clippy --workspace --all-targets` of the scratch workspace, the shape of the `clippy` recipe
/// and of the `release-clippy` stage (`lib-stages.sh`), with the committed `clippy.toml` of the crate.
fn workspace_clippy(workspace: &Path, target: &Path, release: bool) -> Output {
    std::process::Command::new("cargo")
        .current_dir(workspace)
        .args(["clippy", "--locked", "--workspace", "--all-targets"])
        .args(release.then_some("--release"))
        .args(["--", "-D", "warnings"])
        .env("CARGO_TARGET_DIR", target)
        .output()
        .expect("cargo clippy starts")
}

#[test]
fn a_banned_call_in_release_only_code_outside_the_adapter_is_reported_only_by_the_release_clippy_run()
 {
    // The `clippy` recipe compiles the dev profile, where `cfg(not(debug_assertions))` is off: the
    // clippy rows never see this function. The `release-clippy` stage runs the same command with
    // `--release` (PS-796 criterion 15; `lib-stages.sh` holds that flag).
    let scratch = Scratch::new("audit-release-clippy");
    let workspace = scratch.workspace("audit");
    append(
        &workspace.join("crates/crypto/src/lib.rs"),
        "\n#[cfg(not(debug_assertions))]\npub fn release_only() {\n    let _ = std::time::SystemTime::now();\n}\n",
    );
    let dev = workspace_clippy(&workspace, &scratch.folder("dev-target"), false);
    assert!(dev.status.success(), "{}", stderr_of(&dev));
    let release = workspace_clippy(&workspace, &scratch.folder("release-target"), true);
    let stderr = stderr_of(&release);
    assert!(!release.status.success(), "{stderr}");
    assert!(stderr.contains("SystemTime::now"), "{stderr}");
}
