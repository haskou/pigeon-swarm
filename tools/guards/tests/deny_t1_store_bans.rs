// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 store rows of the root `deny.toml` (PS-839, ADR 0008 section 2.3 rule 5,
//! holder cases G1 to G3): no store crate and no `libdbus` reaches a build, and
//! `zbus` stays below `pigeon-platform`. The policy is run, as in
//! `tests/deny_rng_bans.rs`: `cargo deny check bans` on scratch workspaces of path
//! stubs named after the packages, with a positive control so that a broken harness
//! cannot report "banned" for every input.

use pigeon_guards::{Options, Rule, check_workspace};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Every store crate and every route to `libdbus` the policy refuses outright.
const BANNED_STORE_CRATES: &[&str] = &[
    "keyring",
    "keyring-core",
    "dbus-secret-service-keyring-store",
    "zbus-secret-service-keyring-store",
    "apple-native-keyring-store",
    "windows-native-keyring-store",
    "linux-keyutils-keyring-store",
    "db-keystore",
    "secret-service",
    "oo7",
    "linux-keyutils",
    "dbus",
    "libdbus-sys",
    "dbus-secret-service",
    "zbus-secret-service",
];

fn root_policy() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deny.toml")
}

/// A scratch directory under the system temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("td-ps839-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        Self(path)
    }

    /// A library crate `name` with path dependencies on `dependencies`.
    fn krate(&self, name: &str, dependencies: &[&str]) {
        let directory = self.0.join(name);
        fs::create_dir_all(directory.join("src")).expect("create crate directory");
        fs::write(directory.join("src/lib.rs"), "").expect("write lib.rs");
        let lines: Vec<String> = dependencies
            .iter()
            .map(|dependency| format!("{dependency} = {{ path = \"../{dependency}\" }}"))
            .collect();
        let manifest = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2024\"\nlicense = \"AGPL-3.0-only\"\npublish = false\n\n[workspace]\n\n[dependencies]\n{}\n",
            lines.join("\n")
        );
        fs::write(directory.join("Cargo.toml"), manifest).expect("write Cargo.toml");
    }

    /// `cargo deny check bans` for crate `name` under the root policy.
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

fn banned_line(package: &str) -> String {
    format!("crate '{package} = 0.0.0' is explicitly banned")
}

/// `ours -> crates[0] -> crates[1] -> ...`, the last one without dependencies.
fn chain(scratch: &Scratch, crates: &[&str]) {
    for (index, name) in crates.iter().enumerate() {
        match crates.get(index + 1) {
            Some(next) => scratch.krate(name, &[next]),
            None => scratch.krate(name, &[]),
        }
    }
    scratch.krate("ours", &[crates[0]]);
}

#[test]
fn deny_passes_a_tree_without_a_store_crate() {
    let scratch = Scratch::new("clean");
    chain(&scratch, &["harmless"]);

    let output = scratch.check_bans("ours");

    assert!(output.status.success(), "{}", text(&output));
}

#[test]
fn deny_refuses_each_banned_store_crate() {
    for package in BANNED_STORE_CRATES {
        let scratch = Scratch::new(&format!("store-{package}"));
        chain(&scratch, &[package]);

        let output = scratch.check_bans("ours");

        let report = text(&output);
        assert!(!output.status.success(), "{package} passed:\n{report}");
        assert!(
            report.contains(&banned_line(package)),
            "{package}:\n{report}"
        );
    }
}

#[test]
fn deny_passes_zbus_below_the_platform_crate_and_zruntime_below_zbus() {
    let scratch = Scratch::new("wrapped");
    chain(&scratch, &["pigeon-platform", "zbus", "zruntime"]);

    let output = scratch.check_bans("ours");

    assert!(output.status.success(), "{}", text(&output));
}

#[test]
fn deny_refuses_a_second_parent_of_zbus() {
    let scratch = Scratch::new("zbus-parent");
    chain(&scratch, &["pigeon-sdk", "zbus"]);

    let output = scratch.check_bans("ours");

    let report = text(&output);
    assert!(!output.status.success(), "{report}");
    assert!(report.contains(&banned_line("zbus")), "{report}");
}

#[test]
fn deny_refuses_a_second_parent_of_zruntime() {
    let scratch = Scratch::new("zruntime-parent");
    chain(&scratch, &["pigeon-platform", "zruntime"]);

    let output = scratch.check_bans("ours");

    let report = text(&output);
    assert!(!output.status.success(), "{report}");
    assert!(report.contains(&banned_line("zruntime")), "{report}");
}

/// The `crypto-rust` form of the crate carries a non-cryptographic generator: the
/// policy names both the crate and the generator.
#[test]
fn crypto_rust_on_the_secret_service_crate_is_refused_by_deny() {
    let scratch = Scratch::new("crypto-rust");
    scratch.krate("fastrand", &[]);
    scratch.krate("aes", &[]);
    scratch.krate("dbus-secret-service", &["aes", "fastrand"]);
    scratch.krate("pigeon-platform", &["dbus-secret-service"]);

    let output = scratch.check_bans("pigeon-platform");

    let report = text(&output);
    assert!(!output.status.success(), "{report}");
    assert!(
        report.contains(&banned_line("dbus-secret-service")),
        "{report}"
    );
    assert!(report.contains(&banned_line("fastrand")), "{report}");
}

/// The transitive-crypto rule names native toolkits, not `RustCrypto` crates, so
/// it answers for the `crypto-openssl` form of the same crate: a stub with a
/// native toolkit below it, in a workspace with a hand-written lock as in
/// `fixtures/bad-transitive-direct`.
#[test]
fn a_native_toolkit_below_the_secret_service_crate_is_refused_by_transitive_crypto() {
    let scratch = Scratch::new("transitive");
    let member = scratch.0.join("crates/platform");
    fs::create_dir_all(member.join("src")).expect("create crate directory");
    fs::write(member.join("src/lib.rs"), "").expect("write lib.rs");
    fs::write(
        member.join("Cargo.toml"),
        "[package]\nname = \"pigeon-platform\"\nversion = \"0.0.0\"\nedition = \"2024\"\nlicense = \"AGPL-3.0-only\"\npublish = false\n\n[dependencies]\ndbus-secret-service = \"4\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        scratch.0.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/platform\"]\n",
    )
    .expect("write the workspace manifest");
    fs::write(
        scratch.0.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"pigeon-platform\"\nversion = \"0.0.0\"\ndependencies = [\n \"dbus-secret-service\",\n]\n\n[[package]]\nname = \"dbus-secret-service\"\nversion = \"4.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\n \"openssl-sys\",\n]\n\n[[package]]\nname = \"openssl-sys\"\nversion = \"0.9.117\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .expect("write the lockfile");

    let report = check_workspace(
        &scratch.0.join("Cargo.toml"),
        &Options {
            require_all_members: false,
            ..Options::default()
        },
    )
    .expect("the guard runs");

    let found: Vec<&str> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::TransitiveCrypto)
        .map(|violation| violation.detail.as_str())
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("pigeon-platform -> dbus-secret-service -> openssl-sys"),
        "{found:?}"
    );
}
