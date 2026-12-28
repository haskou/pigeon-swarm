// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 store rows of the root `deny.toml` (ADR 0008 section 2.3 rule 5):
//! no store crate and no `libdbus` reaches a build, and
//! `zbus` stays below `pigeon-platform` and its bus leaf; and the log sink rows of the desktop
//! client (`docs/security/desktop-client.md` rule 32): none of the five sink crates reaches a
//! build. The policy is run, as in
//! `tests/deny_rng_bans.rs`: `cargo deny check bans` on scratch workspaces of path
//! stubs named after the packages, with a positive control so that a broken harness
//! cannot report "banned" for every input.

#[path = "support/policy_without_allow.rs"]
mod policy_without_allow;
#[path = "support/stub_tree.rs"]
mod stub_tree;

use policy_without_allow::{LOG_SINK_CRATES, STORE_CRATES, Scratch, path_dependency, text};
use std::path::{Path, PathBuf};

fn root_policy() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deny.toml")
}

fn banned_line(package: &str) -> String {
    format!("crate '{package} = 0.0.0' is explicitly banned")
}

/// `ours -> crates[0] -> crates[1] -> ...`, the last one without dependencies.
fn chain(scratch: &Scratch, crates: &[&str]) {
    for (index, name) in crates.iter().enumerate() {
        let below: Vec<String> = crates
            .get(index + 1)
            .map(|next| path_dependency(next))
            .into_iter()
            .collect();
        scratch.krate(name, &below);
    }
    scratch.krate("ours", &[path_dependency(crates[0])]);
}

#[test]
fn deny_passes_a_tree_without_a_store_crate_or_log_sink() {
    let scratch = Scratch::new("clean");
    chain(&scratch, &["harmless"]);

    let output = scratch.check_bans("ours", &root_policy());

    assert!(output.status.success(), "{}", text(&output));
}

#[test]
fn deny_refuses_each_banned_store_crate_and_log_sink() {
    for package in STORE_CRATES.iter().chain(LOG_SINK_CRATES) {
        let scratch = Scratch::new(&format!("banned-{package}"));
        chain(&scratch, &[package]);

        let output = scratch.check_bans("ours", &root_policy());

        let report = text(&output);
        assert!(!output.status.success(), "{package} passed:\n{report}");
        assert!(
            report.contains(&banned_line(package)),
            "{package}:\n{report}"
        );
    }
}

#[test]
fn deny_passes_zbus_below_the_platform_crate_and_its_bus_leaf_and_zruntime_below_zbus() {
    for parents in [
        &["pigeon-platform", "zbus", "zruntime"][..],
        &["pigeon-platform", "pigeon-secret-bus", "zbus", "zruntime"],
    ] {
        let scratch = Scratch::new("wrapped");
        chain(&scratch, parents);

        let output = scratch.check_bans("ours", &root_policy());

        assert!(output.status.success(), "{parents:?}: {}", text(&output));
    }
}

#[test]
fn deny_refuses_a_second_parent_of_zbus_and_of_zruntime() {
    for (parent, package) in [("pigeon-sdk", "zbus"), ("pigeon-platform", "zruntime")] {
        let scratch = Scratch::new(&format!("{package}-parent"));
        chain(&scratch, &[parent, package]);

        let output = scratch.check_bans("ours", &root_policy());

        let report = text(&output);
        assert!(!output.status.success(), "{package}: {report}");
        assert!(report.contains(&banned_line(package)), "{report}");
    }
}

/// The `crypto-rust` form of the crate carries a non-cryptographic generator: the
/// policy names both the crate and the generator.
#[test]
fn crypto_rust_on_the_secret_service_crate_is_refused_by_deny() {
    let scratch = Scratch::new("crypto-rust");
    scratch.krate("fastrand", &[]);
    scratch.krate("aes", &[]);
    scratch.krate(
        "dbus-secret-service",
        &[path_dependency("aes"), path_dependency("fastrand")],
    );
    scratch.krate("pigeon-platform", &[path_dependency("dbus-secret-service")]);

    let output = scratch.check_bans("pigeon-platform", &root_policy());

    let report = text(&output);
    assert!(!output.status.success(), "{report}");
    assert!(
        report.contains(&banned_line("dbus-secret-service")),
        "{report}"
    );
    assert!(report.contains(&banned_line("fastrand")), "{report}");
}

/// The transitive-crypto rule of the metadata check names native toolkits, not `RustCrypto` crates,
/// so it answers for the `crypto-openssl` form of the same crate: a stub with a native toolkit
/// below it, in a workspace whose hand-written lock gives the stub registry its packages.
#[test]
fn a_native_toolkit_below_the_secret_service_crate_is_refused_by_transitive_crypto() {
    let tree = stub_tree::Tree::empty();
    tree.write("crates/platform/src/lib.rs", "")
        .write(
            "crates/platform/Cargo.toml",
            "[package]\nname = \"pigeon-platform\"\nversion = \"0.0.0\"\nedition = \"2024\"\nlicense = \"AGPL-3.0-only\"\npublish = false\n\n[dependencies]\ndbus-secret-service = \"4\"\n",
        )
        .write(
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/platform\"]\n",
        )
        .write(
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"pigeon-platform\"\nversion = \"0.0.0\"\ndependencies = [\n \"dbus-secret-service\",\n]\n\n[[package]]\nname = \"dbus-secret-service\"\nversion = \"4.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\n \"openssl-sys\",\n]\n\n[[package]]\nname = \"openssl-sys\"\nversion = \"0.9.117\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        );
    let run = tree.metadata_check(&[]);
    assert_eq!(run.code, 1, "{}", run.text());
    assert!(
        run.stderr.contains(
            "[transitive-crypto] pigeon-platform: Cargo.lock: native cryptographic toolkit openssl-sys 0.9.117 is in the dependency closure (pigeon-platform -> dbus-secret-service -> openssl-sys)"
        ),
        "{}",
        run.text()
    );
}
