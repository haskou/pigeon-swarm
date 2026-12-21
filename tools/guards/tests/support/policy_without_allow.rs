// SPDX-License-Identifier: AGPL-3.0-only
//! The root `deny.toml` without its closed `[bans] allow` list, for the tests that run `cargo deny` over
//! scratch workspaces of path stubs. The list names every package of the real build graph, so a
//! stub workspace is `not-allowed` by it before any other row is read; the rows under test (wrappers,
//! features, bans) are all still in the copy. The list itself is judged by `deny_dependency_policy.rs`
//! (planted lists) and by `cargo deny` over the real graph. It also holds the scratch workspace of path stubs
//! that these tests share, and the crates of the root policy that no generator test lists.
//!
//! Included with `#[path = "support/policy_without_allow.rs"] mod policy_without_allow;`.

#![allow(dead_code, reason = "each test file uses its own part of the helper")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// `text` without the `allow = [` ... `]` array of its `[bans]` table. Panics when the table has no such
/// array, so a policy that lost its list cannot pass these tests unnoticed.
pub fn strip_bans_allow(text: &str) -> String {
    let mut lines = text.lines();
    let mut kept: Vec<&str> = Vec::new();
    let mut in_bans = false;
    let mut stripped = false;
    while let Some(line) = lines.next() {
        if line.starts_with('[') {
            in_bans = line == "[bans]";
        }
        if in_bans && !stripped && line == "allow = [" {
            for inner in lines.by_ref() {
                if inner == "]" {
                    break;
                }
            }
            stripped = true;
            continue;
        }
        kept.push(line);
    }
    assert!(
        stripped,
        "the [bans] table has no `allow = [` list to strip"
    );
    kept.join("\n") + "\n"
}

/// A temporary copy of a policy without its `[bans] allow` list; the file is removed when this is dropped.
pub struct StrippedPolicy(PathBuf);

impl StrippedPolicy {
    /// The path of the copy.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for StrippedPolicy {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// A temporary copy of the policy at `policy` without its `[bans] allow` list.
pub fn without_allow(policy: &Path) -> StrippedPolicy {
    let text = fs::read_to_string(policy).unwrap_or_else(|e| panic!("{}: {e}", policy.display()));
    let copy = std::env::temp_dir().join(format!(
        "pigeon-guards-policy-{}-{}.toml",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&copy, strip_bans_allow(&text)).unwrap_or_else(|e| panic!("{}: {e}", copy.display()));
    StrippedPolicy(copy)
}

/// Every store crate and every route to `libdbus` the policy refuses outright (ADR 0008 section 2.3
/// rule 5; `tests/deny_t1_store_bans.rs` runs each one).
pub const STORE_CRATES: &[&str] = &[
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
    "security-framework",
    "security-framework-sys",
];

/// The log sinks of the desktop client the policy refuses outright (`docs/security/desktop-client.md`
/// rule 32; `tests/deny_t1_store_bans.rs` runs each one).
pub const LOG_SINK_CRATES: &[&str] = &["env_logger", "fern", "oslog", "syslog", "tracing-appender"];

/// A scratch workspace of path-stub crates under the system temp directory, removed on drop.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("pigeon-guards-deny-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        Self(path)
    }

    /// A library crate `name` with the given `[dependencies]` lines.
    pub fn krate(&self, name: &str, dependencies: &[String]) {
        self.krate_with_features(name, "", dependencies);
    }

    /// Like [`Scratch::krate`], with `[features]` lines.
    pub fn krate_with_features(&self, name: &str, features: &str, dependencies: &[String]) {
        let body = format!(
            "[features]\n{features}\n[dependencies]\n{}",
            dependencies.join("\n")
        );
        self.krate_at(name, "0.0.0", &body);
    }

    /// A library crate `name` at `version`, with `[features]` and `[dependencies]` text and any extra
    /// tables as `body`.
    pub fn krate_at(&self, name: &str, version: &str, body: &str) {
        let directory = self.0.join(name);
        fs::create_dir_all(directory.join("src")).expect("create crate directory");
        fs::write(directory.join("src/lib.rs"), "").expect("write lib.rs");
        let manifest = format!(
            "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2024\"\nlicense = \"AGPL-3.0-only\"\npublish = false\n\n[workspace]\n\n{body}\n"
        );
        fs::write(directory.join("Cargo.toml"), manifest).expect("write Cargo.toml");
    }

    /// The directory of the scratch workspace.
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// `cargo deny check bans` for crate `name` under `policy` without its `[bans] allow` list.
    pub fn check_bans(&self, name: &str, policy: &Path) -> Output {
        let stripped = without_allow(policy);
        self.deny_bans(name, stripped.path())
    }

    /// `cargo deny check bans` for crate `name` under exactly `policy`.
    pub fn deny_bans(&self, name: &str, policy: &Path) -> Output {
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
            .arg(policy)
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

/// The `[dependencies]` line of a path dependency on the sibling crate `name`.
pub fn path_dependency(name: &str) -> String {
    format!("{name} = {{ path = \"../{name}\" }}")
}

/// What a command printed, standard output then standard error.
pub fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
