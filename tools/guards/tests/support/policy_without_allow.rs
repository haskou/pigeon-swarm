// SPDX-License-Identifier: AGPL-3.0-only
//! The root `deny.toml` without its closed `[bans] allow` list, for the tests that run `cargo deny` over
//! scratch workspaces of path stubs. The list names every package of the real build graph, so a
//! stub workspace is `not-allowed` by it before any other row is read; the rows under test (wrappers,
//! features, bans) are all still in the copy. The list itself is judged by `deny_dependency_policy.rs`
//! (planted lists) and by `cargo deny` over the real graph.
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

/// `cargo deny check bans` over the workspace of `manifest` under `policy` without its `[bans] allow` list.
pub fn check_bans(manifest: &Path, policy: &Path) -> Output {
    let stripped = without_allow(policy);
    Command::new("cargo")
        .args(["deny", "--manifest-path"])
        .arg(manifest)
        .arg("--config")
        .arg(stripped.path())
        .args(["check", "bans"])
        .output()
        .expect("cargo-deny is part of the ./dev image; run this test through ./dev")
}
