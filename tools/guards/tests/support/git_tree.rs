// SPDX-License-Identifier: AGPL-3.0-only
//! A scratch tree as git sees it: the guards read the tracked files of a workspace, so a tree
//! planted in `temp_dir` becomes a git repository whose index holds what the test wrote.
//!
//! Included with `#[path]` by `stub_tree.rs` (integration tests) and by the unit tests of the
//! library, so there is one copy.

use std::path::Path;
use std::process::Command;

/// Runs `git init` and `git add --all --force` in `root`: every file written so far is tracked,
/// ignored names included. Safe to call again after the test writes more files.
///
/// # Panics
/// If git cannot run or refuses.
pub fn init_and_add(root: &Path) {
    git(root, &["init", "--quiet"]);
    git(root, &["add", "--all", "--force"]);
}

/// Runs `git -C root <args>`.
///
/// # Panics
/// If git cannot run or refuses.
pub fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .expect("git runs");
    assert!(
        output.status.success(),
        "git {args:?} in {}: {}",
        root.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}
