// SPDX-License-Identifier: AGPL-3.0-only
//! Test support for the metadata check (`metadata_check.py`) and for the guard binary that spawns
//! it: a guard fixture copied into a scratch directory and made resolvable by `cargo metadata
//! --locked --offline` with no network, by `stub_registry.py` (empty stub crates behind a
//! directory source in a scratch `CARGO_HOME`, outside the tree: the check refuses a source
//! replacement in any cargo configuration of the tree it reads).
//!
//! Included with `#[path = "support/stub_tree.rs"] mod stub_tree;`: every consumer uses a
//! different part, so unused items are expected.
#![allow(dead_code, reason = "each test file uses its own part of the helper")]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

#[path = "git_tree.rs"]
pub mod git_tree;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// What one run printed and how it ended.
pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    fn new(output: &Output) -> Self {
        Self {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Standard output and standard error, for a message.
    pub fn text(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

/// A scratch copy of a fixture (or an empty directory) and its scratch cargo home; both are
/// removed when the value is dropped.
pub struct Tree {
    base: PathBuf,
    pub root: PathBuf,
    pub home: PathBuf,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap_or_else(|e| panic!("create {}: {e}", to.display()));
    for entry in fs::read_dir(from).unwrap_or_else(|e| panic!("read {}: {e}", from.display())) {
        let entry = entry.expect("directory entry");
        let target = to.join(entry.file_name());
        let kind = entry.file_type().expect("file type");
        if kind.is_symlink() {
            let link = fs::read_link(entry.path()).expect("read link");
            symlink(link, &target).unwrap_or_else(|e| panic!("link {}: {e}", target.display()));
        } else if kind.is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target)
                .unwrap_or_else(|e| panic!("copy {}: {e}", entry.path().display()));
        }
    }
}

pub fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

impl Tree {
    fn scratch() -> (PathBuf, PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "pigeon-guards-tree-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        let (root, home) = (base.join("tree"), base.join("home"));
        fs::create_dir_all(&home).expect("create the scratch cargo home");
        (base, root, home)
    }

    /// A copy of `fixtures/<name>`, symbolic links kept as links.
    pub fn fixture(name: &str) -> Self {
        let (base, root, home) = Self::scratch();
        let source = crate_dir().join("fixtures").join(name);
        assert!(source.join("Cargo.toml").is_file(), "no fixture {name}");
        copy_tree(&source, &root);
        Self { base, root, home }
    }

    /// An empty tree, for a case built from scratch.
    pub fn empty() -> Self {
        let (base, root, home) = Self::scratch();
        fs::create_dir_all(&root).expect("create the scratch tree");
        Self { base, root, home }
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    pub fn read(&self, relative: &str) -> String {
        fs::read_to_string(self.path(relative)).unwrap_or_else(|e| panic!("read {relative}: {e}"))
    }

    pub fn write(&self, relative: &str, text: &str) -> &Self {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("create the folder");
        fs::write(&path, text).unwrap_or_else(|e| panic!("write {relative}: {e}"));
        self
    }

    pub fn append(&self, relative: &str, text: &str) -> &Self {
        let old = self.read(relative);
        self.write(relative, &format!("{old}\n{text}\n"))
    }

    /// Replaces `from` by `to` in a file; `from` must be there, so a stale edit fails loudly.
    pub fn replace(&self, relative: &str, from: &str, to: &str) -> &Self {
        let old = self.read(relative);
        assert!(old.contains(from), "{relative} has no `{from}`:\n{old}");
        self.write(relative, &old.replacen(from, to, 1))
    }

    pub fn remove(&self, relative: &str) -> &Self {
        let path = self.path(relative);
        if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        }
        .unwrap_or_else(|e| panic!("remove {relative}: {e}"));
        self
    }

    /// Makes the tree resolvable offline: stub crates for every registry and git package it names,
    /// a source replacement in the scratch cargo home, a fresh lock when no git source is named.
    pub fn prepare(&self) -> &Self {
        let output = Command::new("python3")
            .args(["-I", "-B"])
            .arg(crate_dir().join("tests/support/stub_registry.py"))
            .arg(&self.root)
            .arg(&self.home)
            .output()
            .expect("run stub_registry.py");
        assert!(
            output.status.success(),
            "stub_registry.py failed:\n{}",
            Run::new(&output).text()
        );
        self
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env("CARGO_HOME", &self.home)
            .env_remove("RUSTFLAGS");
        command
    }

    /// The metadata check on the tree, with `extra` arguments (`--require-all-members`).
    pub fn metadata_check(&self, extra: &[&str]) -> Run {
        self.prepare();
        let output = self
            .command("python3")
            .args(["-I", "-B"])
            .arg(crate_dir().join("metadata_check.py"))
            .arg("--root")
            .arg(&self.root)
            .args(extra)
            .output()
            .expect("run metadata_check.py");
        Run::new(&output)
    }

    /// The guard binary on the tree: the Rust rules, then the metadata check.
    pub fn guard_binary(&self, extra: &[&str]) -> Run {
        self.prepare();
        git_tree::init_and_add(&self.root);
        let metadata = self.root.join("dependency-metadata.json");
        let mut command = self.command(env!("CARGO_BIN_EXE_pigeon-guards"));
        if metadata.is_file() {
            command.arg("--dependency-metadata").arg(&metadata);
        }
        let output = command
            .arg("--manifest-path")
            .arg(self.root.join("Cargo.toml"))
            .args(extra)
            .output()
            .expect("run pigeon-guards");
        Run::new(&output)
    }
}
