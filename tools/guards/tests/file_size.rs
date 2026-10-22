// SPDX-License-Identifier: AGPL-3.0-only
//! The file-size rule (PS-111): a non-test Rust file over 400 lines fails the
//! guard. The count comes from `tools/refactor/loc.py` (PS-138), so these
//! tests build small workspaces in a scratch directory and run the real
//! script and the real binary on them. Negative control: a 401-line file
//! must fail; positive controls: 400 lines pass, and 1000 lines inside
//! `#[cfg(test)]` pass.

use pigeon_guards::filesize::{self, MAX_NON_TEST_LINES};
use pigeon_guards::{Report, Rule};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn loc_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../refactor/loc.py")
}

fn pass_fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/pass")
}

/// A scratch directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("td-ps111-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create scratch directory");
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `count` non-blank lines.
fn lines(count: usize) -> String {
    use std::fmt::Write as _;
    let mut text = String::new();
    for i in 0..count {
        writeln!(text, "pub const C{i}: u32 = {i};").expect("write to a String");
    }
    text
}

/// A tree with `crates/` and `apps/`, one Rust file each, the first holding
/// `body`.
fn tree(scratch: &Scratch, body: &str) -> PathBuf {
    let root = scratch.0.join("tree");
    for (directory, content) in [("crates/x/src", body), ("apps/y/src", "fn main() {}\n")] {
        fs::create_dir_all(root.join(directory)).expect("create directory");
        let file = if directory.starts_with("apps") {
            "main.rs"
        } else {
            "lib.rs"
        };
        fs::write(root.join(directory).join(file), content).expect("write file");
    }
    root
}

fn check(root: &Path) -> Report {
    let mut report = Report::default();
    filesize::check(&loc_script(), root, &mut report).expect("line counter runs");
    report
}

#[test]
fn a_file_of_exactly_the_limit_passes() {
    let scratch = Scratch::new("at-limit");
    let report = check(&tree(&scratch, &lines(MAX_NON_TEST_LINES)));
    assert!(report.violations.is_empty(), "{:?}", report.violations);
}

#[test]
fn a_file_one_line_over_the_limit_fails() {
    let scratch = Scratch::new("over-limit");
    let report = check(&tree(&scratch, &lines(MAX_NON_TEST_LINES + 1)));
    assert_eq!(report.violations.len(), 1, "{:?}", report.violations);
    assert_eq!(report.violations[0].rule, Rule::FileSize);
    assert_eq!(report.violations[0].crate_name, "crates/x/src/lib.rs");
}

#[test]
fn test_code_does_not_count_towards_the_limit() {
    let scratch = Scratch::new("test-code");
    let body = format!("#[cfg(test)]\nmod tests {{\n{}}}\n", lines(1000));
    let report = check(&tree(&scratch, &body));
    assert!(report.violations.is_empty(), "{:?}", report.violations);
}

#[test]
fn a_missing_script_is_an_error_not_a_pass() {
    let scratch = Scratch::new("no-script");
    let root = tree(&scratch, &lines(3));
    let mut report = Report::default();
    let result = filesize::check(&scratch.0.join("absent.py"), &root, &mut report);
    assert!(result.is_err(), "a counter that did not run must not pass");
}

#[test]
fn a_root_without_rust_files_is_an_error_not_a_pass() {
    let scratch = Scratch::new("empty");
    fs::create_dir_all(scratch.0.join("crates")).expect("create crates");
    fs::create_dir_all(scratch.0.join("apps")).expect("create apps");
    let mut report = Report::default();
    assert!(filesize::check(&loc_script(), &scratch.0, &mut report).is_err());
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create directory");
    for entry in fs::read_dir(from).expect("read directory") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}

fn run_binary(workspace: &Path) -> (Option<i32>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-guards"))
        .arg("--manifest-path")
        .arg(workspace.join("Cargo.toml"))
        .arg("--loc-script")
        .arg(loc_script())
        .output()
        .expect("run pigeon-guards");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn the_binary_fails_on_an_oversized_file_and_passes_without_it() {
    let scratch = Scratch::new("binary");
    let workspace = scratch.0.join("ws");
    copy_tree(&pass_fixture(), &workspace);
    let (code, stderr) = run_binary(&workspace);
    assert_eq!(code, Some(0), "positive control failed:\n{stderr}");

    let lib = workspace.join("crates/store/src/lib.rs");
    let mut source = fs::read_to_string(&lib).expect("read lib.rs");
    source.push_str(&lines(MAX_NON_TEST_LINES + 1));
    fs::write(&lib, source).expect("write lib.rs");
    let (code, stderr) = run_binary(&workspace);
    assert_eq!(code, Some(1), "negative control passed:\n{stderr}");
    assert!(
        stderr.contains("guards: [file-size] crates/store/src/lib.rs: "),
        "{stderr}"
    );
}

#[test]
fn the_real_workspace_is_within_the_limit() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let report = check(&root);
    assert!(report.violations.is_empty(), "{:?}", report.violations);
}
