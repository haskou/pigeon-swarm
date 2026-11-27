// SPDX-License-Identifier: AGPL-3.0-only
//! Shared helpers of the driver tests: copies of the fixture workspaces in a scratch folder, a
//! `cargo check` that runs the driver as `RUSTC_WORKSPACE_WRAPPER`, and the markers of the fixtures.
//!
//! Every run uses a fresh target folder and a fresh report folder, so cargo cannot skip a unit.
#![allow(dead_code, reason = "each test binary uses a part of these helpers")]

use pigeon_keylint_support::location;
use pigeon_keylint_support::report::{self, UnitReport};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Makes every [`Scratch`] folder of this process distinct: tests that run in threads of one process
/// (`cargo test`) and ask for the same name must not delete each other's copy.
static SCRATCH_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// The marker comment: a fixture line that ends with it must be reported by the lint.
pub const MARKER: &str = "//~ KEY";

/// The marker of the randomness fixture (`fixtures/random`): a line that ends with it must be reported
/// by rule V or clause (c) of the randomness rules, and no other line may be.
pub const RANDOM_MARKER: &str = "//~ RAND";

/// The marker of a line that exists only in the release profile (`cfg(not(debug_assertions))`): the
/// release run must report it, the dev run must not (PS-796 criterion 15). It starts with [`MARKER`].
pub const RELEASE_MARKER: &str = "//~ KEY-RELEASE";

/// The table of reviewed suppression sites the driver is given unless a test sets another one: the two
/// gated entries of the key adapter and no row (`fixtures/tables/keys-gate.txt`).
pub fn default_rows() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/tables/keys-gate.txt")
}

/// One error rustc printed.
#[derive(Debug, Clone)]
pub struct Diagnostic {
    /// Workspace-relative file of the primary span, `None` for an error without a location.
    pub file: Option<String>,
    /// Line of the primary span.
    pub line: usize,
    /// The message.
    pub message: String,
}

/// What a `cargo` run did.
pub struct Run {
    /// Cargo exited with success.
    pub success: bool,
    /// Every error, with location.
    pub errors: Vec<Diagnostic>,
    /// Everything cargo wrote to stderr, for failure messages.
    pub stderr: String,
    /// The unit reports the driver filed.
    pub reports: Vec<UnitReport>,
}

impl Run {
    /// The lines that more than one error points at. Only meaningful for a run of one compilation of
    /// each crate ([`cargo_check_libraries`]): with `--all-targets` the library is compiled twice and
    /// prints its errors twice.
    pub fn repeated_lines(&self) -> Vec<(String, usize)> {
        let mut counts: std::collections::BTreeMap<(String, usize), usize> =
            std::collections::BTreeMap::new();
        for error in &self.errors {
            if let Some(file) = &error.file {
                *counts.entry((file.clone(), error.line)).or_default() += 1;
            }
        }
        counts
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(place, _)| place)
            .collect()
    }

    /// The (file, line) pairs of the errors that have a location.
    pub fn error_lines(&self) -> BTreeSet<(String, usize)> {
        self.errors
            .iter()
            .filter_map(|error| error.file.clone().map(|file| (file, error.line)))
            .collect()
    }
}

/// A scratch copy of the whole fixture tree (the stubs sit beside the workspaces), removed on drop.
pub struct Scratch {
    root: PathBuf,
}

impl Scratch {
    /// Copies `tools/guards/keylint/fixtures` into a fresh folder.
    pub fn new(name: &str) -> Self {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
        let serial = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "keylint-test-{name}-{}-{serial}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        copy_tree(&source, &root);
        Self { root }
    }

    /// The copy of a fixture workspace.
    pub fn workspace(&self, fixture: &str) -> PathBuf {
        self.root.join(fixture)
    }

    /// A fresh empty folder inside the scratch root.
    pub fn folder(&self, name: &str) -> PathBuf {
        let path = self.root.join(format!("run-{name}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create folder");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create folder");
    for entry in fs::read_dir(from).expect("read folder") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            if entry.file_name() == "target" {
                continue;
            }
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy file");
        }
    }
}

/// How a run is set up. Defaults: all features, the driver as wrapper, both variables set.
pub struct Setup<'a> {
    /// The workspace to check.
    pub workspace: &'a Path,
    /// A folder for the unit reports; created by the caller.
    pub reports: &'a Path,
    /// A folder for cargo's target directory; fresh unless the caller shares it on purpose.
    pub target: &'a Path,
    /// `--all-features` when true.
    pub all_features: bool,
    /// Variables to set (`Some`) or remove (`None`) after the defaults.
    pub environment: Vec<(&'static str, Option<String>)>,
}

/// Runs `cargo check --workspace --all-targets` with the driver as the workspace wrapper.
pub fn cargo_check(setup: &Setup<'_>) -> Run {
    check(setup, true, false)
}

/// Runs `cargo check --workspace --all-targets --release` (debug assertions off) with the driver as the
/// workspace wrapper.
pub fn cargo_check_release(setup: &Setup<'_>) -> Run {
    check(setup, true, true)
}

/// Runs `cargo check --workspace` (the libraries only, each compiled once) with the driver as the
/// workspace wrapper.
pub fn cargo_check_libraries(setup: &Setup<'_>) -> Run {
    check(setup, false, false)
}

fn check(setup: &Setup<'_>, all_targets: bool, release: bool) -> Run {
    let mut arguments = vec!["check", "--workspace"];
    if all_targets {
        arguments.push("--all-targets");
    }
    if release {
        arguments.push("--release");
    }
    if setup.all_features {
        arguments.push("--all-features");
    }
    cargo_check_args(setup, &arguments)
}

/// Runs `cargo <arguments>` (a `check` command line, `--keep-going --offline --message-format=json` are
/// added) with the driver as the workspace wrapper: the way to run one row of the product build, for
/// example `["check", "-p", "mo-m", "--lib"]`. `setup.all_features` is ignored here.
pub fn cargo_check_args(setup: &Setup<'_>, arguments: &[&str]) -> Run {
    let mut command = Command::new(std::env::var("CARGO").expect("cargo sets CARGO for tests"));
    command
        .current_dir(setup.workspace)
        .args(arguments)
        .args(["--keep-going", "--offline", "--message-format=json"])
        .env(
            "RUSTC_WORKSPACE_WRAPPER",
            env!("CARGO_BIN_EXE_keylint-driver"),
        )
        .env("KEYLINT_ROOT", setup.workspace)
        .env("KEYLINT_REPORT_DIR", setup.reports)
        .env("KEYLINT_SUPPRESSION_ROWS", default_rows())
        .env("KEYLINT_MACRO_ORIGIN", "collect")
        .env("CARGO_TARGET_DIR", setup.target)
        .env_remove("RUSTC_WRAPPER");
    for (name, value) in &setup.environment {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    let output = command.output().expect("start cargo");
    Run {
        success: output.status.success(),
        errors: parse_errors(&String::from_utf8_lossy(&output.stdout), setup.workspace),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        reports: report::read_all(setup.reports).unwrap_or_default(),
    }
}

/// What plain stable `cargo clippy -- -D warnings` said about a workspace: the run an attacker's code
/// has to pass. No driver, no wrapper, the stable toolchain of the repository's `rust-toolchain.toml`.
pub struct Clippy {
    /// Clippy exited with success.
    pub success: bool,
    /// Standard error, for failure messages.
    pub stderr: String,
}

/// Runs stable clippy on `workspace` with its own target folder `target`.
pub fn stable_clippy(workspace: &Path, target: &Path) -> Clippy {
    let channel = stable_channel();
    let output = Command::new("cargo")
        .current_dir(workspace)
        .args(["clippy", "--workspace", "--all-targets", "--offline"])
        .args(["--", "-D", "warnings"])
        .env("RUSTUP_TOOLCHAIN", channel)
        .env("CARGO_TARGET_DIR", target)
        .env_remove("CARGO")
        .env_remove("RUSTC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTDOC")
        .output()
        .expect("start cargo clippy");
    Clippy {
        success: output.status.success(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The stable channel of the repository (`rust-toolchain.toml`, `channel = "..."`).
fn stable_channel() -> String {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../rust-toolchain.toml");
    let text = fs::read_to_string(&file).expect("read rust-toolchain.toml");
    text.lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("channel")
                .and_then(|rest| rest.split('"').nth(1))
        })
        .expect("a channel line in rust-toolchain.toml")
        .to_owned()
}

fn parse_errors(stdout: &str, workspace: &Path) -> Vec<Diagnostic> {
    let mut errors = Vec::new();
    for line in stdout.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value["reason"] != "compiler-message" || value["message"]["level"] != "error" {
            continue;
        }
        let message = value["message"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let primary = value["message"]["spans"]
            .as_array()
            .and_then(|spans| spans.iter().find(|span| span["is_primary"] == true));
        let (file, line_number) = primary.map_or((None, 0), |span| {
            let name = span["file_name"].as_str().unwrap_or_default();
            let absolute = location::normalize(Path::new(name), workspace);
            let relative = absolute.strip_prefix(workspace).map_or_else(
                |_| name.to_owned(),
                |path| path.to_string_lossy().into_owned(),
            );
            (
                Some(relative),
                usize::try_from(span["line_start"].as_u64().unwrap_or(0)).unwrap_or(0),
            )
        });
        errors.push(Diagnostic {
            file,
            line: line_number,
            message,
        });
    }
    errors
}

/// Every (file, line) of the fixture sources that carries the marker, without the doc-comment lines
/// (those are doctests, which rustdoc reports at a shifted line). Lines marked [`RELEASE_MARKER`] are
/// left out: the dev profile does not compile them.
pub fn marked_lines(workspace: &Path) -> BTreeSet<(String, usize)> {
    marked_lines_in(workspace, false)
}

/// Like [`marked_lines`], and with the lines marked [`RELEASE_MARKER`] when `release` is set.
pub fn marked_lines_in(workspace: &Path, release: bool) -> BTreeSet<(String, usize)> {
    marked_lines_with(workspace, MARKER, release)
}

/// Like [`marked_lines_in`] for another marker, for example [`RANDOM_MARKER`].
pub fn marked_lines_with(
    workspace: &Path,
    marker: &str,
    release: bool,
) -> BTreeSet<(String, usize)> {
    let mut lines = BTreeSet::new();
    collect_markers(workspace, workspace, (marker, release), &mut lines);
    lines
}

/// True when a source line asks to be reported in this profile.
fn is_marked(line: &str, marker: &str, release: bool) -> bool {
    if marker == MARKER && line.contains(RELEASE_MARKER) {
        release
    } else {
        line.contains(marker)
    }
}

fn collect_markers(
    workspace: &Path,
    folder: &Path,
    (marker, release): (&str, bool),
    lines: &mut BTreeSet<(String, usize)>,
) {
    for entry in fs::read_dir(folder).expect("read folder") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            collect_markers(workspace, &path, (marker, release), lines);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = fs::read_to_string(&path).expect("read source");
            for (index, line) in text.lines().enumerate() {
                if is_marked(line, marker, release)
                    && !line.trim_start().starts_with("///")
                    && !line.trim_start().starts_with("//!")
                {
                    let relative = path
                        .strip_prefix(workspace)
                        .expect("inside the workspace")
                        .to_string_lossy()
                        .into_owned();
                    lines.insert((relative, index + 1));
                }
            }
        }
    }
}

/// `cargo metadata --no-deps` of a workspace, for the coverage check.
pub fn metadata(workspace: &Path, all_features: bool) -> String {
    let mut command = Command::new(std::env::var("CARGO").expect("cargo sets CARGO for tests"));
    command.current_dir(workspace).args([
        "metadata",
        "--no-deps",
        "--offline",
        "--format-version",
        "1",
    ]);
    if all_features {
        command.arg("--all-features");
    }
    let output = command.output().expect("start cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("metadata is UTF-8")
}

/// What `cargo test --doc` did.
pub struct DocRun {
    /// Cargo exited with success.
    pub success: bool,
    /// Standard output and error together: the log the doctest check reads.
    pub log: String,
    /// The unit reports the driver filed.
    pub reports: Vec<UnitReport>,
}

/// Runs the doctests of a workspace with the driver as rustdoc's `--test-builder`.
pub fn cargo_doctests(setup: &Setup<'_>) -> DocRun {
    // One stream, in order: the doctest check reads the `Doc-tests` headers that cargo prints on stderr
    // between the `running N tests` lines of stdout.
    let mut command = Command::new("sh");
    command
        .current_dir(setup.workspace)
        .args(["-c", "exec \"$0\" \"$@\" 2>&1"])
        .arg(std::env::var("CARGO").expect("cargo sets CARGO for tests"))
        .args(["test", "--doc", "--workspace", "--offline"])
        .env(
            "RUSTDOCFLAGS",
            format!(
                "-Zunstable-options --test-builder {}",
                env!("CARGO_BIN_EXE_keylint-driver")
            ),
        )
        .env("KEYLINT_ROOT", setup.workspace)
        .env("KEYLINT_REPORT_DIR", setup.reports)
        .env("KEYLINT_SUPPRESSION_ROWS", default_rows())
        .env("KEYLINT_MACRO_ORIGIN", "collect")
        .env("CARGO_TARGET_DIR", setup.target)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER");
    for (name, value) in &setup.environment {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    let output = command.output().expect("start cargo test --doc");
    let log = String::from_utf8_lossy(&output.stdout).into_owned();
    DocRun {
        success: output.status.success(),
        log,
        reports: report::read_all(setup.reports).unwrap_or_default(),
    }
}
