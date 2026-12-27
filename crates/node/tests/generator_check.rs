// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-node` runs the ADR 0013 section 3.7 start-up health check of
//! the random generator, right after core dumps are disabled and before the
//! key-log guard, the command line, the data directory, the store, the
//! identity draw (row 18, drawn inside `libp2p`) and the listen.
//!
//! The binary under test is the real `pigeon-node`; there is no seam in it. A bad
//! generator is planted from outside, as `crates/cli/tests/generator_check.rs`
//! does it: `planted_generator.rs` (a copy of the CLI's plant, same modes and
//! variables) is compiled with plain `rustc` into a shared object
//! that shadows `getrandom`, and the object is loaded into the child with
//! `LD_PRELOAD` (set on the child only). A refused generator ends the process in
//! `pigeon-crypto` (ADR 0013 section 3.6): `SIGABRT` (shell status 134) and
//! exactly one line on standard error, with no prefix of the node, no `LISTEN`
//! line on standard output, and nothing written to disk.
//!
//! The cryptographic self-test (ADR 0001 section 2.15) is the last guard before
//! the command line and is proved the same way, with a planted fault that makes
//! its Argon2id check fail: one line on standard error and exit code 1.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::log_forms::{self, Watched};
use std::{
    fs,
    io::Write as _,
    os::unix::process::ExitStatusExt as _,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use tempfile::TempDir;

/// The one line `pigeon-crypto` writes before it aborts (ADR 0013 section 3.6).
const FIXED_LINE: &str = "the operating-system random generator failed\n";
/// The signal of `std::process::abort` on Linux (shell status 128 + 6 = 134).
const SIGABRT: i32 = 6;
/// The plant, built into the binary of this test. A copy of the plant of
/// `crates/cli/tests/generator_check/`: the `source-scope` guard refuses an
/// `include_str!` outside the crate directory.
const PLANTED_GENERATOR: &str = include_str!("generator_check/planted_generator.rs");

/// The planted Argon2id fault. A copy of the source in
/// `crates/test-support/src/argon2_fault.rs`: this crate has no edge to that one.
const PLANTED_ARGON2_FAULT: &str = r#"//! Refuses the one allocation of the Argon2id check of the start-up self-test:
//! 1 MiB aligned to 64 bytes. Every other request goes to `memalign`.
use std::ffi::{c_int, c_void};

const ENOMEM: c_int = 12;

unsafe extern "C" {
    fn memalign(alignment: usize, size: usize) -> *mut c_void;
}

/// Replaces `posix_memalign`, which the Rust allocator calls for an alignment
/// above 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn posix_memalign(
    out: *mut *mut c_void,
    alignment: usize,
    size: usize,
) -> c_int {
    if (alignment, size) == (64, 1_048_576) {
        return ENOMEM;
    }
    let block = unsafe { memalign(alignment, size) };
    if block.is_null() {
        return ENOMEM;
    }
    unsafe { out.write(block) };
    0
}
"#;

/// A planted library, built into a directory that lives as long as this.
struct Plant {
    directory: TempDir,
    library: PathBuf,
}

/// The planting needs `LD_PRELOAD` and the glibc `getrandom`: Linux only. Run
/// these tests through `./dev`.
fn runs_here() -> bool {
    if std::env::consts::OS == "linux" {
        return true;
    }
    eprintln!("note: the planted generator needs Linux; run this test through ./dev");
    false
}

/// The planted generator.
fn build_plant() -> Plant {
    build(PLANTED_GENERATOR)
}

/// Compiles `source`, reading it from standard input of `rustc`, so the test
/// writes no source file. A missing or failing `rustc` is a test failure, never
/// a skip.
fn build(source: &str) -> Plant {
    let directory = tempfile::tempdir().unwrap();
    let library = directory.path().join("libplanted.so");
    let mut rustc = Command::new("rustc")
        .args(["--edition", "2024", "--crate-type", "cdylib"])
        .args(["--crate-name", "planted", "-C", "panic=abort"])
        .arg("-o")
        .arg(&library)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start rustc");
    rustc
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    let output = rustc.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "the plant did not build: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Plant { directory, library }
}

/// The real binary on `data_dir` with the plant in `mode` preloaded into it only.
fn node(plant: &Plant, mode: &str, data_dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-node"));
    command
        .args(["--listen", "/ip4/127.0.0.1/tcp/0", "--data-dir"])
        .arg(data_dir)
        .env_remove("SSLKEYLOGFILE")
        .env_remove("PIGEON_DATA_DIR")
        .env("NO_COLOR", "1")
        .env("LD_PRELOAD", &plant.library)
        .env("PIGEON_PLANT_MODE", mode);
    command
}

/// Runs `command` to the end with every stream piped. A node that is still
/// running would hang the test, so a refusal that is missing shows as a timeout
/// of the test run: the nodes of these tests all end by themselves.
fn run(mut command: Command) -> Output {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("cannot start pigeon-node")
}

/// The shape of a refused generator: aborted by `SIGABRT`, the fixed line and
/// nothing else on standard error, nothing on standard output (so no `LISTEN`).
fn assert_refused_by_the_generator_check(output: &Output, case: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.signal(), Some(SIGABRT), "{case}: {stderr}");
    assert_eq!(stderr, FIXED_LINE, "{case}");
    assert!(
        output.stdout.is_empty(),
        "{case}: no LISTEN line, nothing on standard output"
    );
}

/// A workspace with a data directory name that must stay unused.
fn workspace() -> (TempDir, PathBuf) {
    let workspace = tempfile::tempdir().unwrap();
    let data_dir = workspace.path().join("data");
    (workspace, data_dir)
}

/// Neither the data directory nor any file (status file, store) exists.
fn assert_nothing_written(workspace: &TempDir, data_dir: &Path, case: &str) {
    assert!(!data_dir.exists(), "{case}: the data directory was made");
    assert_eq!(
        fs::read_dir(workspace.path()).unwrap().count(),
        0,
        "{case}: the workspace is not empty"
    );
}

#[test]
fn a_zero_filling_generator_stops_the_node_before_the_command_line() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    let (workspace, data_dir) = workspace();
    // The flag is invalid on purpose: a parser that ran first would answer with
    // its usage text (exit status 2) instead of the abort.
    let mut command = node(&plant, "zero", &data_dir);
    command.arg("--no-such-flag");

    assert_refused_by_the_generator_check(&run(command), "zero");
    assert_nothing_written(&workspace, &data_dir, "zero");
}

#[test]
fn a_constant_generator_stops_the_node_with_the_fixed_line() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    let (workspace, data_dir) = workspace();
    let command = node(&plant, "constant", &data_dir);

    assert_refused_by_the_generator_check(&run(command), "constant");
    assert_nothing_written(&workspace, &data_dir, "constant");
}

#[test]
fn a_failing_generator_stops_the_node_with_the_fixed_line() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    let (workspace, data_dir) = workspace();
    let command = node(&plant, "failing", &data_dir);

    assert_refused_by_the_generator_check(&run(command), "failing");
    assert_nothing_written(&workspace, &data_dir, "failing");
}

#[test]
fn the_generator_check_runs_before_the_key_log_guard() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    let (workspace, data_dir) = workspace();
    // Inside the workspace, so that the last assertion covers the key log too.
    let key_log = workspace.path().join("keys.log");
    let mut command = node(&plant, "zero", &data_dir);
    command.env("SSLKEYLOGFILE", &key_log);

    let output = run(command);

    assert_refused_by_the_generator_check(&output, "zero with a key log");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("SSLKEYLOGFILE"), "{stderr}");
    log_forms::assert_no_leaks(
        &stderr,
        &[Watched::text(
            "the SSLKEYLOGFILE value",
            key_log.to_str().unwrap(),
        )],
    );
    assert_nothing_written(&workspace, &data_dir, "zero with a key log");
}

#[test]
fn the_generator_check_runs_after_core_dumps_are_disabled() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    let (workspace, data_dir) = workspace();
    let record = plant.directory.path().join("dumpable");
    let mut command = node(&plant, "zero", &data_dir);
    command.env("PIGEON_PLANT_DUMPABLE_OUT", &record);

    let output = run(command);

    assert_refused_by_the_generator_check(&output, "zero with a dumpable record");
    // The plant records `PR_GET_DUMPABLE` at the first call it receives, of any
    // length and from any code: 0 means hardening came first and nothing drew
    // before it.
    let recorded = fs::read_to_string(&record)
        .expect("the plant was never called: it is not loaded, or nothing drew");
    assert_eq!(recorded, "0");
    assert_nothing_written(&workspace, &data_dir, "zero with a dumpable record");
}

#[test]
fn the_health_command_stops_at_the_generator_check() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    let (workspace, data_dir) = workspace();
    let mut command = node(&plant, "zero", &data_dir);
    command.arg("health");

    assert_refused_by_the_generator_check(&run(command), "health");
    assert_nothing_written(&workspace, &data_dir, "health");
}

#[test]
fn a_generator_with_distinct_output_reaches_the_command_line() {
    if !runs_here() {
        return;
    }
    // Control of the cases above: the plant alone stops nothing, so those
    // cases fail because of the bytes it draws and not because it is loaded.
    let plant = build_plant();
    let (workspace, data_dir) = workspace();
    let mut command = node(&plant, "counter", &data_dir);
    command.arg("--no-such-flag");

    let output = run(command);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.signal(), None, "{stderr}");
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("Usage"), "{stderr}");
    assert!(!stderr.contains(FIXED_LINE.trim_end()), "{stderr}");
    assert_nothing_written(&workspace, &data_dir, "counter");
}

#[test]
fn a_failed_self_test_stops_the_node_and_its_health_command_and_writes_nothing() {
    if !runs_here() {
        return;
    }
    let plant = build(PLANTED_ARGON2_FAULT);
    // The flag is invalid on purpose, as above; `health` is a valid command.
    for argument in ["--no-such-flag", "health"] {
        let (workspace, data_dir) = workspace();
        let mut command = node(&plant, "", &data_dir);
        command.arg(argument);

        let output = run(command);

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{argument}: {stderr}");
        assert_eq!(
            stderr, "pigeon-node: the cryptographic self-test failed\n",
            "{argument}"
        );
        assert!(output.stdout.is_empty(), "{argument}: no LISTEN line");
        assert_nothing_written(&workspace, &data_dir, argument);
    }
}

#[test]
fn without_the_fault_the_same_command_reaches_the_command_line() {
    if !runs_here() {
        return;
    }
    let plant = build(PLANTED_ARGON2_FAULT);
    let (workspace, data_dir) = workspace();
    let mut command = node(&plant, "", &data_dir);
    command.env_remove("LD_PRELOAD").arg("--no-such-flag");

    let output = run(command);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--no-such-flag"), "{stderr}");
    assert_nothing_written(&workspace, &data_dir, "no fault");
}
