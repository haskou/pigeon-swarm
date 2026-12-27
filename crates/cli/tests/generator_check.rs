// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-cli` runs the ADR 0013 section 3.7 start-up health check of the
//! random generator, right after core dumps are disabled and before anything
//! else.
//!
//! The binary under test is the real `pigeon-cli`; there is no seam in it. A
//! bad generator is planted from outside: `planted_generator.rs` is compiled
//! with plain `rustc` into a shared object that shadows `getrandom`, and the
//! object is loaded into the child with `LD_PRELOAD` (the variable is set on the
//! child only). A refused generator ends the process in `pigeon-crypto`
//! (ADR 0013 section 3.6): `SIGABRT` (shell status 134) and exactly one line on
//! standard error, with no prefix of the CLI. The check precedes the parser, so
//! every command line, also `--help`, stops at it.
//!
//! The cryptographic self-test (ADR 0001 section 2.15) is the last guard before
//! the parser and is proved the same way, with a planted fault that makes its
//! Argon2id check fail.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::log_forms::{self, Watched};
use pigeon_test_support::argon2_fault;
use std::{
    fs,
    io::Write as _,
    os::unix::process::ExitStatusExt as _,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

use tempfile::TempDir;

/// The one line `pigeon-crypto` writes before it aborts (ADR 0013 section 3.6).
const FIXED_LINE: &str = "the operating-system random generator failed\n";
/// The signal of `std::process::abort` on Linux (shell status 128 + 6 = 134).
const SIGABRT: i32 = 6;
const NODE_ADDRESS: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
/// A value that must never appear in the output.
const KEY_LOG_PATH: &str = "/tmp/pigeon-cli-generator-check-keys.log";

/// The planted generator, built into a directory that lives as long as this.
struct Plant {
    directory: TempDir,
    library: PathBuf,
}

/// The planting needs `LD_PRELOAD` and the glibc `getrandom`: Linux only, as the
/// `/proc` check of `process_guards.rs` is. Run these tests through `./dev`.
fn runs_here() -> bool {
    if std::env::consts::OS == "linux" {
        return true;
    }
    eprintln!("note: the planted generator needs Linux; run this test through ./dev");
    false
}

/// Compiles `planted_generator.rs`. A missing or failing `rustc` is a test
/// failure, never a skip.
fn build_plant() -> Plant {
    let directory = tempfile::tempdir().unwrap();
    let library = argon2_fault::compile_plant(
        "planted_generator",
        include_str!("generator_check/planted_generator.rs"),
        directory.path(),
    );
    Plant { directory, library }
}

/// The real binary with the plant in `mode` preloaded into it only.
fn cli(plant: &Plant, mode: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"));
    command
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .env("LD_PRELOAD", &plant.library)
        .env("PIGEON_PLANT_MODE", mode);
    command
}

/// Runs `command` to the end with every stream piped, and feeds `stdin`.
fn run(mut command: Command, stdin: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    // The child may be gone before it reads: a broken pipe is not a failure.
    let _ = child.stdin.take().unwrap().write_all(stdin);
    child.wait_with_output().unwrap()
}

/// The shape of a refused generator: aborted by `SIGABRT`, the fixed line and
/// nothing else on standard error, nothing on standard output.
fn assert_refused_by_the_generator_check(output: &Output, case: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.signal(), Some(SIGABRT), "{case}: {stderr}");
    assert_eq!(stderr, FIXED_LINE, "{case}");
    assert!(
        output.stdout.is_empty(),
        "{case}: nothing on standard output"
    );
}

#[test]
fn a_zero_filling_generator_stops_the_cli_before_the_parser() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    // The arguments are invalid on purpose: a parser that ran first would
    // answer with its usage text instead of the abort.
    let mut command = cli(&plant, "zero");
    command.arg("no-such-command");

    assert_refused_by_the_generator_check(&run(command, b""), "zero");
}

#[test]
fn a_constant_generator_stops_the_cli_with_the_fixed_line() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    let mut command = cli(&plant, "constant");
    command.arg("no-such-command");

    assert_refused_by_the_generator_check(&run(command, b""), "constant");
}

#[test]
fn a_failing_generator_stops_the_cli_with_the_fixed_line() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    let mut command = cli(&plant, "failing");
    command.arg("no-such-command");

    assert_refused_by_the_generator_check(&run(command, b""), "failing");
}

#[test]
fn the_generator_check_runs_before_the_key_log_guard() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    let mut command = cli(&plant, "zero");
    command.env("SSLKEYLOGFILE", KEY_LOG_PATH).arg("--help");

    let output = run(command, b"");

    assert_refused_by_the_generator_check(&output, "zero with a key log");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("SSLKEYLOGFILE"), "{stderr}");
    log_forms::assert_no_leaks(
        &stderr,
        &[Watched::text("the SSLKEYLOGFILE value", KEY_LOG_PATH)],
    );
}

#[test]
fn the_generator_check_runs_after_core_dumps_are_disabled() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    let record = plant.directory.path().join("dumpable");
    let mut command = cli(&plant, "zero");
    command
        .env("PIGEON_PLANT_DUMPABLE_OUT", &record)
        .arg("--help");

    let output = run(command, b"");

    assert_refused_by_the_generator_check(&output, "zero with a dumpable record");
    // The plant records `PR_GET_DUMPABLE` at the first call it receives, of any
    // length and from any code: 0 means hardening came first and nothing drew
    // before it.
    let recorded = fs::read_to_string(&record)
        .expect("the plant was never called: it is not loaded, or nothing drew");
    assert_eq!(recorded, "0");
}

#[test]
fn every_command_and_help_stop_at_the_generator_check() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    for argument in [
        "create-identity",
        "recover",
        "send",
        "receive",
        "answer-change",
        "--help",
        "--version",
    ] {
        let mut command = cli(&plant, "zero");
        command.arg(argument);

        assert_refused_by_the_generator_check(&run(command, b""), argument);
    }
}

#[test]
fn a_refused_generator_shows_no_seed_and_makes_no_profile() {
    if !runs_here() {
        return;
    }
    let plant = build_plant();
    let workspace = tempfile::tempdir().unwrap();
    let mut command = cli(&plant, "zero");
    command
        .args(["create-identity", "--profile"])
        .arg(workspace.path().join("profile.db"))
        .args(["--node", NODE_ADDRESS, "--network", "7075626c6963"])
        .arg("--allow-non-terminal-seed-output");

    let output = run(command, b"a password\n");

    assert_refused_by_the_generator_check(&output, "create-identity");
    assert_eq!(
        fs::read_dir(workspace.path()).unwrap().count(),
        0,
        "no profile, no root key file"
    );
}

#[test]
fn a_generator_with_distinct_output_reaches_the_parser() {
    if !runs_here() {
        return;
    }
    // Control of the cases above: the plant alone stops nothing, so those
    // cases fail because of the bytes it draws and not because it is loaded.
    let plant = build_plant();
    let mut command = cli(&plant, "counter");
    command.arg("no-such-command");

    let output = run(command, b"");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.signal(), None, "{stderr}");
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("Usage"), "{stderr}");
    assert!(!stderr.contains(FIXED_LINE.trim_end()), "{stderr}");
}

/// `create-identity` on `workspace` with a flag that does not exist, and with
/// the Argon2id fault planted in the folder `fault` when it is given.
fn create_identity(workspace: &TempDir, fault: Option<&TempDir>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"));
    command
        .env_remove("SSLKEYLOGFILE")
        .env_remove("LD_PRELOAD")
        .env("NO_COLOR", "1")
        .args(["create-identity", "--profile"])
        .arg(workspace.path().join("profile.db"))
        .args(["--node", NODE_ADDRESS, "--network", "7075626c6963"])
        .arg("--no-such-flag");
    if let Some(fault) = fault {
        let library = argon2_fault::build(fault.path()).expect("the caller checked the system");
        command.env("LD_PRELOAD", library);
    }
    command
}

#[test]
fn a_failed_self_test_stops_the_cli_before_the_parser_and_makes_no_profile() {
    if !runs_here() {
        return;
    }
    let (workspace, fault) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());

    let output = run(create_identity(&workspace, Some(&fault)), b"");

    // The flag is invalid on purpose: a parser that ran first would answer
    // with its usage text and exit code 2.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(stderr, "pigeon-cli: the cryptographic self-test failed\n");
    assert!(output.stdout.is_empty(), "nothing on standard output");
    assert_eq!(fs::read_dir(workspace.path()).unwrap().count(), 0);
}

#[test]
fn without_the_fault_the_same_command_reaches_the_parser() {
    if !runs_here() {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();

    let output = run(create_identity(&workspace, None), b"");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--no-such-flag"), "{stderr}");
}
