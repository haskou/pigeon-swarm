// SPDX-License-Identifier: AGPL-3.0-only
//! The process guards of the client: `secure_start` disables core dumps,
//! checks the random generator and refuses a key log, and the binary calls it
//! first, before anything else can run. The generator check is proved on the
//! real binary: `pigeon_platform::denying` runs the test's closure on a thread
//! under a seccomp filter that answers `EIO` to every `getrandom`, and the
//! child that closure starts inherits it. A refused generator ends the process
//! in `pigeon-crypto` (ADR 0013 section 3.6): `SIGABRT` and exactly one line on
//! standard error, with no prefix of the client. Where the platform cannot
//! build the filter (not Linux, or an architecture `seccompiler` does not
//! know) that test says so and returns.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    os::unix::process::ExitStatusExt as _,
    process::{Command, Output},
};

use pigeon_client::secure_start;
use pigeon_platform::{
    HardenError, Hardening, StartupError, denying::run_with_generator_failing,
    error_chain::chain_text,
};

const FIXED_LINE: &str = "the operating-system random generator failed\n";
/// The signal of `std::process::abort` on Linux (shell status 128 + 6 = 134).
const SIGABRT: i32 = 6;
/// A value that must never appear in the output.
const KEY_LOG_PATH: &str = "/nonexistent/pigeon-client-generator-check-keys.log";

/// The `Max core file size` soft and hard values from `/proc/self/limits`.
fn own_core_limits() -> (String, String) {
    let limits = pigeon_test_support::files::read_to_string("/proc/self/limits").unwrap();
    let line = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .unwrap_or_else(|| panic!("no core limit in {limits}"));
    let mut values = line["Max core file size".len()..].split_whitespace();
    (
        values.next().unwrap().to_owned(),
        values.next().unwrap().to_owned(),
    )
}

#[test]
fn secure_process_disables_core_dumps() {
    if std::env::consts::OS != "linux" {
        eprintln!("note: /proc checks need Linux; run this test through ./dev");
        return;
    }
    let before = own_core_limits();
    if before.1 == "0" {
        eprintln!("note: hard RLIMIT_CORE is already 0 here; limit control skipped");
    }
    let hardening = secure_start().expect("start-up guards must pass without a key log");
    assert_eq!(hardening, Hardening::CoreDumpsDisabled);
    assert_eq!(own_core_limits(), ("0".to_owned(), "0".to_owned()));
}

#[test]
fn the_binary_runs_the_guards_first() {
    // With the variable set the binary stops with the guard's message: the
    // guard is reached before anything else in `main`.
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-client"))
        .env(
            "SSLKEYLOGFILE",
            "/tmp/pigeon-client-process-guards-keys.log",
        )
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("refusing to start"), "{stderr}");
}

#[test]
fn a_key_log_refusal_is_a_typed_error() {
    // The error type carries the platform error and no value.
    let err = StartupError::from(pigeon_platform::KeyLogEnvSet);
    assert!(err.to_string().contains("SSLKEYLOGFILE"));
}

#[test]
fn a_refused_core_limit_prints_its_cause_once() {
    let err = StartupError::from(HardenError::SystemCall {
        step: "setrlimit(RLIMIT_CORE)",
        source: std::io::Error::other("refused by the test"),
    });
    assert_eq!(
        chain_text(&err),
        "cannot disable core dumps: setrlimit(RLIMIT_CORE): refused by the test"
    );
}

/// `pigeon-client` with a key log set on the child only, started from the
/// calling thread.
fn run() -> Output {
    Command::new(env!("CARGO_BIN_EXE_pigeon-client"))
        .env("SSLKEYLOGFILE", KEY_LOG_PATH)
        .output()
        .expect("cannot start pigeon-client")
}

#[test]
fn the_generator_check_runs_before_the_key_log_guard() {
    let output = match run_with_generator_failing(run) {
        Ok(output) => output,
        Err(reason) => {
            eprintln!("note: no generator failure here ({reason}); run this test through ./dev");
            return;
        }
    };

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.signal(), Some(SIGABRT), "{stderr}");
    assert_eq!(stderr, FIXED_LINE);
    assert!(output.stdout.is_empty(), "nothing on standard output");
    assert!(!stderr.contains("SSLKEYLOGFILE"), "{stderr}");
    assert!(!stderr.contains(KEY_LOG_PATH), "{stderr}");
}

#[test]
fn without_the_filter_the_same_start_stops_at_the_key_log_guard() {
    if std::env::consts::OS != "linux" {
        eprintln!("note: the binary runs on Linux only; run this test through ./dev");
        return;
    }
    // Negative control: same binary and environment; only the filter is left
    // out, so the abort above comes from the failing generator.
    let output = run();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.signal(), None, "{stderr}");
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("refusing to start"), "{stderr}");
}

/// The binary and its profile folder: a folder the platform refuses ends the
/// process with one line on stderr, before any window, and the folder it was
/// pointed at is not touched. One refusal proves the wiring; the cases are the
/// platform's (`data_dir` tests).
///
/// No test here starts the binary on a good folder: that opens the window and
/// never returns.
mod profile_dir {
    use std::path::Path;
    use std::process::Output;

    use pigeon_platform::data_dir::{private_tempdir, set_permission_bits};
    use pigeon_test_support::files;

    /// The value of `result`, or a failed test that says what could not be done.
    fn done<T, E: std::fmt::Display>(result: Result<T, E>, what: &str) -> T {
        result.unwrap_or_else(|error| panic!("{what}: {error}"))
    }

    /// Starts the binary on `folder` with no key-log variable.
    fn start(folder: &Path) -> Output {
        files::command(env!("CARGO_BIN_EXE_pigeon-client"))
            .arg("--profile-dir")
            .arg(folder)
            .env_remove("SSLKEYLOGFILE")
            .output()
            .unwrap_or_else(|error| panic!("cannot start pigeon-client: {error}"))
    }

    /// The one line on stderr of a start that must fail with nothing on stdout.
    fn refusal(folder: &Path) -> String {
        let output = start(folder);
        assert!(
            !output.status.success(),
            "{} must not start the client",
            folder.display()
        );
        assert!(output.stdout.is_empty(), "{output:?}");
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    /// A private parent, resolved, that the platform accepts as an ancestor.
    fn parent() -> (tempfile::TempDir, std::path::PathBuf) {
        let guard = done(private_tempdir(), "a private folder");
        let resolved = done(std::fs::canonicalize(guard.path()), "the resolved path");
        (guard, resolved)
    }

    #[test]
    fn a_link_in_place_of_the_folder_ends_the_start_and_the_link_target_is_not_touched() {
        let (_guard, parent) = parent();
        let real = parent.join("real");
        done(files::create_dir(&real), "the real folder");
        done(set_permission_bits(&real, 0o700), "its mode");
        let alias = parent.join("alias");
        let made = done(
            files::command("ln")
                .arg("-s")
                .arg(&real)
                .arg(&alias)
                .status(),
            "ln starts",
        );
        assert!(made.success());

        let line = refusal(&alias);

        assert!(
            line.starts_with("pigeon-client: the profile folder was refused: data directory "),
            "{line}"
        );
        assert!(line.contains("is a symbolic link"), "{line}");
        assert_eq!(done(files::read_dir(&real), "the listing").count(), 0);
    }
}
