// SPDX-License-Identifier: AGPL-3.0-only
//! PS-409, with the real binary: `create-identity` writes the seed only to a
//! terminal, unless `--allow-non-terminal-seed-output` is given. A refused run
//! stops at its very start, before the password is read; the run with the flag
//! reads a password line and shows a seed, then stops at the missing answer.
//! None of these needs a node, and none derives a key (checking a new profile
//! and making a seed run no Argon2id). A terminal on standard output cannot be
//! set up here without a pseudo-terminal; the decision itself is unit-tested in
//! `create::tests`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::test_files;

use std::{
    fs,
    io::Write as _,
    path::Path,
    process::{Command, Output, Stdio},
};

const PASSWORD: &str = "PS409-PASSWORD-MARKER correct horse";
const NODE_ADDRESS: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
/// A password file that does not exist: if the run reached the password, the
/// error would name this path instead of the flag.
const MISSING_PASSWORD_FILE: &str = "/nonexistent/ps409.password";
const FLAG: &str = "--allow-non-terminal-seed-output";

/// `create-identity` on `profile` with the password file that does not exist
/// and `stdout` as given, then the output that went to the other streams.
fn create_identity(profile: &Path, extra: &[&str], stdout: Stdio) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .args(["create-identity", "--profile"])
        .arg(profile)
        .args(["--password-file", MISSING_PASSWORD_FILE])
        .args(["--node", NODE_ADDRESS, "--network", "7075626c6963"])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    let mut pipe = child.stdin.take().unwrap();
    // A refused run may exit before it reads; a closed pipe is no failure here.
    let _ = pipe.write_all(format!("{PASSWORD}\n").as_bytes());
    drop(pipe);
    child.wait_with_output().unwrap()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_no_secret_in(output: &Output) {
    let all = format!(
        "{}{}",
        stderr_of(output),
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(!all.contains("PS409-PASSWORD-MARKER"), "{all}");
}

/// The files `create-identity` would leave for `profile`.
fn profile_files(directory: &Path) -> Vec<String> {
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

fn assert_refused_for_the_seed_destination(output: &Output, directory: &Path) {
    let stderr = stderr_of(output);
    assert!(!output.status.success());
    assert!(
        stderr.contains(FLAG),
        "the refusal names the flag: {stderr}"
    );
    assert!(
        !stderr.contains(MISSING_PASSWORD_FILE),
        "the run was refused before the password: {stderr}"
    );
    assert!(!stderr.contains("Your recovery seed"), "{stderr}");
    assert!(output.stdout.is_empty(), "no seed was written");
    assert!(
        profile_files(directory).is_empty(),
        "no profile was made: {:?}",
        profile_files(directory)
    );
    assert_no_secret_in(output);
}

#[test]
fn create_identity_refuses_a_piped_standard_output_without_the_flag() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");

    let output = create_identity(&profile, &[], Stdio::piped());

    assert_refused_for_the_seed_destination(&output, directory.path());
}

#[test]
fn create_identity_refuses_a_standard_output_that_is_a_file_without_the_flag() {
    let directory = tempfile::tempdir().unwrap();
    let results = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    let destination = results.path().join("stdout");

    let output = create_identity(
        &profile,
        &[],
        Stdio::from(test_files::create_file(&destination).unwrap()),
    );

    assert_refused_for_the_seed_destination(&output, directory.path());
    assert_eq!(fs::read(&destination).unwrap(), b"", "no seed in the file");
}

#[test]
fn the_flag_lets_the_run_go_on_to_its_password() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");

    let output = create_identity(&profile, &[FLAG], Stdio::piped());

    let stderr = stderr_of(&output);
    assert!(!output.status.success());
    assert!(
        stderr.contains(MISSING_PASSWORD_FILE),
        "with the flag the run reached the password file: {stderr}"
    );
    assert!(!stderr.contains(FLAG), "{stderr}");
    assert!(output.stdout.is_empty(), "no seed was written");
    assert_no_secret_in(&output);
}

/// The group numbers and groups of the seed grid, one pair per element.
fn seed_grid(stdout: &str) -> Vec<(String, String)> {
    let words: Vec<&str> = stdout.split_whitespace().collect();
    words
        .chunks(2)
        .map(|pair| (pair[0].to_owned(), pair[1].to_owned()))
        .collect()
}

/// `create-identity` on `profile` with the flag and a password line on standard
/// input, then the end of input: the run shows a seed and finds no answer.
fn create_identity_with_the_flag_and_no_answer(profile: &Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .args(["create-identity", "--profile"])
        .arg(profile)
        .args(["--node", NODE_ADDRESS, "--network", "7075626c6963", FLAG])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    // The password line, then the end of input: no answer to the question.
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(format!("{PASSWORD}\n").as_bytes()).unwrap();
    drop(pipe);
    child.wait_with_output().unwrap()
}

#[test]
fn with_the_flag_the_seed_leaves_the_binary_and_a_missing_answer_stops_the_run() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    let output = create_identity_with_the_flag_and_no_answer(&profile);

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = stderr_of(&output);
    let grid = seed_grid(&stdout);
    assert_eq!(grid.len(), 16, "sixteen numbered groups: {stdout:?}");
    for (index, (number, group)) in grid.iter().enumerate() {
        assert_eq!(*number, (index + 1).to_string());
        // Four characters, a dash, the check letter of the group.
        assert_eq!(group.len(), 6, "a group and its letter: {group}");
        assert_eq!(group.as_bytes()[4], b'-', "{group}");
    }
    assert!(!output.status.success());
    assert!(
        stderr.contains("standard input ended before the seed group was typed"),
        "{stderr}"
    );
    let seed: String = grid.iter().map(|(_, group)| &group[..4]).collect();
    let checked: String = grid
        .iter()
        .map(|(_, group)| group.replace('-', ""))
        .collect();
    assert!(!stderr.contains(&seed), "the seed is not on standard error");
    assert!(
        !stderr.contains(&checked),
        "the seed with its letters is not on standard error"
    );
    assert!(
        profile_files(directory.path()).is_empty(),
        "no profile was made: {:?}",
        profile_files(directory.path())
    );
    assert_no_secret_in(&output);
}

#[test]
fn with_the_flag_standard_error_holds_no_group_and_no_line_of_the_seed_grid() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    let output = create_identity_with_the_flag_and_no_answer(&profile);

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = stderr_of(&output);
    let grid = seed_grid(&stdout);
    assert_eq!(grid.len(), 16, "sixteen numbered groups: {stdout:?}");
    // Each group as the grid shows it (`abcd-p`), and each line of the grid
    // without its leading blanks, as a log line that copied it would hold it.
    for (_, group) in &grid {
        assert!(
            !stderr.contains(group.as_str()),
            "{group} is on standard error"
        );
    }
    let lines: Vec<&str> = stdout.lines().map(str::trim).collect();
    assert_eq!(lines.len(), 4, "four lines of groups: {stdout:?}");
    for line in lines {
        assert!(
            !stderr.contains(line),
            "the grid line {line:?} is on standard error"
        );
    }
}
