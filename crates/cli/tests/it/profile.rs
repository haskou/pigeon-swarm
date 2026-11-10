// SPDX-License-Identifier: AGPL-3.0-only
//! PS-392 and PS-698, with the real binary and a real profile: `send` and
//! `receive` open the profile database with the local password alone (Argon2id
//! at its production cost, a real `SQLCipher` file) and read no seed. They make
//! no profile: `create-identity` and `recover` do.
//!
//! Every run here fails on purpose at the contact card, which does not exist:
//! that error comes after the profile was opened, so it proves how far the run
//! got without needing a node.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::kdf_slots;

use crate::test_files;

use std::{
    fs,
    io::Write as _,
    path::Path,
    process::{Command, Output, Stdio},
};

use kdf_slots::exclusive_memory_lock;

const SEED: &str = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &str = "PS392-PASSWORD-MARKER correct horse";
const NODE_ADDRESS: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
const OTHER_SEED: &str = "0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const MISSING_CARD: &str = "/nonexistent/ps392.card";

/// Makes the profile of the account of `SEED` under `PASSWORD` the way
/// `create-identity` and `recover` leave it (the seed kept sealed in it), and
/// closes it.
fn made_profile(profile: &Path) {
    let opened =
        pigeon_sdk::Profile::open_or_create(profile, PASSWORD.as_bytes(), SEED.as_bytes()).unwrap();
    drop(opened);
}

/// Runs `send` on `profile` with `stdin`, and `--password-file` when given.
fn send(profile: &Path, password_file: Option<&Path>, stdin: &str) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"));
    command
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .args(["send", "--profile"])
        .arg(profile)
        .args(["--node", NODE_ADDRESS, "--network", "7075626c6963"])
        .args(["--to", MISSING_CARD]);
    if let Some(password_file) = password_file {
        command.arg("--password-file").arg(password_file);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(stdin.as_bytes()).unwrap();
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
    assert!(!all.contains("PS392-PASSWORD-MARKER"), "{all}");
    assert!(!all.contains(SEED), "{all}");
}

fn assert_reached_the_card(output: &Output) {
    let stderr = stderr_of(output);
    assert!(!output.status.success());
    assert!(stderr.contains(MISSING_CARD), "{stderr}");
    assert_no_secret_in(output);
}

#[test]
fn a_run_opens_a_made_profile_with_the_password_alone_and_creates_nothing() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    made_profile(&profile);
    let stdin = format!("{PASSWORD}\nthe message");

    assert_reached_the_card(&send(&profile, None, &stdin));
    let mut names: Vec<_> = fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    // `profile.db.lock` is the empty sidecar of the single-open lock; it stays
    // after the run (card PS-730).
    assert_eq!(
        names,
        ["profile.db", "profile.db.lock", "profile.db.rootkey"]
    );

    assert_reached_the_card(&send(&profile, None, &stdin));
}

#[test]
fn a_path_without_a_profile_is_refused_and_nothing_is_created() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");

    let output = send(&profile, None, &format!("{PASSWORD}\n{SEED}\nm"));

    let stderr = stderr_of(&output);
    assert!(!output.status.success());
    assert!(stderr.contains("no profile was found"), "{stderr}");
    assert!(
        !stderr.contains(MISSING_CARD),
        "the run must stop at the profile"
    );
    assert_no_secret_in(&output);
    assert!(
        !profile.exists() && !directory.path().join("profile.db.rootkey").exists(),
        "send makes no profile"
    );
}

#[test]
fn a_line_shaped_like_a_seed_is_message_bytes_and_binds_nothing() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    made_profile(&profile);

    // The second line is a canonical seed of another account. `send` and
    // `receive` used to compare it with the profile's account; now it is part
    // of the message and the run goes on to the card.
    let output = send(&profile, None, &format!("{PASSWORD}\n{OTHER_SEED}\nm"));

    let stderr = stderr_of(&output);
    assert!(!output.status.success());
    assert!(stderr.contains(MISSING_CARD), "{stderr}");
    assert!(!stderr.contains("another account"), "{stderr}");
    assert!(!stderr.contains(OTHER_SEED), "{stderr}");
    assert_no_secret_in(&output);
}

#[test]
fn the_password_can_come_from_a_file_instead_of_standard_input() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    let password_file = directory.path().join("password");
    write_password_file(&password_file, 0o600);
    made_profile(&profile);
    let stdin = "the message";

    assert_reached_the_card(&send(&profile, Some(&password_file), stdin));
    // The same profile opens with the password typed on standard input.
    let typed = format!("{PASSWORD}\n{stdin}");
    assert_reached_the_card(&send(&profile, None, &typed));
}

/// Writes `PASSWORD` to `path` with the given mode.
fn write_password_file(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    test_files::write(path, format!("{PASSWORD}\n")).unwrap();
    test_files::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_password_file_that_others_can_read_stops_the_command_before_the_profile() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    for mode in [0o644, 0o640, 0o604] {
        let password_file = directory.path().join("password");
        write_password_file(&password_file, mode);

        let output = send(&profile, Some(&password_file), "m");

        let stderr = stderr_of(&output);
        assert!(!output.status.success(), "mode {mode:o}");
        assert!(stderr.contains("can be read by other users"), "{stderr}");
        assert!(stderr.contains("chmod 600"), "{stderr}");
        assert!(
            !stderr.contains(MISSING_CARD),
            "the run must stop at the password file"
        );
        assert_no_secret_in(&output);
        assert!(
            !profile.exists(),
            "no profile is made from a password that others could read"
        );
    }
}

#[test]
fn a_wrong_password_stops_the_command_before_the_network() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    made_profile(&profile);

    let output = send(&profile, None, "another PS392-OTHER password\nm");

    let stderr = stderr_of(&output);
    assert!(!output.status.success());
    assert!(
        stderr.contains("password or the device key is wrong"),
        "{stderr}"
    );
    assert!(
        !stderr.contains(MISSING_CARD),
        "the run must stop at the profile"
    );
    assert!(!stderr.contains("PS392-OTHER"), "{stderr}");
    assert_no_secret_in(&output);
}

#[test]
fn neither_the_password_nor_the_seed_is_written_to_the_profile_files_in_the_clear() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    made_profile(&profile);
    assert_reached_the_card(&send(&profile, None, &format!("{PASSWORD}\nm")));

    for entry in fs::read_dir(directory.path()).unwrap() {
        let bytes = fs::read(entry.unwrap().path()).unwrap();
        for secret in [PASSWORD, SEED] {
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes())
            );
        }
    }
}

#[test]
fn create_identity_refuses_an_existing_profile_before_it_shows_a_seed() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    made_profile(&profile);
    let before: Vec<_> = ["profile.db", "profile.db.rootkey"]
        .iter()
        .map(|name| fs::read(directory.path().join(name)).unwrap())
        .collect();

    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .args(["create-identity", "--profile"])
        .arg(&profile)
        .args(["--node", NODE_ADDRESS, "--network", "7075626c6963"])
        // Standard output is a pipe here, which `create-identity` refuses
        // unless it is told the seed may go there (PS-409).
        .arg("--allow-non-terminal-seed-output")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(format!("{PASSWORD}\n").as_bytes()).unwrap();
    drop(pipe);
    let output = child.wait_with_output().unwrap();

    let stderr = stderr_of(&output);
    assert!(!output.status.success());
    assert!(stderr.contains("a profile already exists"), "{stderr}");
    assert!(output.stdout.is_empty(), "no seed was shown");
    assert!(!stderr.contains("Your recovery seed"), "{stderr}");
    assert_no_secret_in(&output);
    let after: Vec<_> = ["profile.db", "profile.db.rootkey"]
        .iter()
        .map(|name| fs::read(directory.path().join(name)).unwrap())
        .collect();
    assert_eq!(before, after, "the existing profile was not touched");
}
