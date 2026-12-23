// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary and a real profile: `send` and
//! `receive` open the profile database with the local password alone (Argon2id
//! at its production cost, a real `SQLCipher` file) and read no seed. They make
//! no profile: `create-identity` and `recover` do.
//!
//! Every run here fails on purpose at the refusal of a profile that never signed
//! its first records (these profiles are made without a node): that error comes
//! after the profile was opened and before any connection or card, so it proves
//! how far the run got without needing a node.
//!
//! The canary of the product cost is here too: a key file the binary writes
//! carries the production Argon2id tuple, while the unit tests of the crate open
//! their profiles at the test cost (ADR 0002 section 2.3).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::kdf_slots;
use pigeon_crypto::log_forms::{self, Watched};

use pigeon_test_support::files;

use std::{
    fs,
    io::{Read as _, Write as _},
    path::Path,
    process::{Command, ExitStatus, Output, Stdio},
    time::{Duration, Instant},
};

use kdf_slots::exclusive_memory_lock;

// `accept-invitation`: its runs open a profile at the production cost too.
mod accept_invitation;

const SEED: &str = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &str = "PROFILE-PASSWORD-MARKER correct horse";
const NODE_ADDRESS: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
const OTHER_SEED: &str = "0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
/// What the refusal of a profile that never signed its first records says.
const NEVER_SIGNED: &str = "never signed its first records";
const MISSING_CARD: &str = "/nonexistent/missing-profile-case.card";

/// Makes the profile of the account of `SEED` under `PASSWORD` the way
/// `create-identity` and `recover` leave it (the seed kept sealed in it), and
/// closes it.
fn made_profile(profile: &Path) {
    let opened = pigeon_sdk::Profile::open_or_create_in(
        profile,
        PASSWORD.as_bytes(),
        SEED.as_bytes(),
        &pigeon_sdk::new_device_draft::ProfileEnvironment::for_open().without_key_store(),
    )
    .unwrap();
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
    // The refusal may come before the pipe is read: a closed pipe is fine.
    let _ = pipe.write_all(stdin.as_bytes());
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
    log_forms::assert_no_leaks(
        &all,
        &[
            Watched::text("the password marker", "PROFILE-PASSWORD-MARKER"),
            Watched::text("the seed", SEED),
        ],
    );
}

fn assert_reached_the_refusal(output: &Output) {
    let stderr = stderr_of(output);
    assert!(!output.status.success());
    assert!(stderr.contains(NEVER_SIGNED), "{stderr}");
    assert_no_secret_in(output);
}

#[test]
fn a_run_opens_a_made_profile_with_the_password_alone_and_creates_nothing() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    made_profile(&profile);
    let stdin = format!("{PASSWORD}\nthe message");

    assert_reached_the_refusal(&send(&profile, None, &stdin));
    let mut names: Vec<_> = fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    // `profile.db.lock` is the empty sidecar of the single-open lock; it stays
    // after the run.
    assert_eq!(
        names,
        ["profile.db", "profile.db.lock", "profile.db.rootkey"]
    );

    assert_reached_the_refusal(&send(&profile, None, &stdin));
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
    // of the message and the run goes on to the refusal of a profile that never signed.
    let output = send(&profile, None, &format!("{PASSWORD}\n{OTHER_SEED}\nm"));

    let stderr = stderr_of(&output);
    assert!(!output.status.success());
    assert!(stderr.contains(NEVER_SIGNED), "{stderr}");
    log_forms::assert_no_leaks(
        &stderr,
        &[
            Watched::text("the message", "another account"),
            Watched::text("the other seed", OTHER_SEED),
        ],
    );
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

    assert_reached_the_refusal(&send(&profile, Some(&password_file), stdin));
    // The same profile opens with the password typed on standard input.
    let typed = format!("{PASSWORD}\n{stdin}");
    assert_reached_the_refusal(&send(&profile, None, &typed));
}

/// Writes `PASSWORD` to `path` with the given mode.
fn write_password_file(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    files::write(path, format!("{PASSWORD}\n")).unwrap();
    files::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn standard_input_without_a_password_line_stops_the_command() {
    // The profile must exist: a missing one is refused before standard input is
    // read. Moved here from `process_guards` for that reason; the heavy group
    // of `.config/nextest.toml` names this module.
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    made_profile(&profile);

    let output = send(&profile, None, "");

    assert!(!output.status.success());
    assert!(stderr_of(&output).contains("password line"));
}

#[test]
fn a_password_file_that_others_can_read_stops_the_command_before_the_profile() {
    // The profile exists: a missing one is refused before the password file is
    // looked at, and this test is about the file.
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    made_profile(&profile);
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
    }
}

#[test]
fn a_wrong_password_stops_the_command_before_the_network() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    made_profile(&profile);

    let output = send(&profile, None, "another PROFILE-OTHER password\nm");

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
    assert!(!stderr.contains("PROFILE-OTHER"), "{stderr}");
    assert_no_secret_in(&output);
}

#[test]
fn neither_the_password_nor_the_seed_is_written_to_the_profile_files_in_the_clear() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    made_profile(&profile);
    assert_reached_the_refusal(&send(&profile, None, &format!("{PASSWORD}\nm")));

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
        // unless it is told the seed may go there.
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

/// The bytes of the key file before its 30-byte KDF header: the key file
/// version (1), then the wrapped root key up to that header (version, mode,
/// kind, flags: 4); the layout is `local_protection/format.rs` of `pigeon-crypto`.
const KDF_HEADER_OFFSET: usize = 1 + 4;

/// The mode byte of a password-only wrap, at offset 2 of the key file: the
/// profiles here are made without a key store, so they are on tier T2.
const MODE_PASSWORD_ONLY: u8 = 0x03;

/// `alg`, `version`, `m` in KiB, `t` and `p` of the stored KDF header of the
/// profile at `profile` (ADR 0002 section 2.3: `m`, `t` and `p` little-endian).
fn stored_kdf_tuple(profile: &Path) -> (u8, u8, u32, u32, u32) {
    let mut key_file = profile.as_os_str().to_owned();
    key_file.push(".rootkey");
    let bytes = fs::read(key_file).unwrap();
    assert_eq!(bytes[2], MODE_PASSWORD_ONLY, "a password-only wrap");
    let header = &bytes[KDF_HEADER_OFFSET..];
    let field = |index: usize| {
        let start = 2 + 4 * index;
        u32::from_le_bytes(header[start..start + 4].try_into().unwrap())
    };
    (header[0], header[1], field(0), field(1), field(2))
}

/// The binary is a product build: the key file it writes (here the new wrap of
/// `change-password`, which needs no node, unlike `create-identity` and
/// `recover`) carries the production tuple of ADR 0002 section 2.3, never the
/// test tuple its unit tests derive at (`m` = 16 MiB, `t` = 1). `m` may be
/// above the floor of 256 MiB: an unlock at the product cost may raise it.
#[test]
fn a_profile_made_by_the_binary_carries_the_production_floor_header() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    drop(
        pigeon_sdk::Profile::open_or_create_in(
            &profile,
            PASSWORD.as_bytes(),
            pigeon_crypto::mothers::provisioning_a(),
            &pigeon_sdk::new_device_draft::ProfileEnvironment::for_open().without_key_store(),
        )
        .unwrap(),
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .args(["change-password", "--profile"])
        .arg(&profile)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(format!("{PASSWORD}\nnew PROFILE-PASSWORD-MARKER password\n").as_bytes())
        .unwrap();
    drop(pipe);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_no_secret_in(&output);

    let (algorithm, argon2_version, memory_kib, passes, lanes) = stored_kdf_tuple(&profile);
    assert_eq!(
        (algorithm, argon2_version, passes, lanes),
        (1, 0x13, 3, 4),
        "Argon2id 0x13, t = 3, p = 4"
    );
    assert!(
        memory_kib >= 262_144,
        "m = {memory_kib} KiB is below the floor"
    );
}

/// How long the refusal of a missing profile may take. The process has no
/// reason to wait for anything, so this is a ceiling for a loaded machine, not
/// a measurement: a run that reads standard input first never exits inside it.
/// It stays well under the timeout of a mutant run (20 s at least), so a
/// mutant that removes the refusal fails this test instead of timing out.
const REFUSAL_BOUND: Duration = Duration::from_secs(10);

/// How long the unlock of a made profile may take (a real key derivation) with
/// standard input left open.
const UNLOCK_BOUND: Duration = Duration::from_secs(30);

/// Runs `unlock` on `profile` with standard input a pipe that is open and is
/// never written, and returns the exit status and standard error once the
/// process has exited on its own. The pipe is closed only after that check
/// (a process still running at the bound is killed first and the test fails),
/// so a command that read standard input before refusing cannot pass by the
/// end of the input: no timing window. `bound` is the ceiling of that wait.
fn unlock_with_stdin_left_open(
    profile: &Path,
    password_file: Option<&Path>,
    bound: Duration,
) -> (ExitStatus, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"));
    command
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .args(["unlock", "--profile"])
        .arg(profile);
    if let Some(password_file) = password_file {
        command.arg("--password-file").arg(password_file);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    let open_pipe = child.stdin.take().unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > bound {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("unlock was still waiting after {bound:?}, with standard input open");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(open_pipe);
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    (status, stderr)
}

#[test]
fn unlock_on_a_missing_profile_exits_one_at_once_with_standard_input_left_open() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");

    let (status, stderr) = unlock_with_stdin_left_open(&profile, None, REFUSAL_BOUND);

    assert_eq!(status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("no profile was found"), "{stderr}");
    assert!(
        fs::read_dir(directory.path()).unwrap().next().is_none(),
        "unlock makes no profile and no lock file on a path without one"
    );
}

#[test]
fn unlock_on_a_missing_profile_with_a_password_file_exits_one_with_standard_input_left_open() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    let password_file = directory.path().join("password");
    write_password_file(&password_file, 0o600);

    let (status, stderr) =
        unlock_with_stdin_left_open(&profile, Some(&password_file), REFUSAL_BOUND);

    assert_eq!(status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("no profile was found"), "{stderr}");
}

/// The positive twin of the two above, same construction: a made profile with
/// its password in a file opens with standard input left open too, since a
/// password file means standard input is not read at all.
#[test]
fn unlock_of_a_made_profile_with_a_password_file_needs_no_standard_input() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    made_profile(&profile);
    let password_file = directory.path().join("password");
    write_password_file(&password_file, 0o600);

    let (status, stderr) =
        unlock_with_stdin_left_open(&profile, Some(&password_file), UNLOCK_BOUND);

    assert_eq!(status.code(), Some(0), "{stderr}");
}
