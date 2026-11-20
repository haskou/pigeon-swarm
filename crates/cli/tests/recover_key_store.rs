// SPDX-License-Identifier: AGPL-3.0-only
//! Mutation control of the first-run choice of `recover` (ADR 0008 section 2.3
//! rule 3), with the real binary, a real Secret Service and a real
//! `pigeon-node`: without `--password-only`, `recover` never lowers a refused T1
//! set-up to a T2 profile. It is the sibling of `create_identity_key_store.rs`,
//! which proves the same for `create-identity`.
//!
//! The run needs a key store that answers the check and then refuses the T1
//! set-up (here a damaged attempt list beside the database, which the check does
//! not read): a store that is absent gives T2 whatever the flag, and a store that
//! cannot answer is refused by the check before the seed is read. The run with
//! the flag, which lowers that refusal to T2, has no daemon test: the profile
//! tests of the sdk assert that choice in process and `profile.rs` of the cli its
//! wiring (security-lead board note SL-SIGN-PS1226, section 5.2). `recover`
//! reaches the line that passes the choice to the activation only after a node
//! has served the account, so the test starts a real node with an account
//! (`tests/notice_support`); an address that nothing listens on would end the
//! run before the choice is used. It is `#[ignore]`d and runs under
//! `just secret-service`: that stage gives each test process its own session bus
//! and keyring (`tools/dev/secret-service/session.sh`) and, like the daemon tests
//! of the other crates, it panics without it and never skips.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod kdf_slots;
mod notice_support;
mod test_files;

use pigeon_crypto::log_forms::{self, Watched};
use std::{
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use kdf_slots::exclusive_memory_lock;
use notice_support::{OneDevice, account_with_one_device};

/// The environment `notice_support` makes and opens its profiles in here: the
/// one of the default entries, at the product cost, because the binary these
/// tests spawn is a product build and refuses a key file at the test cost.
fn notice_fixture_environment() -> pigeon_sdk::new_device_draft::DraftEnvironment {
    pigeon_sdk::new_device_draft::DraftEnvironment::for_open()
}

/// The password of the recovered profile; the marker lets a test prove that no
/// output carries it.
const RECOVERY_PASSWORD: &str = "PS1006-PASSWORD-MARKER correct horse";
/// The marker of [`RECOVERY_PASSWORD`] that must never reach an output.
const PASSWORD_MARKER: &str = "PS1006-PASSWORD-MARKER";
/// The retryable message of ADR 0008 section 2.3 rule 1, which the command
/// prints for a key store that cannot serve now.
const RETRY_TEXT: &str = "The key store is not available right now";
/// The T2 banner (ADR 0008 section 2.3, rule 6).
const T2_BANNER: &str = "No hardware or system key store";

fn in_the_stage() {
    assert!(
        std::env::var_os("PIGEON_SECRET_SERVICE_SESSION").is_some(),
        "no test daemons: run `DEV_WASM=1 ./dev just secret-service`; this test never skips"
    );
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/dev/secret-service/control.py");
    let output = Command::new("python3")
        .arg("-I")
        .arg(script)
        .arg("start-keyring")
        .output()
        .expect("python3 can be started");
    assert!(
        output.status.success(),
        "start-keyring: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A profile path in a directory that holds a damaged attempt list: the store
/// answers, the check passes, and the record of the T1 attempt is refused.
fn profile_with_a_damaged_attempt_list(directory: &tempfile::TempDir) -> PathBuf {
    let profile = directory.path().join("profile.db");
    test_files::write(
        directory.path().join("profile.db.t1-attempts"),
        b"not a list",
    )
    .unwrap();
    profile
}

/// Runs `recover` on `profile` against the node of `account`, without
/// `--password-only`, over the keyring of the stage: standard input is the
/// password line, then the seed line, as a script gives them.
fn recover(account: &OneDevice, profile: &Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .args(["recover", "--profile"])
        .arg(profile)
        .args(["--node", &account.address])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(format!("{RECOVERY_PASSWORD}\n{}\n", account.seed).as_bytes())
        .unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The text after `label ` on the line of `stdout` that starts with it.
fn line_value<'a>(stdout: &'a str, label: &str) -> Option<&'a str> {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(label)?.strip_prefix(' '))
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn recover_without_the_flag_refuses_a_t1_set_up_the_store_refuses_and_makes_no_t2_profile() {
    let _lock = exclusive_memory_lock();
    in_the_stage();
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = profile_with_a_damaged_attempt_list(&directory);

    let output = recover(&account, &profile);

    let stderr = stderr_of(&output);
    let stdout = stdout_of(&output);
    // First and without a message: a leak must not print the seed into a log.
    let seed = [Watched::text("the seed", &account.seed)];
    log_forms::assert_no_leaks(&stdout, &seed);
    log_forms::assert_no_leaks(&stderr, &seed);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains(RETRY_TEXT), "{stderr}");
    assert!(!stderr.contains(T2_BANNER), "{stderr}");
    assert!(!directory.path().join("profile.db.rootkey").exists());
    assert!(!profile.exists(), "no database");
    assert_eq!(line_value(&stdout, "device-id"), None);
    let marker = [Watched::text("the password marker", PASSWORD_MARKER)];
    log_forms::assert_no_leaks(&stderr, &marker);
    log_forms::assert_no_leaks(&stdout, &marker);
}
