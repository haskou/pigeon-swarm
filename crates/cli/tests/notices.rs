// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice reaches the CLI (ADR 0027 section 2.5), with the real
//! binary, a real profile, a real `pigeon-node` and real signatures. The core
//! raises the notice: a second device of the account lists itself, and the first
//! device observes the served `DeviceList` through the public check of the `sdk`
//! (`tests/notice_support`). The binary then opens the first device's profile
//! like any user would.
//!
//! Every `send` here fails on purpose at the contact card, which does not
//! exist: that error comes after the profile was opened, so the position of the
//! notice relative to it proves "before the output of the command".

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "notices/add_contact_username.rs"]
mod add_contact_username;
// The tests of `devices` and `revoke-device` are modules of this binary: it is the
// one of the nextest group `cli-kdf` (at most 2 at once, `.config/nextest.toml`) that
// spawns the product binary with a real account. The other tests of this crate that take
// a slot (`create_identity_key_store`, `recover_key_store`, the `it` binary and the unit
// tests of `src/profile.rs`) share the same 2 slot files of `kdf_slots`.
#[path = "notices/device_commands/mod.rs"]
mod device_commands;
#[path = "notices/first_publication.rs"]
mod first_publication;
mod kdf_slots;
// The two linking commands of flow F06: a module of this binary for the same
// reason as `device_commands`, with two processes of the binary.
#[path = "notices/linking/mod.rs"]
mod linking;
mod notice_support;
// The rotation lines of `devices` and `receive`: a module of this binary for the
// same reason as `device_commands`, and with helpers of its own.
#[path = "notices/rotation_lines/mod.rs"]
mod rotation_lines;

use pigeon_crypto::log_forms::{self, Watched};
use std::{
    io::Write as _,
    path::Path,
    process::{Command, Output, Stdio},
};

use kdf_slots::exclusive_memory_lock;
use notice_support::{
    Fixture, PASSWORD, account_with_a_second_device, observe_own_list, second_device_fingerprint,
    second_device_id,
};

/// The environment `notice_support` makes and opens its profiles in here: the
/// one of the default entries, at the product cost, because the binary these
/// tests spawn is a product build and refuses a key file at the test cost, but
/// without a key store, so no profile leaves an item in the one of the user.
fn notice_fixture_environment() -> pigeon_sdk::new_device_draft::ProfileEnvironment {
    pigeon_sdk::new_device_draft::ProfileEnvironment::for_open().without_key_store()
}

/// The device of the profile at `profile` removes itself at the node of `fixture`, while it holds one
/// of the memory slots of the real Argon2id.
fn remove_at_the_node(fixture: &Fixture, profile: &Path) {
    let _slot = exclusive_memory_lock();
    notice_support::remove_at_the_node(&fixture.address, profile);
}

/// The account of somebody else, for whom a served list of the account under
/// test is the list of a contact: the way a test reads what a node serves.
fn another_account() -> pigeon_sdk::directory::OwnAccount {
    let directory = tempfile::tempdir().unwrap();
    let profile = pigeon_sdk::Profile::open_or_create_in(
        &directory.path().join("another.db"),
        b"notices test password of another account",
        pigeon_crypto::mothers::provisioning_b(),
        &notice_fixture_environment().test_cost(),
    )
    .unwrap();
    pigeon_sdk::directory::OwnAccount::of_profile(&profile)
}

const MISSING_CARD: &str = "/nonexistent/missing.card";
const NETWORK_HEX: &str = "7075626c6963";
/// The sentence every notice carries (ADR 0027 section 2.4).
const SEED_SENTENCE: &str = "someone else holds the recovery seed";

/// A fixture whose first device has a pending notice, with its profile closed.
fn fixture_with_a_pending_notice() -> Fixture {
    let fixture = account_with_a_second_device();
    let (profile, events) = observe_own_list(&fixture);
    drop(events);
    drop(profile);
    fixture
}

fn run(arguments: &[&str], profile: &Path, stdin: &str) -> Output {
    run_logging(arguments, profile, stdin, "warn")
}

/// As [`run`], with the log levels `directives` (`RUST_LOG`).
fn run_logging(arguments: &[&str], profile: &Path, stdin: &str, directives: &str) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"));
    command
        .env_remove("SSLKEYLOGFILE")
        .env("RUST_LOG", directives)
        .env("NO_COLOR", "1")
        .arg(arguments[0])
        .arg("--profile")
        .arg(profile)
        .args(&arguments[1..]);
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

/// `send` against the missing card: opens the profile, then fails.
fn send(fixture: &Fixture) -> Output {
    run(
        &[
            "send",
            "--node",
            &fixture.address,
            "--network",
            NETWORK_HEX,
            "--to",
            MISSING_CARD,
        ],
        &fixture.first_profile,
        &format!("{PASSWORD}\nthe message"),
    )
}

fn answer(fixture: &Fixture, change: &str, answer: &str) -> Output {
    run(
        &["answer-change", "--change", change, "--answer", answer],
        &fixture.first_profile,
        &format!("{PASSWORD}\n"),
    )
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The change id the notice text names: `own-device notice (change N)`.
fn change_id_in(text: &str) -> String {
    let after = text
        .split("own-device notice (change ")
        .nth(1)
        .unwrap_or_else(|| panic!("no notice in: {text}"));
    after.split(')').next().unwrap().to_owned()
}

fn assert_no_secret_in(fixture: &Fixture, output: &Output) {
    let all = format!("{}{}", stderr_of(output), stdout_of(output));
    log_forms::assert_no_leaks(
        &all,
        &[
            Watched::text("the password marker", "PASSWORD-MARKER"),
            Watched::text("the seed", &fixture.seed),
        ],
    );
}

#[test]
fn a_pending_notice_is_printed_on_stderr_at_unlock_before_the_command_output() {
    let _lock = exclusive_memory_lock();
    let fixture = fixture_with_a_pending_notice();

    let output = send(&fixture);

    let stderr = stderr_of(&output);
    let notice = stderr
        .find("own-device notice (change ")
        .unwrap_or_else(|| panic!("no notice on stderr: {stderr}"));
    let failure = stderr
        .find(MISSING_CARD)
        .unwrap_or_else(|| panic!("{stderr}"));
    assert!(
        notice < failure,
        "the notice comes before the command: {stderr}"
    );
    assert!(!output.status.success());
    assert_eq!(stdout_of(&output), "", "stdout carries data only");
    assert_no_secret_in(&fixture, &output);
}

#[test]
fn the_notice_comes_before_the_first_network_request() {
    let _lock = exclusive_memory_lock();
    let fixture = fixture_with_a_pending_notice();
    let card = fixture.directory.path().join("receive.card");

    let output = run_logging(
        &[
            "receive",
            "--node",
            &fixture.address,
            "--network",
            NETWORK_HEX,
            "--card-out",
            card.to_str().unwrap(),
            "--timeout-secs",
            "1",
        ],
        &fixture.first_profile,
        &format!("{PASSWORD}\n"),
        "info",
    );

    let stderr = stderr_of(&output);
    let notice = stderr
        .find("own-device notice (change ")
        .unwrap_or_else(|| panic!("no notice on stderr: {stderr}"));
    let registered = stderr
        .find("inbox registered")
        .unwrap_or_else(|| panic!("the command did not reach the node: {stderr}"));
    assert!(notice < registered, "the notice comes first: {stderr}");
    assert_eq!(stdout_of(&output), "", "stdout carries data only");
    assert_no_secret_in(&fixture, &output);
}

#[test]
fn the_notice_names_the_key_by_device_id_and_the_whole_fingerprint() {
    let _lock = exclusive_memory_lock();
    let fixture = fixture_with_a_pending_notice();
    let expected = format!(
        "device {}, fingerprint {}",
        second_device_id(&fixture),
        second_device_fingerprint(&fixture)
    );

    let stderr = stderr_of(&send(&fixture));

    assert!(
        stderr.contains("a device was added to the account"),
        "{stderr}"
    );
    assert!(stderr.contains(&expected), "{expected} not in: {stderr}");
    assert_eq!(
        expected.rsplit(' ').next().unwrap().len(),
        19,
        "all 16 symbols"
    );
}

#[test]
fn the_notice_says_who_holds_the_seed_if_the_change_is_not_the_users() {
    let _lock = exclusive_memory_lock();
    let fixture = fixture_with_a_pending_notice();

    let stderr = stderr_of(&send(&fixture));

    assert!(stderr.contains(SEED_SENTENCE), "{stderr}");
    assert!(stderr.contains("SE-01"), "{stderr}");
    assert!(stderr.contains("answer-change"), "{stderr}");
}

#[test]
fn every_command_prints_the_notice_again_until_it_is_answered() {
    let _lock = exclusive_memory_lock();
    let fixture = fixture_with_a_pending_notice();

    let first = stderr_of(&send(&fixture));
    let second = stderr_of(&send(&fixture));

    assert_eq!(change_id_in(&first), change_id_in(&second));
}

#[test]
fn an_answer_ends_the_notice_and_the_answer_command_prints_the_pending_ones_first() {
    let _lock = exclusive_memory_lock();
    let fixture = fixture_with_a_pending_notice();
    let change = change_id_in(&stderr_of(&send(&fixture)));

    let answered = answer(&fixture, &change, "mine");

    assert!(answered.status.success(), "{}", stderr_of(&answered));
    assert!(
        stderr_of(&answered).contains(&format!("own-device notice (change {change})")),
        "the notice is shown before it is answered: {}",
        stderr_of(&answered)
    );
    assert!(stdout_of(&answered).contains(&format!("change {change} answered: mine")));
    let after = send(&fixture);
    assert!(
        !stderr_of(&after).contains("own-device notice"),
        "{}",
        stderr_of(&after)
    );
    assert_no_secret_in(&fixture, &answered);
}

#[test]
fn not_mine_points_to_the_seed_exposure_guidance_and_changes_nothing_else() {
    let _lock = exclusive_memory_lock();
    let fixture = fixture_with_a_pending_notice();
    let change = change_id_in(&stderr_of(&send(&fixture)));

    let answered = answer(&fixture, &change, "not-mine");

    assert!(answered.status.success(), "{}", stderr_of(&answered));
    let stdout = stdout_of(&answered);
    assert!(
        stdout.contains(&format!("change {change} answered: not-mine")),
        "{stdout}"
    );
    assert!(stdout.contains("SE-01"), "{stdout}");
    assert!(stdout.contains(SEED_SENTENCE), "{stdout}");
}

#[test]
fn an_unknown_change_and_a_second_answer_are_refused() {
    let _lock = exclusive_memory_lock();
    let fixture = fixture_with_a_pending_notice();
    let change = change_id_in(&stderr_of(&send(&fixture)));

    let unknown = answer(&fixture, "9999", "mine");
    assert!(!unknown.status.success());
    assert!(
        stderr_of(&unknown).contains("no own-device notice has this change id"),
        "{}",
        stderr_of(&unknown)
    );
    assert!(answer(&fixture, &change, "mine").status.success());
    let again = answer(&fixture, &change, "not-mine");

    assert!(!again.status.success());
    assert!(
        stderr_of(&again).contains("already answered"),
        "{}",
        stderr_of(&again)
    );
}

#[test]
fn an_answer_other_than_mine_or_not_mine_is_refused_before_any_profile_is_opened() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("never-made.db");

    let output = run(
        &["answer-change", "--change", "1", "--answer", "dismiss"],
        &profile,
        "",
    );

    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("dismiss"),
        "{}",
        stderr_of(&output)
    );
    assert!(!profile.exists(), "nothing was created");
}
