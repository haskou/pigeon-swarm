// SPDX-License-Identifier: AGPL-3.0-only
//! The revocations `revoke-device` makes, and what it says while it asks (F07;
//! T1, T3, T7 and T10 of the holder note HOLDER PS-1266; criteria 3 and 5).

use std::fs;

use super::{
    Input, Known, NOT_YES, PASSWORD, QUESTION_START, assert_listed, assert_served, confirmed,
    devices, kept_version, linked_account, remove_at_the_node, revoke, row, rows_of, run,
    served_list,
};
use crate::test_files;

/// The words the text of a revocation must not use, because a revocation does
/// not promise them (PS-025 criterion 2; ADR 0021 section 2.6, residuals 2 and
/// 3): a contact that has not seen the new list still accepts the messages of
/// the removed device.
const BANNED: [&str; 5] = [
    "refus",
    "reject",
    "no longer accepted",
    "every message",
    "all messages",
];

/// The sentence a removed device adds to its notice (`REMOVED_NOTE` of
/// `notices.rs`), which the confirmation of a revocation of the own key shows too.
const REMOVED_NOTE: &str = "This device sends nothing for the account and keeps its data.";

/// The question the command asks, from its first line to the line that asks for
/// the answer, as the text on standard error holds it.
fn question_in(stderr: &str, device: u8) -> String {
    let start = stderr
        .find("Revoke this device of the account?")
        .unwrap_or_else(|| panic!("no confirmation on stderr: {stderr}"));
    let end_marker = format!("{QUESTION_START} {device}:");
    let end = stderr
        .find(&end_marker)
        .unwrap_or_else(|| panic!("no question on stderr: {stderr}"))
        + end_marker.len();
    stderr[start..end].to_owned()
}

fn assert_no_banned_word(text: &str) {
    let lower = text.to_lowercase();
    for word in BANNED {
        assert!(!lower.contains(word), "`{word}` in: {text}");
    }
}

/// T1, F07 (D14, D21). The password, `yes` and the password revoke a sibling: exit
/// 0, one line that names the device and the new version, the node serves list
/// v+1 with that key revoked and the other key listed, the profile kept v+1, and
/// `devices` shows the key `revoked`. The same id again is refused before the
/// question (it holds no active key now). Kills: the publication dropped, the
/// wrong key passed (the other device, or the own key), a revocation that is not
/// kept, a state that `devices` does not follow.
#[test]
fn a_sibling_is_revoked_through_the_real_binary_and_the_node_serves_the_next_list() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    let version = served_list(&fixture).version();

    let run = revoke(
        &fixture.first_profile,
        &fixture.address,
        known.b_id,
        &confirmed(),
        Input::Closed,
    );

    run.expect_code(0).expect_no_secret(&fixture);
    assert_eq!(
        run.stdout.trim_end(),
        format!(
            "device {} revoked: list version {}",
            known.b_id,
            version + 1
        )
    );
    assert_served(&fixture, version + 1, &[&known.b_key]);
    assert_listed(&fixture, &known.a_key);
    assert_eq!(kept_version(&fixture.first_profile, &fixture), version + 1);
    let listed = devices(&fixture.first_profile, PASSWORD);
    listed.expect_code(0);
    let mut rows = rows_of(&listed.stdout);
    rows.sort_unstable();
    let mut expected = [
        row(known.a_id, &known.a_fingerprint(), "active", true),
        row(known.b_id, &known.b_fingerprint(), "revoked", false),
    ];
    expected.sort_unstable();
    assert_eq!(rows, expected, "stdout: {}", listed.stdout);

    let again = revoke(
        &fixture.first_profile,
        &fixture.address,
        known.b_id,
        &format!("{PASSWORD}\n"),
        Input::Closed,
    );
    again.expect_code(1);
    assert!(
        !again.stderr.contains(QUESTION_START) && !again.stderr.contains(NOT_YES),
        "refused before the question: {}",
        again.stderr
    );
    assert_served(&fixture, version + 1, &[&known.b_key]);
}

/// T1 (holder item 1h). A key that the served list shows revoked already is not
/// published again: exit 0, the line `was already revoked` with the version the
/// node serves, and the node serves what it served. Kills: a second list signed
/// for a revoked key, a failure where the result is `Revoked { published: false }`,
/// a success line that says `revoked` for a revocation this run did not make.
#[test]
fn a_device_the_node_already_shows_revoked_publishes_nothing_and_says_so() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    remove_at_the_node(&fixture, &fixture.second_profile);
    let served = served_list(&fixture).version();

    let run = revoke(
        &fixture.first_profile,
        &fixture.address,
        known.b_id,
        &confirmed(),
        Input::Closed,
    );

    run.expect_code(0).expect_no_secret(&fixture);
    assert_eq!(
        run.stdout.trim_end(),
        format!(
            "device {} was already revoked: list version {served}",
            known.b_id
        )
    );
    assert_served(&fixture, served, &[&known.b_key]);
}

/// T3. The password of the open is not the password of the revocation: after
/// `password`, `yes` and the end of input the command has no password line and
/// stops with nothing signed; the same holds when the profile was opened from
/// `--password-file` (which only opens). The control: the file and then `yes` and
/// a typed password revoke. Kills: `Profile::authorize` fed the open password or
/// the file, a password read before the answer, a retry loop that asks again.
#[test]
fn the_password_of_the_open_never_confirms_the_revocation() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    let version = served_list(&fixture).version();
    let file = fixture.directory.path().join("ps1390-password");
    {
        use std::os::unix::fs::PermissionsExt as _;
        test_files::write(&file, format!("{PASSWORD}\n")).unwrap();
        test_files::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let profile = fixture.first_profile.to_string_lossy().into_owned();
    let file_path = file.to_string_lossy().into_owned();

    let typed_once = revoke(
        &fixture.first_profile,
        &fixture.address,
        known.b_id,
        &format!("{PASSWORD}\nyes\n"),
        Input::Closed,
    );
    typed_once.expect_code(1).expect_no_secret(&fixture);
    assert!(
        typed_once.stderr.contains("pigeon-cli:"),
        "{}",
        typed_once.stderr
    );
    assert_served(&fixture, version, &[]);

    let arguments = [
        "revoke-device",
        "--profile",
        &profile,
        "--password-file",
        &file_path,
        "--node",
        &fixture.address,
        "--device",
        &known.b_id.to_string(),
    ];
    let from_file = run(&arguments, "yes\n", Input::Closed, "warn");
    from_file.expect_code(1).expect_no_secret(&fixture);
    assert!(
        from_file.stderr.contains("pigeon-cli:"),
        "{}",
        from_file.stderr
    );
    assert_served(&fixture, version, &[]);
    assert_listed(&fixture, &known.b_key);

    let control = run(
        &arguments,
        &format!("yes\n{PASSWORD}\n"),
        Input::Closed,
        "warn",
    );
    control.expect_code(0).expect_no_secret(&fixture);
    assert_served(&fixture, version + 1, &[&known.b_key]);
}

/// T7, self-revoke (D14 and D16). The own id revokes the own key through the
/// answer `yes` with a CRLF line end: exit 0, the node serves v+1 with the own
/// key revoked and the other key listed, `devices` then shows this device
/// `removed`, and no notice says "this device was removed" for a removal this
/// device made. Kills: the own key sent to `publish_device_revocation` (which
/// refuses it), a line end that is not stripped (`yes\r`), a `ThisDeviceRemoved`
/// notice raised by the device's own act, a row that stays `active`.
#[test]
fn a_device_removes_itself_by_its_own_id_and_then_lists_itself_removed() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    let version = served_list(&fixture).version();

    let run = revoke(
        &fixture.first_profile,
        &fixture.address,
        known.a_id,
        &format!("{PASSWORD}\nyes\r\n{PASSWORD}\n"),
        Input::Closed,
    );

    run.expect_code(0).expect_no_secret(&fixture);
    assert_eq!(
        run.stdout.trim_end(),
        format!(
            "device {} revoked: list version {}",
            known.a_id,
            version + 1
        )
    );
    assert_served(&fixture, version + 1, &[&known.a_key]);
    assert_listed(&fixture, &known.b_key);
    assert_eq!(kept_version(&fixture.first_profile, &fixture), version + 1);
    let question = question_in(&run.stderr, known.a_id);
    assert!(question.contains("(this device)"), "{question}");
    assert!(question.contains(REMOVED_NOTE), "{question}");
    assert!(
        !run.stderr
            .contains("this device was removed from the account"),
        "no notice for the device's own removal: {}",
        run.stderr
    );

    let listed = devices(&fixture.first_profile, PASSWORD);
    listed.expect_code(0);
    let mut rows = rows_of(&listed.stdout);
    rows.sort_unstable();
    let mut expected = [
        row(known.a_id, &known.a_fingerprint(), "removed", true),
        row(known.b_id, &known.b_fingerprint(), "active", false),
    ];
    expected.sort_unstable();
    assert_eq!(rows, expected, "stdout: {}", listed.stdout);
    assert!(
        !listed
            .stderr
            .contains("this device was removed from the account"),
        "no notice for the device's own removal: {}",
        listed.stderr
    );
}

/// T10. The question is the agreed text: the row with the id, the full
/// fingerprint and the state, how to check it, what a revocation does and does
/// not stop, and the line that asks for `yes`; none of the words a revocation
/// cannot promise (holder item 1f), on the question and on the success line. The
/// question of the own key adds the removed-device sentence and the mark. Kills:
/// a prefix of the fingerprint, a promise that every message of the removed device
/// is refused, a missing This-device mark, a missing sentence about the device
/// that stays on its owner's disk.
#[test]
fn the_question_is_the_agreed_text_and_promises_nothing_a_revocation_cannot_keep() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    let b_id = known.b_id;
    let sibling_row = format!("  {}", row(b_id, &known.b_fingerprint(), "active", false));
    let expected = format!(
        "Revoke this device of the account?\n{sibling_row}\n\
         Check this fingerprint on the Devices row of the device you mean (pigeon-cli devices). \
         The key of a revoked device can never be used for this account again; a device that \
         holds the recovery seed can come back with a new key: then follow SE-01 (seed exposure: \
         make a new account).\n\
         Revoking does not stop that device at once: a contact that has not seen the new device \
         list yet still accepts its messages, and messages accepted before stay.\n\
         {QUESTION_START} {b_id}:"
    );

    let sibling = revoke(
        &fixture.first_profile,
        &fixture.address,
        b_id,
        &format!("{PASSWORD}\nno\n"),
        Input::KeptOpen,
    );
    sibling.expect_code(1);
    let question = question_in(&sibling.stderr, b_id);
    assert_eq!(question, expected);
    assert_no_banned_word(&question);

    let own = revoke(
        &fixture.first_profile,
        &fixture.address,
        known.a_id,
        &format!("{PASSWORD}\nno\n"),
        Input::KeptOpen,
    );
    own.expect_code(1);
    let own_question = question_in(&own.stderr, known.a_id);
    assert!(
        own_question.contains(&format!(
            "  {}",
            row(known.a_id, &known.a_fingerprint(), "active", true)
        )),
        "{own_question}"
    );
    assert!(own_question.contains(REMOVED_NOTE), "{own_question}");
    assert_no_banned_word(&own_question);

    let done = revoke(
        &fixture.first_profile,
        &fixture.address,
        b_id,
        &confirmed(),
        Input::Closed,
    );
    done.expect_code(0);
    assert_no_banned_word(&done.stdout);
}
