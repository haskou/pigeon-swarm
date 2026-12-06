// SPDX-License-Identifier: AGPL-3.0-only
//! What `revoke-device` refuses, and in which order: the password of the
//! confirmation, the answer, and the standing of the device.

use std::fs;

use pigeon_sdk::error::SdkError;

use super::{
    Fixture, Input, Known, NOT_YES, PASSWORD, QUESTION_START, WRONG_PASSWORD, assert_listed,
    assert_served, devices, kept_version, linked_account, remove_at_the_node, revoke,
    revoke_logging, row, rows_of, run, served_list,
};
use crate::test_files;

/// T2. A wrong password at the confirmation signs nothing: exit 1, the one
/// refusal text, the node serves the version it served, the profile kept no new
/// list, and no byte of either password is printed, not even at the trace level
/// of the log. Kills: the result of `Profile::authorize` ignored (a wrong
/// password that still revokes), a refusal that says more than the one text, a
/// password in the log.
fn a_wrong_password_at_the_confirmation_signs_nothing_and_prints_no_password(
    fixture: &Fixture,
    known: &Known,
) {
    let version = served_list(fixture).version();
    let kept = kept_version(&fixture.first_profile, fixture);

    let run = revoke_logging(
        &fixture.first_profile,
        &fixture.address,
        known.b_id,
        &format!("{PASSWORD}\nyes\n{WRONG_PASSWORD}\n"),
        Input::Closed,
        "trace",
    );

    run.expect_code(1).expect_no_secret(fixture);
    assert!(
        run.stderr
            .contains("pigeon-cli: the password is wrong; nothing was signed"),
        "stderr: {}",
        run.stderr
    );
    assert_eq!(
        run.stdout, "",
        "a refusal prints nothing on standard output"
    );
    assert_served(fixture, version, &[]);
    assert_listed(fixture, &known.b_key);
    assert_eq!(kept_version(&fixture.first_profile, fixture), kept);
    let listed = devices(&fixture.first_profile, PASSWORD);
    assert!(
        rows_of(&listed.stdout)
            .contains(&row(known.b_id, &known.b_fingerprint(), "active", false).as_str()),
        "the device is still active: {}",
        listed.stdout
    );
}

/// T4. Only the exact word `yes` confirms: `y`, `Yes`, `YES`, ` yes`, `yes `,
/// `yes please`, an empty line, the end of input and a line over 64 bytes are all
/// refused with the one text and nothing signed. The password is never read after
/// a refusal: standard input stays open and holds no further line, so a command
/// that asks for one more line blocks and fails the exit check. Kills:
/// `starts_with`, a case fold or a trim, an always-true comparison, a missing
/// length bound, the order "password first, answer second" swapped.
#[test]
fn only_the_exact_word_yes_confirms_and_a_refusal_reads_no_password() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    let version = served_list(&fixture).version();
    let kept = kept_version(&fixture.first_profile, &fixture);
    let too_long = format!("yes{}", " ".repeat(62));
    assert_eq!(too_long.len(), 65);

    for answer in [
        "y",
        "Yes",
        "YES",
        " yes",
        "yes ",
        "yes please",
        "no",
        "",
        too_long.as_str(),
    ] {
        let run = revoke(
            &fixture.first_profile,
            &fixture.address,
            known.b_id,
            &format!("{PASSWORD}\n{answer}\n"),
            Input::KeptOpen,
        );
        run.expect_code(1).expect_no_secret(&fixture);
        assert!(
            run.stderr.contains(NOT_YES),
            "answer {answer:?}: stderr: {}",
            run.stderr
        );
        assert_eq!(run.stdout, "", "answer {answer:?}");
    }
    // A line with no end, longer than the bound, is refused without waiting for
    // its end: an unbounded read blocks here until the wait runs out.
    let endless = revoke(
        &fixture.first_profile,
        &fixture.address,
        known.b_id,
        &format!("{PASSWORD}\nyes{}", " ".repeat(200)),
        Input::KeptOpen,
    );
    endless.expect_code(1).expect_no_secret(&fixture);
    assert!(
        endless.stderr.contains(NOT_YES),
        "stderr: {}",
        endless.stderr
    );
    // The end of input is no answer either.
    let end = revoke(
        &fixture.first_profile,
        &fixture.address,
        known.b_id,
        &format!("{PASSWORD}\n"),
        Input::Closed,
    );
    end.expect_code(1).expect_no_secret(&fixture);
    assert!(end.stderr.contains(NOT_YES), "stderr: {}", end.stderr);

    assert_served(&fixture, version, &[]);
    assert_listed(&fixture, &known.b_key);
    assert_eq!(kept_version(&fixture.first_profile, &fixture), kept);
}

/// T6. On an account of its own, because a removal cannot be undone and the
/// control of T3 revokes the sibling. A removed device signs nothing at all:
/// the question is not asked, the refusal is the typed error of the `sdk`
/// (`OwnDeviceRemoved`), the node serves the version it served, and `devices`
/// shows this device `removed`. Kills: a removed device that reaches the
/// confirmation or the signature, an error
/// text of the CLI's own in place of the typed error of the `sdk` (the
/// exhaustive match of `commands/error.rs`), a row that says `revoked` for the
/// own key.
fn a_removed_device_is_refused_with_the_typed_error_before_the_question() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    remove_at_the_node(&fixture, &fixture.second_profile);
    let version = served_list(&fixture).version();

    let run = revoke(
        &fixture.second_profile,
        &fixture.address,
        known.a_id,
        &format!("{PASSWORD}\n"),
        Input::Closed,
    );

    run.expect_code(1).expect_no_secret(&fixture);
    assert!(
        run.stderr.contains(&SdkError::OwnDeviceRemoved.to_string()),
        "the typed error of the sdk: {}",
        run.stderr
    );
    assert!(
        !run.stderr.contains(QUESTION_START) && !run.stderr.contains(NOT_YES),
        "refused before the question: {}",
        run.stderr
    );
    assert_served(&fixture, version, &[&known.b_key]);
    assert_listed(&fixture, &known.a_key);

    let listed = devices(&fixture.second_profile, PASSWORD);
    listed.expect_code(0);
    let mut rows = rows_of(&listed.stdout);
    rows.sort_unstable();
    let mut expected = [
        row(known.a_id, &known.a_fingerprint(), "active", false),
        row(known.b_id, &known.b_fingerprint(), "removed", true),
    ];
    expected.sort_unstable();
    assert_eq!(rows, expected, "stdout: {}", listed.stdout);
}

/// T3. The password of the open is not the password of the revocation: after
/// `password`, `yes` and the end of input the command has no password line and
/// stops with nothing signed; the same holds when the profile was opened from
/// `--password-file` (which only opens). The control: the file and then `yes` and
/// a typed password revoke. Kills: `Profile::authorize` fed the open password or
/// the file, a password read before the answer, a retry loop that asks again.
fn the_password_of_the_open_never_confirms_the_revocation(fixture: &Fixture, known: &Known) {
    let version = served_list(fixture).version();
    let file = fixture.directory.path().join("device-password");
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
    typed_once.expect_code(1).expect_no_secret(fixture);
    assert!(
        typed_once.stderr.contains("pigeon-cli:"),
        "{}",
        typed_once.stderr
    );
    assert_served(fixture, version, &[]);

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
    from_file.expect_code(1).expect_no_secret(fixture);
    assert!(
        from_file.stderr.contains("pigeon-cli:"),
        "{}",
        from_file.stderr
    );
    assert_served(fixture, version, &[]);
    assert_listed(fixture, &known.b_key);

    let control = run(
        &arguments,
        &format!("yes\n{PASSWORD}\n"),
        Input::Closed,
        "warn",
    );
    control.expect_code(0).expect_no_secret(fixture);
    assert_served(fixture, version + 1, &[&known.b_key]);
}

/// The gate of `revoke-device` through the real binary: a wrong password, the
/// open password and a removed device each sign nothing. The first two share an
/// account, because the control of the second revokes its sibling.
#[test]
fn revoke_device_signs_nothing_for_a_wrong_password_the_open_password_or_a_removed_device() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    a_wrong_password_at_the_confirmation_signs_nothing_and_prints_no_password(&fixture, &known);
    the_password_of_the_open_never_confirms_the_revocation(&fixture, &known);
    a_removed_device_is_refused_with_the_typed_error_before_the_question();
}
