// SPDX-License-Identifier: AGPL-3.0-only
//! `unlock` and `change-password` (flows F04 and F05) at the level
//! of the command functions: real profiles, the real Argon2id at the test cost
//! of this crate's unit tests (`profile_environment`), scripted standard input.
//! The environment of the unit tests has no key store, so these profiles are on
//! tier T2; the T1 path of the same commands is proven by the F04 flow against the
//! sidecar (`e2e/flows/f04_unlock_with_factor`) and by the SDK tests of
//! `Profile::change_password`.

use pigeon_crypto::error::LocalProtectionError;
use pigeon_sdk::PasswordChanged;

use super::*;
use crate::{
    args::ChangePasswordArgs,
    failure,
    profile::credentials::{UNLOCKED_PASSWORD_ONLY, result_of_change, unlocked_line},
};

const NEW_PASSWORD: &str = "a different long passphrase 42";

fn change_args(
    directory: &tempfile::TempDir,
    password_file: Option<PathBuf>,
    new_password_file: Option<PathBuf>,
) -> ChangePasswordArgs {
    ChangePasswordArgs {
        profile: args(directory, password_file),
        new_password_file,
    }
}

fn key_file_bytes(directory: &tempfile::TempDir) -> Vec<u8> {
    std::fs::read(directory.path().join("profile.db.rootkey")).unwrap()
}

fn change(
    directory: &tempfile::TempDir,
    stdin: &mut Scripted,
    new_password_file: Option<PathBuf>,
) -> Result<(), CommandError> {
    change_password_command(
        &change_args(directory, None, new_password_file),
        stdin,
        &mut Vec::new(),
    )
}

fn opens_with(directory: &tempfile::TempDir, password: &str) -> bool {
    open_profile(
        &args(directory, None),
        &mut from_stdin(&format!("{password}\nm"), true),
        Needs::ProfileOnly,
    )
    .is_ok()
}

fn is_wrong_password_or_factor(result: &Result<impl Sized, CommandError>) -> bool {
    matches!(
        result,
        Err(CommandError::Profile(ProfileError::Protection(cause)))
            if cause.to_string() == LocalProtectionError::WrongPasswordOrFactor.to_string()
    )
}

#[test]
fn unlock_says_password_only_for_a_profile_without_a_key_store() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);

    let line = unlock_command(
        &args(&directory, None),
        &mut Scripted::piped(format!("{PASSWORD}\n").as_bytes()),
    );

    assert_eq!(line.unwrap(), UNLOCKED_PASSWORD_ONLY);
}

#[test]
fn unlock_reads_the_password_line_and_leaves_the_rest_of_standard_input() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);
    let mut stdin = Scripted::piped(format!("{PASSWORD}\nnot for unlock").as_bytes());

    unlock_command(&args(&directory, None), &mut stdin).unwrap();

    assert_eq!(stdin.rest(), b"not for unlock");
}

#[test]
fn unlock_on_a_missing_profile_is_refused_before_standard_input_is_read() {
    let directory = tempfile::tempdir().unwrap();
    let mut stdin = Scripted::piped(format!("{PASSWORD}\n").as_bytes());

    let refused = unlock_command(&args(&directory, None), &mut stdin);

    assert!(
        matches!(&refused, Err(CommandError::NoProfile { profile }) if profile.ends_with("profile.db")),
        "{refused:?}"
    );
    assert!(stdin.echoes.is_empty(), "no line was asked for");
    assert_eq!(stdin.rest(), format!("{PASSWORD}\n").as_bytes());
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none(),
        "nothing was made"
    );
}

#[test]
fn change_password_on_a_missing_profile_is_refused_before_standard_input_is_read() {
    let directory = tempfile::tempdir().unwrap();
    let lines = format!("{PASSWORD}\n{NEW_PASSWORD}\n");
    let mut stdin = Scripted::piped(lines.as_bytes());

    let refused = change(&directory, &mut stdin, None);

    assert!(
        matches!(&refused, Err(CommandError::NoProfile { profile }) if profile.ends_with("profile.db")),
        "{refused:?}"
    );
    assert!(stdin.echoes.is_empty(), "no line was asked for");
    assert_eq!(stdin.rest(), lines.as_bytes());
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none(),
        "nothing was made"
    );
}

#[test]
fn unlock_with_a_password_file_reads_no_standard_input_at_all() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);
    let password_file = directory.path().join("password");
    private_file(&password_file, &format!("{PASSWORD}\n"));
    let mut stdin = Scripted::piped(b"left alone");

    let line = unlock_command(&args(&directory, Some(password_file)), &mut stdin);

    assert_eq!(line.unwrap(), UNLOCKED_PASSWORD_ONLY);
    assert_eq!(stdin.rest(), b"left alone");
}

#[test]
fn unlock_refuses_a_password_typed_on_a_terminal_that_would_show_it() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);

    let refused = unlock_command(&args(&directory, None), &mut Scripted::terminal(b"x\n"));

    assert!(matches!(
        refused,
        Err(CommandError::Input(
            crate::input::InputError::PasswordOnTerminal
        ))
    ));
}

#[test]
fn unlock_refuses_a_wrong_password_with_the_one_error_of_a_wrong_factor() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);

    let refused = unlock_command(
        &args(&directory, None),
        &mut Scripted::piped(b"not the password\n"),
    );

    assert!(is_wrong_password_or_factor(&refused));
}

#[test]
fn unlock_names_the_level_of_the_wrap_that_opened() {
    assert_eq!(
        unlocked_line(ProtectionLevel::SystemLogin),
        "profile unlocked: key protection os-keychain"
    );
    assert_eq!(
        unlocked_line(ProtectionLevel::PasswordOnly),
        "profile unlocked: key protection password-only"
    );
    assert_eq!(
        unlocked_line(ProtectionLevel::Hardware),
        "profile unlocked: key protection of another kind",
        "a level without a name of its own claims nothing more"
    );
}

#[test]
fn change_password_takes_the_current_and_the_new_password_from_two_lines() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);

    change(
        &directory,
        &mut Scripted::piped(format!("{PASSWORD}\n{NEW_PASSWORD}\n").as_bytes()),
        None,
    )
    .unwrap();

    assert!(opens_with(&directory, NEW_PASSWORD));
}

#[test]
fn after_a_change_the_old_password_opens_nothing() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);
    change(
        &directory,
        &mut Scripted::piped(format!("{PASSWORD}\n{NEW_PASSWORD}\n").as_bytes()),
        None,
    )
    .unwrap();

    let refused = open_profile(
        &args(&directory, None),
        &mut from_stdin(&format!("{PASSWORD}\nm"), true),
        Needs::ProfileOnly,
    );

    assert!(is_wrong_password_or_factor(&refused));
}

#[test]
fn change_password_reads_the_new_password_from_its_file() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);
    let new_file = directory.path().join("new-password");
    private_file(&new_file, &format!("{NEW_PASSWORD}\nignored\n"));

    change(
        &directory,
        &mut Scripted::piped(format!("{PASSWORD}\n").as_bytes()),
        Some(new_file),
    )
    .unwrap();

    assert!(opens_with(&directory, NEW_PASSWORD));
}

#[test]
fn a_wrong_current_password_leaves_the_key_file_as_it_was() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);
    let before = key_file_bytes(&directory);

    let refused = change(
        &directory,
        &mut Scripted::piped(format!("not the password\n{NEW_PASSWORD}\n").as_bytes()),
        None,
    );

    assert!(is_wrong_password_or_factor(&refused));
    assert_eq!(key_file_bytes(&directory), before);
    assert!(opens_with(&directory, PASSWORD));
}

#[test]
fn a_missing_new_password_line_leaves_the_key_file_as_it_was() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);
    let before = key_file_bytes(&directory);

    let refused = change(
        &directory,
        &mut Scripted::piped(format!("{PASSWORD}\n").as_bytes()),
        None,
    );

    assert!(matches!(refused, Err(CommandError::Input(_))));
    assert_eq!(key_file_bytes(&directory), before);
}

#[test]
fn an_empty_new_password_is_refused_and_the_old_password_still_opens() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);

    let refused = change(
        &directory,
        &mut Scripted::piped(format!("{PASSWORD}\n\n").as_bytes()),
        None,
    );

    // The open that proved the current password may raise the Argon2id cost and
    // store the raised wrap (ADR 0002 section 2.5), as every unlock does, so the
    // key file is compared by what opens it, not by its bytes.
    let error = refused.unwrap_err();
    assert!(
        matches!(
            error,
            CommandError::PasswordUnchanged(ProfileError::Password(_))
        ),
        "{error:?}"
    );
    assert_eq!(
        failure::lines(&error),
        [
            "the password was not changed; the old password is still the one to use: the password \
             is empty"
        ]
    );
    assert!(opens_with(&directory, PASSWORD));
}

#[test]
fn a_change_that_was_not_confirmed_says_to_try_the_new_password_first() {
    let told = result_of_change(Ok(PasswordChanged::NotConfirmed));

    let error = told.expect_err("a change that was not confirmed is no success");
    assert!(
        matches!(error, CommandError::PasswordChangeNotConfirmed),
        "{error:?}"
    );
    assert_eq!(
        failure::lines(&error),
        [
            "the change of the password could not be confirmed: try the new password first; if it \
             does not open the profile, use the old one, and keep both until one of them does"
        ]
    );
}

#[test]
fn on_a_terminal_the_new_password_is_asked_twice_without_echo_and_a_typo_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);
    let before = key_file_bytes(&directory);
    let mut stdin = Scripted::terminal(format!("{PASSWORD}\n{NEW_PASSWORD}\nanother\n").as_bytes());
    let mut notes = Vec::new();

    let refused =
        change_password_command(&change_args(&directory, None, None), &mut stdin, &mut notes);

    assert!(matches!(refused, Err(CommandError::PasswordMismatch)));
    assert_eq!(stdin.echoes, [Echo::Hidden; 3]);
    assert_eq!(key_file_bytes(&directory), before);
}

#[test]
fn a_new_password_file_that_others_can_read_is_refused_before_the_profile_is_opened() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);
    let before = key_file_bytes(&directory);
    let new_file = directory.path().join("new-password");
    pigeon_test_support::files::write(&new_file, format!("{NEW_PASSWORD}\n")).unwrap();
    pigeon_test_support::files::set_permissions(&new_file, std::fs::Permissions::from_mode(0o644))
        .unwrap();

    let refused = change(
        &directory,
        &mut Scripted::piped(format!("{PASSWORD}\n").as_bytes()),
        Some(new_file),
    );

    assert!(matches!(
        refused,
        Err(CommandError::PasswordFileNotPrivate { .. })
    ));
    assert_eq!(key_file_bytes(&directory), before);
}
