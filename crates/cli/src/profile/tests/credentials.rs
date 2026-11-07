// SPDX-License-Identifier: AGPL-3.0-only
//! `unlock` and `change-password` (flows F04 and F05, card PS-023) at the level
//! of the command functions: real profiles, the real Argon2id, scripted standard
//! input. The unit-test machine has no session bus, so these profiles are on tier
//! T2; the T1 path of the same commands is proven by the F04 flow against the
//! sidecar (`e2e/flows/f04_unlock_with_factor`) and by the SDK tests of
//! `Profile::change_password`.

use pigeon_crypto::error::LocalProtectionError;

use super::*;
use crate::{
    args::ChangePasswordArgs,
    profile::credentials::{UNLOCKED_PASSWORD_ONLY, unlocked_line},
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
    )
    .is_ok()
}

fn is_wrong_password_or_factor(result: &Result<impl Sized, CommandError>) -> bool {
    matches!(
        result,
        Err(CommandError::Profile(ProfileError::Protection(
            LocalProtectionError::WrongPasswordOrFactor
        )))
    )
}

#[test]
fn unlock_says_password_only_for_a_profile_without_a_key_store() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);

    let line = unlock_command(
        &args(&directory, None),
        &mut from_stdin(&format!("{PASSWORD}\n"), true),
    );

    assert_eq!(line.unwrap(), UNLOCKED_PASSWORD_ONLY);
}

#[test]
fn unlock_refuses_a_wrong_password_with_the_one_error_of_a_wrong_factor() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);

    let refused = unlock_command(
        &args(&directory, None),
        &mut from_stdin("not the password\n", true),
    );

    assert!(is_wrong_password_or_factor(&refused));
}

#[test]
fn unlock_names_the_tier_the_key_file_names() {
    assert_eq!(
        unlocked_line(KeyProtection::OsKeychain),
        "profile unlocked: key protection os-keychain"
    );
    assert_eq!(
        unlocked_line(KeyProtection::PasswordOnly),
        "profile unlocked: key protection password-only"
    );
}

#[test]
fn change_password_takes_the_current_and_the_new_password_from_two_lines() {
    let _lock = exclusive_memory_lock();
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
    let _lock = exclusive_memory_lock();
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
    );

    assert!(is_wrong_password_or_factor(&refused));
}

#[test]
fn change_password_reads_the_new_password_from_its_file() {
    let _lock = exclusive_memory_lock();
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
    let _lock = exclusive_memory_lock();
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
    let _lock = exclusive_memory_lock();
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
    let _lock = exclusive_memory_lock();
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
    assert!(matches!(
        refused,
        Err(CommandError::Profile(ProfileError::Password(_)))
    ));
    assert!(opens_with(&directory, PASSWORD));
}

#[test]
fn on_a_terminal_the_new_password_is_asked_twice_without_echo_and_a_typo_changes_nothing() {
    let _lock = exclusive_memory_lock();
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
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    made_profile(&directory);
    let before = key_file_bytes(&directory);
    let new_file = directory.path().join("new-password");
    crate::test_files::write(&new_file, format!("{NEW_PASSWORD}\n")).unwrap();
    crate::test_files::set_permissions(&new_file, std::fs::Permissions::from_mode(0o644)).unwrap();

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
