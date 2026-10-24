// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of this device, opened for one run of `send` or `receive`, or
//! created by `create-identity`.
//!
//! The password comes from the first line of `--password-file` or, when that
//! flag is absent, from the first line of standard input (an interim until the
//! no-echo prompt of PS-408). It goes to the `sdk` as bytes in a buffer that is
//! wiped when dropped, and is never logged.

use std::{fs::File, io::BufRead, path::Path, sync::Arc};

use pigeon_sdk::{DeviceState, Profile};
use zeroize::Zeroizing;

use crate::{
    args::ProfileArgs,
    commands::CommandError,
    input::{Input, read_first_line, read_password_line},
};

/// Opens, or creates, the profile of `args` and returns the state of this
/// device: its registration id and its authentication key.
///
/// Argon2id takes about a second and 256 MiB, so this runs before the async
/// runtime exists.
///
/// The password line of `input` is wiped as soon as the profile call returns,
/// whether it opened or not (PS-417): the password is not needed afterwards,
/// and the run that follows can last hours. A password from `--password-file`
/// is in its own buffer, wiped when this function returns.
///
/// # Errors
/// [`CommandError::Profile`] for a wrong password or a damaged profile;
/// [`CommandError::File`] and [`CommandError::Input`] when the password file
/// cannot be read.
pub fn open_device(
    args: &ProfileArgs,
    input: &mut Input,
) -> Result<Arc<DeviceState>, CommandError> {
    let from_file;
    let password: &[u8] = match &args.password_file {
        Some(path) => {
            from_file = read_password_file(path)?;
            &from_file
        }
        None => input.password().ok_or(CommandError::NoPassword)?,
    };
    let opened = Profile::open_or_create(&args.profile, password, input.seed());
    input.wipe_password();
    let profile = opened?;
    tracing::info!("profile opened");
    Ok(Arc::clone(profile.device()))
}

/// The password of the profile that `create-identity` makes: the first line of
/// `--password-file` or, without that flag, the first line of `stdin`, read
/// before the seed is made. Then the profile is checked: it must not exist and
/// the password must be one that can be set, so the user is not shown a seed
/// that no profile can then hold.
///
/// # Errors
/// [`CommandError::File`] and [`CommandError::Input`] when the password cannot
/// be read; [`CommandError::Profile`] when the profile exists or the password
/// cannot be set.
pub fn new_profile_password(
    args: &ProfileArgs,
    stdin: &mut impl BufRead,
) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    let password = match &args.password_file {
        Some(path) => read_password_file(path)?,
        None => read_password_line(stdin)?,
    };
    Profile::check_new(&args.profile, &password)?;
    Ok(password)
}

fn read_password_file(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, CommandError> {
    let file = File::open(path).map_err(|source| CommandError::File {
        path: path.display().to_string(),
        source,
    })?;
    Ok(read_first_line(file)?)
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{File, OpenOptions},
        path::PathBuf,
    };

    use super::*;
    use crate::input::read_input;

    const SEED: &str = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    const PASSWORD: &str = "unit test password";

    /// Serializes the 256 MiB Argon2 matrices across test processes (the same
    /// lock file as `pigeon-crypto`'s tests, handbook "Toolchain").
    fn exclusive_memory_lock() -> File {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(std::env::temp_dir().join("pigeon-crypto-argon2-heavy.lock"))
            .unwrap();
        file.lock().unwrap();
        file
    }

    fn args(directory: &tempfile::TempDir, password_file: Option<PathBuf>) -> ProfileArgs {
        ProfileArgs {
            profile: directory.path().join("profile.db"),
            password_file,
        }
    }

    fn from_stdin(text: &str, password_first: bool) -> Input {
        read_input(text.as_bytes(), password_first).unwrap()
    }

    #[test]
    fn a_password_on_standard_input_and_the_same_one_in_a_file_open_the_same_device() {
        let _lock = exclusive_memory_lock();
        let directory = tempfile::tempdir().unwrap();
        let password_file = directory.path().join("password");
        std::fs::write(&password_file, format!("{PASSWORD}\nignored second line\n")).unwrap();

        let typed = open_device(
            &args(&directory, None),
            &mut from_stdin(&format!("{PASSWORD}\n{SEED}\nm"), true),
        )
        .unwrap();
        let from_file = open_device(
            &args(&directory, Some(password_file)),
            &mut from_stdin(&format!("{SEED}\nm"), false),
        )
        .unwrap();

        assert_eq!(typed.registration_id(), from_file.registration_id());
        assert_eq!(
            typed.auth_key().public_key().unwrap().serialize(),
            from_file.auth_key().public_key().unwrap().serialize()
        );
    }

    #[test]
    fn the_password_line_is_wiped_once_the_profile_is_open_but_the_seed_stays() {
        let _lock = exclusive_memory_lock();
        let directory = tempfile::tempdir().unwrap();
        let mut input = from_stdin(&format!("{PASSWORD}\n{SEED}\nthe message"), true);

        open_device(&args(&directory, None), &mut input).unwrap();

        assert_eq!(input.password(), None);
        assert_eq!(input.seed(), SEED.as_bytes());
        assert_eq!(input.message(), b"the message");
    }

    #[test]
    fn the_password_line_is_wiped_when_the_profile_refuses_it_too() {
        let _lock = exclusive_memory_lock();
        let directory = tempfile::tempdir().unwrap();
        open_device(
            &args(&directory, None),
            &mut from_stdin(&format!("{PASSWORD}\n{SEED}\nm"), true),
        )
        .unwrap();
        let mut input = from_stdin(&format!("not it\n{SEED}\nm"), true);

        let error = open_device(&args(&directory, None), &mut input)
            .err()
            .unwrap();

        assert!(matches!(error, CommandError::Profile(_)));
        assert_eq!(input.password(), None);
    }

    #[test]
    fn the_password_of_a_new_profile_comes_from_standard_input_before_the_seed_question() {
        let directory = tempfile::tempdir().unwrap();
        let mut stdin = &b"the new password\nabcd\n"[..];

        let password = new_profile_password(&args(&directory, None), &mut stdin).unwrap();

        assert_eq!(password.as_slice(), b"the new password");
        assert_eq!(stdin, b"abcd\n", "the group answer is left unread");
    }

    #[test]
    fn the_password_of_a_new_profile_can_come_from_a_file() {
        let directory = tempfile::tempdir().unwrap();
        let password_file = directory.path().join("password");
        std::fs::write(&password_file, "from the file\nsecond line\n").unwrap();
        let mut stdin = &b"abcd\n"[..];

        let password =
            new_profile_password(&args(&directory, Some(password_file)), &mut stdin).unwrap();

        assert_eq!(password.as_slice(), b"from the file");
        assert_eq!(stdin, b"abcd\n", "standard input is not read");
    }

    #[test]
    fn a_new_profile_is_refused_over_an_existing_one_before_anything_else() {
        let _lock = exclusive_memory_lock();
        let directory = tempfile::tempdir().unwrap();
        open_device(
            &args(&directory, None),
            &mut from_stdin(&format!("{PASSWORD}\n{SEED}\nm"), true),
        )
        .unwrap();

        let error = new_profile_password(&args(&directory, None), &mut &b"another password\n"[..])
            .err()
            .unwrap();

        assert!(matches!(
            error,
            CommandError::Profile(pigeon_sdk::ProfileError::AlreadyExists)
        ));
        assert!(!error.to_string().contains("another password"));
    }

    #[test]
    fn a_missing_password_file_is_a_file_error_that_names_the_file_only() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("no-such-password");

        let error = open_device(
            &args(&directory, Some(missing.clone())),
            &mut from_stdin(&format!("{SEED}\nm"), false),
        )
        .err()
        .unwrap();

        assert!(matches!(error, CommandError::File { .. }));
        assert!(error.to_string().contains(&missing.display().to_string()));
    }

    #[test]
    fn a_wrong_password_is_a_profile_error() {
        let _lock = exclusive_memory_lock();
        let directory = tempfile::tempdir().unwrap();
        open_device(
            &args(&directory, None),
            &mut from_stdin(&format!("{PASSWORD}\n{SEED}\nm"), true),
        )
        .unwrap();

        let error = open_device(
            &args(&directory, None),
            &mut from_stdin(&format!("not it\n{SEED}\nm"), true),
        )
        .err()
        .unwrap();

        assert!(matches!(error, CommandError::Profile(_)));
        assert!(!error.to_string().contains("not it"));
    }

    #[test]
    fn the_seed_of_another_account_is_a_profile_error_that_does_not_echo_it() {
        let _lock = exclusive_memory_lock();
        let directory = tempfile::tempdir().unwrap();
        let other_seed = "0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
        open_device(
            &args(&directory, None),
            &mut from_stdin(&format!("{PASSWORD}\n{SEED}\nm"), true),
        )
        .unwrap();

        let error = open_device(
            &args(&directory, None),
            &mut from_stdin(&format!("{PASSWORD}\n{other_seed}\nm"), true),
        )
        .err()
        .unwrap();

        assert!(matches!(
            error,
            CommandError::Profile(pigeon_sdk::ProfileError::AccountMismatch)
        ));
        let shown = error.to_string();
        assert!(shown.contains("another account"), "{shown}");
        assert!(!shown.contains(other_seed) && !shown.contains(SEED));
    }

    #[test]
    fn without_a_password_line_or_file_there_is_no_password() {
        let directory = tempfile::tempdir().unwrap();

        let error = open_device(
            &args(&directory, None),
            &mut from_stdin(&format!("{SEED}\nm"), false),
        )
        .err()
        .unwrap();

        assert!(matches!(error, CommandError::NoPassword));
    }
}
