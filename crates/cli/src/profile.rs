// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of this device, opened for one run of `send` or `receive`.
//!
//! The password comes from the first line of `--password-file` or, when that
//! flag is absent, from the first line of standard input (an interim until the
//! no-echo prompt of PS-408). It goes to the `sdk` as bytes in a buffer that is
//! wiped when dropped, and is never logged.

use std::{fs::File, path::Path, sync::Arc};

use pigeon_sdk::{DeviceState, Profile};

use crate::{
    args::ProfileArgs,
    commands::CommandError,
    input::{Input, read_first_line},
};

/// Opens, or creates, the profile of `args` and returns the state of this
/// device: its registration id and its authentication key.
///
/// Argon2id takes about a second and 256 MiB, so this runs before the async
/// runtime exists.
///
/// # Errors
/// [`CommandError::Profile`] for a wrong password or a damaged profile;
/// [`CommandError::File`] and [`CommandError::Input`] when the password file
/// cannot be read.
pub fn open_device(args: &ProfileArgs, input: &Input) -> Result<Arc<DeviceState>, CommandError> {
    let from_file;
    let password: &[u8] = match &args.password_file {
        Some(path) => {
            from_file = read_password_file(path)?;
            &from_file
        }
        None => input.password().ok_or(CommandError::NoPassword)?,
    };
    let profile = Profile::open_or_create(&args.profile, password, input.seed())?;
    tracing::info!("profile opened");
    Ok(Arc::clone(profile.device()))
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
            &from_stdin(&format!("{PASSWORD}\n{SEED}\nm"), true),
        )
        .unwrap();
        let from_file = open_device(
            &args(&directory, Some(password_file)),
            &from_stdin(&format!("{SEED}\nm"), false),
        )
        .unwrap();

        assert_eq!(typed.registration_id(), from_file.registration_id());
        assert_eq!(
            typed.auth_key().public_key().unwrap().serialize(),
            from_file.auth_key().public_key().unwrap().serialize()
        );
    }

    #[test]
    fn a_missing_password_file_is_a_file_error_that_names_the_file_only() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("no-such-password");

        let error = open_device(
            &args(&directory, Some(missing.clone())),
            &from_stdin(&format!("{SEED}\nm"), false),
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
            &from_stdin(&format!("{PASSWORD}\n{SEED}\nm"), true),
        )
        .unwrap();

        let error = open_device(
            &args(&directory, None),
            &from_stdin(&format!("not it\n{SEED}\nm"), true),
        )
        .err()
        .unwrap();

        assert!(matches!(error, CommandError::Profile(_)));
        assert!(!error.to_string().contains("not it"));
    }

    #[test]
    fn without_a_password_line_or_file_there_is_no_password() {
        let directory = tempfile::tempdir().unwrap();

        let error = open_device(
            &args(&directory, None),
            &from_stdin(&format!("{SEED}\nm"), false),
        )
        .err()
        .unwrap();

        assert!(matches!(error, CommandError::NoPassword));
    }
}
