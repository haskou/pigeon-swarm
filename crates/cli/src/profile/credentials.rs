// SPDX-License-Identifier: AGPL-3.0-only
//! The two commands that work on the credentials of a profile and contact no
//! node: `unlock` (flow F04) and `change-password` (flow F05), card PS-023.
//!
//! `unlock` opens the profile the way every command does (the password and,
//! on a profile protected by the system key store, its factor, by the kind of the
//! key file: the SDK decides, ADR 0008 section 2.7 rule 4) and says how its key is
//! protected. `change-password` proves the current password and factor again and
//! replaces the wrap in the key file; the profile, its key and the key store item
//! stay as they are. Neither writes a password, a factor or a seed anywhere:
//! the secrets live in buffers that are wiped when dropped.

use std::{io::Write, path::Path};

use pigeon_platform::terminal::{Echo, SecretLines};
use pigeon_sdk::{Profile, profile::KeyProtection};
use zeroize::Zeroizing;

use super::{
    existing_profile_password, notice_reporter, open_with_password, prompt, read_password_file,
};
use crate::{
    args::{ChangePasswordArgs, ProfileArgs},
    commands::CommandError,
    input::{Input, read_password_line},
};

/// The line `unlock` prints on standard output for a profile protected by the
/// password and the system key store (tier T1, ADR 0008 section 2.3).
pub const UNLOCKED_OS_KEYCHAIN: &str = "profile unlocked: key protection os-keychain";

/// The line `unlock` prints on standard output for a profile protected by the
/// password alone (tier T2).
pub const UNLOCKED_PASSWORD_ONLY: &str = "profile unlocked: key protection password-only";

/// The line `unlock` prints for a tier this build has no name for.
pub const UNLOCKED_OTHER: &str = "profile unlocked: key protection of another kind";

/// The line `change-password` prints on standard output once the new wrap is
/// stored.
pub const PASSWORD_CHANGED: &str = "password changed";

/// The line `unlock` prints for a profile protected as `protection`, as its key
/// file names it.
#[must_use]
pub const fn unlocked_line(protection: KeyProtection) -> &'static str {
    match protection {
        KeyProtection::OsKeychain => UNLOCKED_OS_KEYCHAIN,
        KeyProtection::PasswordOnly => UNLOCKED_PASSWORD_ONLY,
        _ => UNLOCKED_OTHER,
    }
}

/// `unlock`: opens the profile of `args` with the password (and the factor, by
/// the kind of its key file), reports its pending own-device notices as every
/// unlock does, and returns the line to print on standard output.
///
/// # Errors
/// As [`super::unlock_profile`]: a wrong password or factor (one error), a key
/// store that cannot answer now or lost the key (the caller prints the retry or
/// restore text of the error class), a path without a profile, a damaged one.
pub fn unlock_command(args: &ProfileArgs, input: &mut Input) -> Result<&'static str, CommandError> {
    let profile = super::unlock_profile(args, input)?;
    let mut notices = notice_reporter(&profile)?;
    notices.report();
    Ok(unlocked_line(profile.key_protection()?))
}

/// `change-password`: reads the current password and the new one, opens the
/// profile with the current one and replaces its wrap with one under the new.
///
/// Both secrets are read before the profile is opened, so a script feeds two
/// lines; on a terminal they are asked without echo, the new one twice. Nothing
/// is written unless the current password (and the factor) is right and the new
/// password can be set.
///
/// # Errors
/// [`CommandError::File`], [`CommandError::PasswordFileNotPrivate`] and
/// [`CommandError::Input`] when a password cannot be read;
/// [`CommandError::PasswordMismatch`] when the two entries of the new password
/// differ; [`CommandError::Profile`] for a wrong current password or factor, a
/// new password that cannot be set, a key store that cannot answer now or lost
/// the key, or a key file that cannot be written.
pub fn change_password_command(
    args: &ChangePasswordArgs,
    stdin: &mut impl SecretLines,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    let current = existing_profile_password(&args.profile, stdin, notes)?;
    let new = new_password(args.new_password_file.as_deref(), stdin, notes)?;
    let mut profile: Profile = open_with_password(&args.profile.profile, &current)?;
    profile.change_password(&current, &new)?;
    tracing::info!("password changed");
    Ok(())
}

/// The new password: the first line of `file`, or the next line of standard
/// input; on a terminal it is asked twice, without echo, and the two entries
/// must match (as for a new profile: a typo here would lock the user out).
fn new_password(
    file: Option<&Path>,
    stdin: &mut impl SecretLines,
    notes: &mut impl Write,
) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    if let Some(path) = file {
        return read_password_file(path);
    }
    if !stdin.is_terminal() {
        return Ok(read_password_line(stdin, Echo::Hidden)?);
    }
    let new = prompt(stdin, notes, "New password: ")?;
    let again = prompt(stdin, notes, "Repeat the new password: ")?;
    if new.as_slice() != again.as_slice() {
        return Err(CommandError::PasswordMismatch);
    }
    Ok(new)
}
