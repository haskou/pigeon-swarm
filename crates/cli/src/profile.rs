// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of this device, opened for one run of `send` or `receive`, or
//! created by `create-identity` or `recover`.
//!
//! The password comes from the first line of `--password-file` or, when that
//! flag is absent, from the first line of standard input. `create-identity`
//! asks for it twice, without echo, when standard input is a terminal. It goes
//! to the `sdk` as bytes in a buffer that is wiped when dropped, and is never
//! logged.

use std::{fs::File, io::Write, path::Path};

use pigeon_platform::{
    key_files::owner_only_refusal,
    terminal::{Echo, SecretLines},
};
use pigeon_sdk::{
    FirstPublication, Profile, ProfileError, RecoveryError,
    new_device_draft::ProfileEnvironment,
    profile::{FirstRunChoice, KeyStoreClass, ProtectionLevel, UnlockRefusal},
};
use zeroize::Zeroizing;

use crate::{
    args::ProfileArgs,
    commands::CommandError,
    input::{Input, read_first_line, read_password_line, read_seed_line},
    notices::NoticeReporter,
};

/// Opens the profile of `args` with the password alone and returns the state of
/// this device (its registration id, its device id and the seed the profile
/// keeps sealed in itself) and the vault of the sealed keys of its mailboxes,
/// which is the profile itself, with the reporter of the own-device notices.
///
/// No seed is read from anywhere: the account is the one the profile is bound
/// to, so a run cannot be pointed at another account. A path without a profile
/// is refused, nothing is created; the commands that make a profile are
/// `create-identity` and `recover`.
///
/// Argon2id takes about a second and 256 MiB, so this runs before the async
/// runtime exists.
///
/// The password line of `input` is wiped as soon as the profile call returns,
/// whether it opened or not: the password is not needed afterwards, and the
/// run that follows can last hours. A password from `--password-file` is in
/// its own buffer, wiped when this function returns.
///
/// The reporter is made here, before the profile moves into the vault: its
/// first event is the report of the pending notices (ADR 0027 section 2.4).
///
/// `needs` is what the command asks of the account of the profile; there is no default, so a
/// new command chooses (see [`Needs`]).
///
/// # Errors
/// [`CommandError::Profile`] for a wrong password, a path without a profile or
/// a damaged profile (a missing record included); [`CommandError::File`] and
/// [`CommandError::Input`] when the password file cannot be read; the refusals of `needs`.
pub fn open_profile(
    args: &ProfileArgs,
    input: &mut Input,
    needs: Needs,
) -> Result<(Profile, NoticeReporter), CommandError> {
    let profile = unlock_profile(args, input, needs)?;
    let notices = notice_reporter(&profile)?;
    Ok((profile, notices))
}

/// Opens the profile of `args` with the password alone, as [`open_profile`]
/// does, and returns it whole: `answer-change` needs the profile itself, not
/// its vault.
///
/// # Errors
/// As [`open_profile`].
pub fn unlock_profile(
    args: &ProfileArgs,
    input: &mut Input,
    needs: Needs,
) -> Result<Profile, CommandError> {
    let from_file;
    let password: &[u8] = match &args.password_file {
        Some(path) => {
            from_file = read_password_file(path)?;
            &from_file
        }
        None => input.password().ok_or(CommandError::NoPassword)?,
    };
    let opened = open_with_password(&args.profile, password, needs);
    input.wipe_password();
    opened
}

/// Opens the profile at `path` with `password`, prints the T2 banner of a
/// profile that has one, and maps the refusals of the SDK to the errors of the
/// commands. The one place a command opens a profile with a password it holds.
///
/// Then it reads how far the first publication of the account came and acts on `needs`, in this
/// one place: a command that is not told what it needs does not compile.
///
/// # Errors
/// As [`unlock_profile`], less the password sources.
fn open_with_password(path: &Path, password: &[u8], needs: Needs) -> Result<Profile, CommandError> {
    let opened = Profile::open_existing_in(path, password, &profile_environment());
    let profile = opened.map_err(|error| match error {
        ProfileError::ListingUnconfirmed => CommandError::ProfileUnconfirmed {
            profile: path.to_path_buf(),
        },
        other => CommandError::Profile(other),
    })?;
    tracing::info!("profile opened");
    if let Some(note) = open_note(profile.protection().level()) {
        eprintln!("pigeon-cli: {note}");
    }
    check_first_publication(&profile, needs)?;
    Ok(profile)
}

/// What a command asks of the account of the profile it opens, chosen at every open with no
/// default (ADR 0014 section 2.13). The first publication is read from the profile, never from
/// the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Needs {
    /// The command talks to a node (it sends, receives, links, signs or publishes): a profile
    /// whose first records no node confirmed, or that never signed them, is refused at the open,
    /// before any connection, and nothing is sent.
    ConfirmedAccount,
    /// The command reads or changes the profile and contacts no node: the profile opens, and one
    /// line on standard error says that its first records are not confirmed.
    ProfileOnly,
    /// `resend-first-publication`: the profile opens as it is and the command reports the state
    /// itself.
    Resend,
}

/// Acts on `needs` for the state of the first publication of `profile`.
fn check_first_publication(profile: &Profile, needs: Needs) -> Result<(), CommandError> {
    let state = profile.first_publication()?;
    match (needs, state) {
        (Needs::Resend, _) | (_, FirstPublication::Confirmed) => Ok(()),
        (Needs::ConfirmedAccount, FirstPublication::Unconfirmed { .. }) => {
            Err(CommandError::FirstPublicationUnconfirmed)
        }
        (Needs::ConfirmedAccount, FirstPublication::NotSigned) => {
            Err(CommandError::AccountNeverMade)
        }
        (Needs::ProfileOnly, FirstPublication::Unconfirmed { .. }) => {
            eprintln!("pigeon-cli: {UNCONFIRMED_NOTE}");
            Ok(())
        }
        (Needs::ProfileOnly, FirstPublication::NotSigned) => {
            eprintln!("pigeon-cli: {NEVER_SIGNED_NOTE}");
            Ok(())
        }
    }
}

/// The line of a command that opens a profile whose first records no node confirmed.
const UNCONFIRMED_NOTE: &str = "the first records of this profile were signed and kept, but no \
     node confirmed them: send them again with `resend-first-publication` and the same \
     --profile; the commands that talk to a node refuse this profile until then";

/// The line of a command that opens a profile that never signed its first records.
const NEVER_SIGNED_NOTE: &str = "this profile never signed its first records, so, as far as this \
     profile knows, no node holds this account: make an identity with `create-identity` on \
     another --profile path; the commands that talk to a node refuse this profile";

/// The environment of every profile entry this crate calls: the open of
/// `open_with_password`, the check of [`new_profile_password`], the creation
/// of `create-identity` and the recovery of `recover` (the candidate keeps it
/// for activate, resume, finish and give up). It is the one of the default
/// entries of the SDK ([`ProfileEnvironment::for_open`]), so a product build
/// reads and writes key files at the product Argon2id cost and no other (ADR
/// 0002 section 2.3). It names no cost: a product build of this crate has
/// none to give. The binary that the integration tests spawn is such a build.
#[cfg(not(test))]
pub(crate) fn profile_environment() -> ProfileEnvironment {
    ProfileEnvironment::for_open()
}

/// The environment of the unit tests of this crate: the product one at the
/// test cost of the same amendment (`m` = 16 MiB, `t` = 1), which only the
/// `test-support` feature of `pigeon-sdk` can name (a dev-only edge, ADR 0004
/// section 9). No variable, flag or file selects it: the `cfg(test)` build does.
#[cfg(test)]
pub(crate) fn profile_environment() -> ProfileEnvironment {
    ProfileEnvironment::for_open().test_cost()
}

/// The T1 notice of ADR 0008 section 2.3 (the table), shown once when a profile
/// is made on tier T1.
pub const T1_NOTICE: &str =
    "This device has no hardware key store. Your key is protected by your system login only.";

/// The persistent T2 banner of ADR 0008 section 2.3 (the table), shown when a
/// profile is made on tier T2 and at every open of one.
pub const T2_BANNER: &str = "No hardware or system key store protects this account. Your data depends on your password alone. Use a long password.";

/// What `--password-only` says before the profile exists: the T2 warning as a
/// condition (ADR 0008 section 2.3 rule 3), because a key store that answers by
/// then is still used.
pub const PASSWORD_ONLY_CHOICE: &str = "If the key store still does not answer, your password alone will protect this account. Use a long password.";

/// The retryable message of ADR 0008 section 2.3 rule 1: the key store cannot
/// answer now, and the user is not sent to the seed.
pub const RETRY_TEXT: &str = "The key store is not available right now; unlock it and try again";

/// The message of ADR 0008 section 2.3 rule 7 (b): the key store gives the key to
/// the build that stored it, not to this one, so unlocking the store does not help.
pub const ANOTHER_BUILD_TEXT: &str = "The key store refused this build; a profile opens with the build that made it, so keep its files as they are";

/// The key-loss message of ADR 0008 section 2.3 rule 1.
pub const RESTORE_TEXT: &str = "The device key is unavailable; restore from your seed";

/// What is said when a profile was just made at protection `level`: the T1
/// notice or the T2 banner (none for a level this build names no text for).
#[must_use]
pub const fn creation_note(level: ProtectionLevel) -> Option<&'static str> {
    match level {
        ProtectionLevel::SystemLogin => Some(T1_NOTICE),
        ProtectionLevel::PasswordOnly => Some(T2_BANNER),
        _ => None,
    }
}

/// What is said at every open of a profile at protection `level`: the T2
/// banner is persistent (ADR 0008 section 2.3 rule 6), the T1 notice is shown
/// once.
#[must_use]
pub const fn open_note(level: ProtectionLevel) -> Option<&'static str> {
    match level {
        ProtectionLevel::PasswordOnly => Some(T2_BANNER),
        _ => None,
    }
}

/// What is said when the caller chose the password-only tier for a store that
/// cannot answer (`--password-only`), because ADR 0008 section 2.3 rule 3 offers
/// the lower tier only with that tier's warning. The creation note names the
/// tier the profile got.
#[must_use]
pub const fn choice_note(choice: FirstRunChoice) -> Option<&'static str> {
    match choice {
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer => Some(PASSWORD_ONLY_CHOICE),
        FirstRunChoice::FollowSelection => None,
    }
}

/// The text of ADR 0008 section 2.3 for the first profile error in the source
/// chain of `error`: the one of another build for
/// [`UnlockRefusal::KeyOfAnotherBuild`], else the retry or the restore text of
/// its class ([`ProfileError::key_store_class`]), never chosen by its message;
/// `None` when no key-store failure is in the chain.
///
/// `recover` wraps its profile error in transparent variants
/// ([`CommandError::Recovery`], [`RecoveryError::Profile`]), which forward
/// `source()` to the inner error's source, so the walk never reaches the
/// [`ProfileError`] inside them: [`profile_error_of`] reads it by type.
#[must_use]
pub fn key_store_text(error: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    let error = profile_error_in(error)?;
    if error.unlock_refusal() == Some(UnlockRefusal::KeyOfAnotherBuild) {
        return Some(ANOTHER_BUILD_TEXT);
    }
    error.key_store_class().map(|class| match class {
        KeyStoreClass::Temporary => RETRY_TEXT,
        KeyStoreClass::KeyLost => RESTORE_TEXT,
    })
}

/// The first [`ProfileError`] in the source chain of `error`, read by type (see
/// [`key_store_text`]): the one walk every line chosen by the class of a profile
/// error goes through.
pub(crate) fn profile_error_in<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a ProfileError> {
    std::iter::successors(Some(error), |error| error.source()).find_map(profile_error_of)
}

/// The [`ProfileError`] that `error` is or directly holds: itself, or the one
/// inside a recovery error that is transparent to the source walk.
fn profile_error_of<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a ProfileError> {
    if let Some(profile) = error.downcast_ref::<ProfileError>() {
        return Some(profile);
    }
    let recovery = match error.downcast_ref::<CommandError>() {
        Some(CommandError::Recovery(recovery)) => Some(recovery),
        _ => error.downcast_ref::<RecoveryError>(),
    };
    match recovery {
        Some(RecoveryError::Profile(profile)) => Some(profile),
        _ => None,
    }
}

/// The reporter of the notices of a profile that was just opened.
///
/// # Errors
/// [`CommandError::Sdk`] if the pending notices cannot be read (a stored record that does not
/// decode), and [`CommandError::NoticeStreamTaken`] if the stream of the profile was taken
/// before: a freshly opened profile still holds it.
pub fn notice_reporter(profile: &Profile) -> Result<NoticeReporter, CommandError> {
    profile
        .own_device_events()?
        .map(NoticeReporter::new)
        .ok_or(CommandError::NoticeStreamTaken)
}

/// The password of the profile that `create-identity` makes: the first line of
/// `--password-file` or, without that flag, the password typed at a prompt, read
/// before the seed is made. Then the profile is checked: it must not exist and
/// the password must be one that can be set, so the user is not shown a seed
/// that no profile can then hold.
///
/// On a terminal the prompt is asked twice, without echo, and the two entries
/// must match. When standard input is a pipe or a file the password is one line
/// of it, as in a script: asking twice would only repeat the same line.
///
/// # Errors
/// [`CommandError::File`], [`CommandError::PasswordFileNotPrivate`] and
/// [`CommandError::Input`] when the password cannot be read;
/// [`CommandError::Prompt`] when the terminal fails or the user cancels;
/// [`CommandError::PasswordMismatch`] when the two entries differ;
/// [`CommandError::Profile`] when the profile exists, the password cannot be
/// set or, with [`FirstRunChoice::FollowSelection`], the key store cannot
/// answer now.
///
/// With `choice` the password-only choice, its warning ([`choice_note`]) is
/// written to `notes` before the password is read.
pub fn new_profile_password(
    args: &ProfileArgs,
    choice: FirstRunChoice,
    stdin: &mut impl SecretLines,
    notes: &mut impl Write,
) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    if let Some(note) = choice_note(choice) {
        writeln!(notes, "{note}")?;
    }
    let password = match &args.password_file {
        Some(path) => read_password_file(path)?,
        None => ask_new_password(stdin, notes)?,
    };
    Profile::check_new_in(
        &args.profile,
        &password,
        &profile_environment().with_first_run_choice(choice),
    )?;
    Ok(password)
}

/// The password of the profile that `recover --finish` and `recover --give-up`
/// open: the first line of `--password-file` or, without that flag, one
/// password read from standard input, without echo on a terminal. The profile
/// exists already, so it is asked once, and nothing is checked here: the SDK
/// unlocks the profile with it and refuses a wrong one before it signs anything.
///
/// # Errors
/// [`CommandError::File`], [`CommandError::PasswordFileNotPrivate`] and
/// [`CommandError::Input`] when the password cannot be read;
/// [`CommandError::Prompt`] when the terminal fails or the user cancels.
pub fn existing_profile_password(
    args: &ProfileArgs,
    stdin: &mut impl SecretLines,
    notes: &mut impl Write,
) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    if let Some(path) = &args.password_file {
        return read_password_file(path);
    }
    if stdin.is_terminal() {
        return prompt(stdin, notes, "Profile password: ");
    }
    Ok(read_password_line(stdin, Echo::Hidden)?)
}

/// Decides whether `recover` can run on this standard input: a terminal needs a
/// platform that reads a terminal without echo (`hidden_input_supported`, false
/// on a Windows console today). Without it the seed (and the password) would be
/// shown as typed, so the run is refused before it asks for either (spec section
/// 3.4 invariant 7); a pipe is always fine.
///
/// # Errors
/// [`CommandError::HiddenSeedUnsupported`] for a terminal that cannot be read
/// without echo.
pub fn check_seed_can_be_typed(
    stdin_is_terminal: bool,
    hidden_input_supported: bool,
) -> Result<(), CommandError> {
    if stdin_is_terminal && !hidden_input_supported {
        Err(CommandError::HiddenSeedUnsupported)
    } else {
        Ok(())
    }
}

/// The recovery seed of `recover`: one line, after the password. On a terminal
/// it is asked for without echo; from a pipe it is the next line.
///
/// # Errors
/// [`CommandError::Input`] when the line is missing or too long;
/// [`CommandError::Terminal`] when the terminal cannot be written.
pub fn read_recovery_seed(
    stdin: &mut impl SecretLines,
    notes: &mut impl Write,
) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    if stdin.is_terminal() {
        notes.write_all(b"Recovery seed: ")?;
        notes.flush()?;
    }
    let seed = read_seed_line(stdin);
    if stdin.is_terminal() {
        notes.write_all(b"\n")?;
    }
    Ok(seed?)
}

/// Asks for the password of a new profile (see [`new_profile_password`]).
fn ask_new_password(
    stdin: &mut impl SecretLines,
    notes: &mut impl Write,
) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    if !stdin.is_terminal() {
        return Ok(read_password_line(stdin, Echo::Hidden)?);
    }
    let password = prompt(stdin, notes, "Profile password: ")?;
    let again = prompt(stdin, notes, "Repeat the password: ")?;
    if password.as_slice() != again.as_slice() {
        return Err(CommandError::PasswordMismatch);
    }
    Ok(password)
}

/// Writes `question` and reads the answer without echo, then ends the line the
/// user could not see end.
fn prompt(
    stdin: &mut impl SecretLines,
    notes: &mut impl Write,
    question: &str,
) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    notes.write_all(question.as_bytes())?;
    notes.flush()?;
    let answer = read_password_line(stdin, Echo::Hidden);
    notes.write_all(b"\n")?;
    Ok(answer?)
}

/// Reads the first line of the password file. A file that group or others can
/// read is refused: the check is on the open file, not on the path. The file is
/// not opened for anything else, and on Linux a descriptor such as `/dev/fd/3`
/// that the caller opened passes when it is owner-only; on macOS a pipe reports
/// group bits and is refused, so a file of mode 600 with no extended ACL allow
/// entry, or standard input, is used there.
fn read_password_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, CommandError> {
    let file_error = |source| CommandError::File {
        path: path.display().to_string(),
        source,
    };
    let file = File::open(path).map_err(file_error)?;
    if let Some(reason) = owner_only_refusal(&file).map_err(file_error)? {
        return Err(CommandError::PasswordFileNotPrivate {
            path: path.display().to_string(),
            reason,
        });
    }
    Ok(read_first_line(file)?)
}

mod credentials;
pub use credentials::{
    PASSWORD_CHANGED, change_password_command, refuse_missing_profile, unlock_command,
};

// One copy of the slot module serves the unit tests and the integration
// tests; the path is relative to `src/`.
#[cfg(test)]
#[path = "../tests/kdf_slots/mod.rs"]
pub(crate) mod kdf_slots;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use pigeon_crypto::log_forms::{Watched, assert_no_leaks, every_print_of};

    use super::*;
    use crate::{input::read_input, scripted::Scripted};

    mod credentials;

    const SEED: &str = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    const PASSWORD: &str = "unit test password";

    fn args(directory: &tempfile::TempDir, password_file: Option<PathBuf>) -> ProfileArgs {
        ProfileArgs {
            profile: directory.path().join("profile.db"),
            password_file,
        }
    }

    fn from_stdin(text: &str, password_first: bool) -> Input {
        read_input(text.as_bytes(), password_first).unwrap()
    }

    /// A profile of the account of [`SEED`] under [`PASSWORD`], made the way
    /// `create-identity` and `recover` make one (the seed is kept in it), at the
    /// cost of [`profile_environment`] (the commands under test open it there
    /// too), then closed.
    fn made_profile(directory: &tempfile::TempDir) {
        let profile = Profile::open_or_create_in(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            SEED.as_bytes(),
            &profile_environment(),
        )
        .unwrap();
        drop(profile);
    }

    #[test]
    fn a_password_on_standard_input_and_the_same_one_in_a_file_open_the_same_device() {
        let directory = tempfile::tempdir().unwrap();
        made_profile(&directory);
        let password_file = directory.path().join("password");
        private_file(
            &password_file,
            &format!("{PASSWORD}\nignored second line\n"),
        );

        let (typed, _typed_notices) = open_profile(
            &args(&directory, None),
            &mut from_stdin(&format!("{PASSWORD}\nm"), true),
            Needs::ProfileOnly,
        )
        .unwrap();
        let typed_ids = (
            typed.device_account().unwrap().registration_id(),
            typed.device_account().unwrap().device_id(),
        );
        // One handle per profile file: the first is closed before the second.
        drop(typed);
        let (from_file, _file_notices) = open_profile(
            &args(&directory, Some(password_file)),
            &mut from_stdin("m", false),
            Needs::ProfileOnly,
        )
        .unwrap();

        assert_eq!(
            typed_ids,
            (
                from_file.device_account().unwrap().registration_id(),
                from_file.device_account().unwrap().device_id()
            )
        );
    }

    #[test]
    fn the_account_is_the_one_the_profile_keeps_and_no_seed_is_read() {
        let directory = tempfile::tempdir().unwrap();
        made_profile(&directory);

        let (opened, _notices) = open_profile(
            &args(&directory, None),
            &mut from_stdin(&format!("{PASSWORD}\nm"), true),
            Needs::ProfileOnly,
        )
        .unwrap();

        let expected = pigeon_sdk::DeviceAccount::from_seed_bytes(
            SEED.as_bytes(),
            opened.device_account().unwrap().registration_id(),
        )
        .unwrap()
        .account_id()
        .unwrap();
        assert_eq!(
            opened.device_account().unwrap().account_id().unwrap(),
            expected
        );
    }

    #[test]
    fn a_line_shaped_like_the_seed_of_another_account_is_message_bytes_not_a_seed() {
        let directory = tempfile::tempdir().unwrap();
        made_profile(&directory);
        let other_seed = "0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
        let mut input = from_stdin(&format!("{PASSWORD}\n{other_seed}\nm"), true);

        let opened = open_profile(&args(&directory, None), &mut input, Needs::ProfileOnly);

        // The profile of SEED opens: nothing compared the second line with the
        // account, so it is no seed.
        assert!(opened.is_ok());
        assert_eq!(input.message(), format!("{other_seed}\nm").as_bytes());
    }

    #[test]
    fn a_profile_that_another_handle_holds_open_is_refused_as_already_open() {
        let directory = tempfile::tempdir().unwrap();
        made_profile(&directory);
        let (_held, _held_notices) = open_profile(
            &args(&directory, None),
            &mut from_stdin(&format!("{PASSWORD}\nm"), true),
            Needs::ProfileOnly,
        )
        .unwrap();

        let error = open_profile(
            &args(&directory, None),
            &mut from_stdin(&format!("{PASSWORD}\nm"), true),
            Needs::ProfileOnly,
        )
        .err()
        .unwrap();

        assert!(matches!(
            error,
            CommandError::Profile(pigeon_sdk::ProfileError::AlreadyOpen)
        ));
    }

    #[test]
    fn the_password_line_is_wiped_once_the_profile_is_open_but_the_message_stays() {
        let directory = tempfile::tempdir().unwrap();
        made_profile(&directory);
        let mut input = from_stdin(&format!("{PASSWORD}\nthe message"), true);

        open_profile(&args(&directory, None), &mut input, Needs::ProfileOnly).unwrap();

        assert_eq!(input.password(), None);
        assert_eq!(input.message(), b"the message");
    }

    #[test]
    fn the_password_line_is_wiped_when_the_profile_refuses_it_too() {
        let directory = tempfile::tempdir().unwrap();
        made_profile(&directory);
        let mut input = from_stdin("not it\nm", true);

        let error = open_profile(&args(&directory, None), &mut input, Needs::ProfileOnly)
            .err()
            .unwrap();

        assert!(matches!(error, CommandError::Profile(_)));
        assert_eq!(input.password(), None);
    }

    #[test]
    fn a_path_without_a_profile_is_refused_and_nothing_is_created() {
        let directory = tempfile::tempdir().unwrap();

        let error = open_profile(
            &args(&directory, None),
            &mut from_stdin(&format!("{PASSWORD}\nm"), true),
            Needs::ProfileOnly,
        )
        .err()
        .unwrap();

        assert!(matches!(error, CommandError::Profile(_)), "{error}");
        assert!(
            !directory.path().join("profile.db").exists()
                && !directory.path().join("profile.db.rootkey").exists(),
            "no database and no key file were made"
        );
    }

    /// A password file the way a careful user makes it: owner-only.
    fn private_file(path: &Path, text: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        pigeon_test_support::files::write(path, text).unwrap();
        pigeon_test_support::files::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    fn new_password(
        args: &ProfileArgs,
        stdin: &mut Scripted,
        notes: &mut Vec<u8>,
    ) -> Result<Zeroizing<Vec<u8>>, CommandError> {
        new_profile_password(args, FirstRunChoice::FollowSelection, stdin, notes)
    }

    #[test]
    fn the_password_of_a_new_profile_comes_from_standard_input_before_the_seed_question() {
        let directory = tempfile::tempdir().unwrap();
        let mut stdin = Scripted::piped(b"the new password\nabcd\n");

        let password = new_password(&args(&directory, None), &mut stdin, &mut Vec::new()).unwrap();

        assert_eq!(password.as_slice(), b"the new password");
        assert_eq!(stdin.rest(), b"abcd\n", "the group answer is left unread");
        assert_eq!(stdin.echoes, [Echo::Hidden], "one line from a pipe");
    }

    #[test]
    fn on_a_terminal_the_password_is_asked_twice_without_echo() {
        let directory = tempfile::tempdir().unwrap();
        let mut stdin = Scripted::terminal(b"the new password\nthe new password\nabcd\n");
        let mut notes = Vec::new();

        let password = new_password(&args(&directory, None), &mut stdin, &mut notes).unwrap();

        assert_eq!(password.as_slice(), b"the new password");
        assert_eq!(stdin.echoes, [Echo::Hidden, Echo::Hidden]);
        assert_eq!(stdin.rest(), b"abcd\n");
        let shown = String::from_utf8(notes).unwrap();
        assert_eq!(shown, "Profile password: \nRepeat the password: \n");
    }

    #[test]
    fn two_different_entries_on_a_terminal_are_refused_and_never_echoed() {
        let directory = tempfile::tempdir().unwrap();
        let mut stdin = Scripted::terminal(b"first PROMPT-ONE\nsecond PROMPT-TWO\nabcd\n");
        let mut notes = Vec::new();

        let error = new_password(&args(&directory, None), &mut stdin, &mut notes)
            .err()
            .unwrap();

        assert!(matches!(error, CommandError::PasswordMismatch));
        let shown = format!(
            "{}\n{}",
            every_print_of(&error),
            String::from_utf8(notes).unwrap()
        );
        assert_no_leaks(
            &shown,
            &[
                Watched::text("the first entry", "first PROMPT-ONE"),
                Watched::text("the second entry", "second PROMPT-TWO"),
                Watched::given("the marker of both entries", &["PROMPT"]),
            ],
        );
    }

    #[test]
    fn a_password_that_ends_the_input_early_on_a_terminal_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let mut stdin = Scripted::terminal(b"only one\n");

        let error = new_password(&args(&directory, None), &mut stdin, &mut Vec::new())
            .err()
            .unwrap();

        assert!(matches!(
            error,
            CommandError::Input(crate::input::InputError::NoPasswordLine)
        ));
    }

    #[test]
    fn the_password_of_a_new_profile_can_come_from_a_file() {
        let directory = tempfile::tempdir().unwrap();
        let password_file = directory.path().join("password");
        private_file(&password_file, "the password from the file\nsecond line\n");
        let mut stdin = Scripted::terminal(b"abcd\n");

        let password = new_password(
            &args(&directory, Some(password_file)),
            &mut stdin,
            &mut Vec::new(),
        )
        .unwrap();

        assert_eq!(password.as_slice(), b"the password from the file");
        assert_eq!(stdin.rest(), b"abcd\n", "standard input is not read");
        assert_eq!(stdin.echoes, []);
    }

    #[test]
    fn a_password_file_that_group_or_others_can_read_is_refused_without_reading_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let password_file = directory.path().join("password");
        for mode in [0o640, 0o604, 0o644, 0o660, 0o666, 0o610] {
            pigeon_test_support::files::write(&password_file, "PWFILE-PASSWORD\n").unwrap();
            pigeon_test_support::files::set_permissions(
                &password_file,
                std::fs::Permissions::from_mode(mode),
            )
            .unwrap();

            let error = new_password(
                &args(&directory, Some(password_file.clone())),
                &mut Scripted::piped(b""),
                &mut Vec::new(),
            )
            .err()
            .unwrap();
            let opened = open_profile(
                &args(&directory, Some(password_file.clone())),
                &mut from_stdin("m", false),
                Needs::ProfileOnly,
            )
            .err()
            .unwrap();

            for error in [error, opened] {
                assert!(
                    matches!(error, CommandError::PasswordFileNotPrivate { .. }),
                    "mode {mode:o}: {error}"
                );
                let shown = error.to_string();
                assert!(shown.contains(&password_file.display().to_string()));
                assert!(shown.contains("chmod 600"), "{shown}");
                assert_no_leaks(
                    &every_print_of(&error),
                    &[
                        Watched::text("the password in the file", "PWFILE-PASSWORD"),
                        Watched::given("the marker of the password", &["PWFILE"]),
                    ],
                );
            }
        }
    }

    #[test]
    fn an_owner_only_password_file_is_accepted_whatever_its_owner_bits() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let password_file = directory.path().join("password");
        for mode in [0o600, 0o400] {
            private_file(&password_file, "the password from the file\n");
            pigeon_test_support::files::set_permissions(
                &password_file,
                std::fs::Permissions::from_mode(mode),
            )
            .unwrap();

            let password = new_password(
                &args(&directory, Some(password_file.clone())),
                &mut Scripted::piped(b""),
                &mut Vec::new(),
            )
            .unwrap();

            assert_eq!(
                password.as_slice(),
                b"the password from the file",
                "mode {mode:o}"
            );
        }
    }

    #[test]
    fn a_new_profile_is_refused_over_an_existing_one_before_anything_else() {
        let directory = tempfile::tempdir().unwrap();
        made_profile(&directory);

        let error = new_password(
            &args(&directory, None),
            &mut Scripted::piped(b"another password\n"),
            &mut Vec::new(),
        )
        .err()
        .unwrap();

        assert!(matches!(
            error,
            CommandError::Profile(pigeon_sdk::ProfileError::AlreadyExists)
        ));
        assert_no_leaks(
            &every_print_of(&error),
            &[Watched::text("the refused password", "another password")],
        );
    }

    #[test]
    fn a_missing_password_file_is_a_file_error_that_names_the_file_only() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("no-such-password");

        let error = open_profile(
            &args(&directory, Some(missing.clone())),
            &mut from_stdin("m", false),
            Needs::ProfileOnly,
        )
        .err()
        .unwrap();

        assert!(matches!(error, CommandError::File { .. }));
        assert!(error.to_string().contains(&missing.display().to_string()));
    }

    #[test]
    fn a_wrong_password_is_a_profile_error() {
        let directory = tempfile::tempdir().unwrap();
        made_profile(&directory);

        let error = open_profile(
            &args(&directory, None),
            &mut from_stdin("not it\nm", true),
            Needs::ProfileOnly,
        )
        .err()
        .unwrap();

        assert!(matches!(error, CommandError::Profile(_)));
        assert_no_leaks(
            &every_print_of(&error),
            &[Watched::text("the wrong password", "not it")],
        );
    }

    #[test]
    fn without_a_password_line_or_file_there_is_no_password() {
        let directory = tempfile::tempdir().unwrap();

        let error = open_profile(
            &args(&directory, None),
            &mut from_stdin("m", false),
            Needs::ProfileOnly,
        )
        .err()
        .unwrap();

        assert!(matches!(error, CommandError::NoPassword));
    }

    #[test]
    fn the_recovery_seed_is_the_line_after_the_password_and_is_read_without_echo() {
        let mut stdin = Scripted::piped(b"the long password\nabcd efgh\n");
        let mut notes = Vec::new();
        let directory = tempfile::tempdir().unwrap();
        let password = new_password(&args(&directory, None), &mut stdin, &mut notes).unwrap();

        let seed = read_recovery_seed(&mut stdin, &mut notes).unwrap();

        assert_eq!(password.as_slice(), b"the long password");
        assert_eq!(seed.as_slice(), b"abcd efgh");
        assert_eq!(stdin.echoes, [Echo::Hidden, Echo::Hidden]);
        assert!(notes.is_empty(), "a pipe is not prompted");
    }

    #[test]
    fn on_a_terminal_the_recovery_seed_is_asked_for_without_echo() {
        let mut stdin = Scripted::terminal(b"abcd efgh\n");
        let mut notes = Vec::new();

        let seed = read_recovery_seed(&mut stdin, &mut notes).unwrap();

        assert_eq!(seed.as_slice(), b"abcd efgh");
        assert_eq!(stdin.echoes, [Echo::Hidden]);
        assert_eq!(String::from_utf8(notes).unwrap(), "Recovery seed: \n");
    }

    #[test]
    fn a_missing_recovery_seed_line_is_refused_and_names_no_input() {
        let error = read_recovery_seed(&mut Scripted::piped(b"no newline"), &mut Vec::new())
            .err()
            .unwrap();

        assert!(matches!(
            error,
            CommandError::Input(crate::input::InputError::NoSeedLine)
        ));
        assert_no_leaks(
            &every_print_of(&error),
            &[Watched::text(
                "the seed line without a newline",
                "no newline",
            )],
        );
    }

    #[test]
    fn a_terminal_that_cannot_be_read_without_echo_is_refused_before_anything_is_asked() {
        let refusal = check_seed_can_be_typed(true, false).err().unwrap();

        assert!(matches!(refusal, CommandError::HiddenSeedUnsupported));
        let text = refusal.to_string();
        assert!(text.contains("cannot read without echo"), "{text}");
        assert!(text.contains("nothing was created"), "{text}");
    }

    #[test]
    fn a_terminal_that_reads_without_echo_and_a_pipe_are_accepted() {
        check_seed_can_be_typed(true, true).unwrap();
        check_seed_can_be_typed(false, false).unwrap();
        check_seed_can_be_typed(false, true).unwrap();
    }

    #[test]
    fn the_password_of_an_existing_profile_is_one_line_read_without_echo() {
        let directory = tempfile::tempdir().unwrap();
        let mut stdin = Scripted::piped(
            b"the password
the seed line
",
        );
        let mut notes = Vec::new();

        let password =
            existing_profile_password(&args(&directory, None), &mut stdin, &mut notes).unwrap();

        assert_eq!(password.as_slice(), b"the password");
        assert_eq!(
            stdin.rest(),
            b"the seed line\n",
            "the seed line is left unread"
        );
        assert_eq!(stdin.echoes, [Echo::Hidden]);
        assert!(notes.is_empty(), "a pipe is not prompted");
    }

    #[test]
    fn on_a_terminal_the_password_of_an_existing_profile_is_asked_once_without_echo() {
        let directory = tempfile::tempdir().unwrap();
        let mut stdin = Scripted::terminal(b"the password\n");
        let mut notes = Vec::new();

        let password =
            existing_profile_password(&args(&directory, None), &mut stdin, &mut notes).unwrap();

        assert_eq!(password.as_slice(), b"the password");
        assert_eq!(stdin.echoes, [Echo::Hidden]);
        assert_eq!(String::from_utf8(notes).unwrap(), "Profile password: \n");
    }

    #[test]
    fn the_password_file_of_an_existing_profile_leaves_standard_input_unread() {
        let directory = tempfile::tempdir().unwrap();
        let password_file = directory.path().join("password");
        private_file(&password_file, "from the file\nignored\n");
        let mut stdin = Scripted::piped(b"the seed line\n");

        let password = existing_profile_password(
            &args(&directory, Some(password_file)),
            &mut stdin,
            &mut Vec::new(),
        )
        .unwrap();

        assert_eq!(password.as_slice(), b"from the file");
        assert_eq!(stdin.rest(), b"the seed line\n");
        assert_eq!(stdin.echoes, Vec::<Echo>::new());
    }

    /// K39: the T1 notice, and with it the T2 banner and the retry, the restore
    /// and the another-build texts, are the texts of ADR 0008.
    #[test]
    fn the_t1_notice_is_the_adr_text() {
        // Read at run time, not `include_str!`: the ADR is outside the crate, and the
        // source-scope guard refuses an include that leaves it (as the guide test does).
        let adr = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/adr/0008-keystore-second-factor.md"
        ))
        .expect("docs/adr/0008-keystore-second-factor.md must exist");
        // The ADR is hard-wrapped markdown: the retry sentence breaks across two lines.
        let adr = adr.split_whitespace().collect::<Vec<_>>().join(" ");

        assert!(adr.contains(&format!("notice: \"{T1_NOTICE}\"")));
        assert!(adr.contains(&format!("persistent banner: \"{T2_BANNER}\"")));
        assert!(adr.contains(&format!("(\"{RETRY_TEXT}\")")));
        assert!(adr.contains(&format!("\"{RESTORE_TEXT}\"")));
        assert!(adr.contains(&format!("\"{ANOTHER_BUILD_TEXT}\"")));
    }

    #[test]
    fn the_t2_banner_shows_at_creation_and_at_every_open() {
        assert_eq!(
            creation_note(ProtectionLevel::PasswordOnly),
            Some(T2_BANNER)
        );
        assert_eq!(open_note(ProtectionLevel::PasswordOnly), Some(T2_BANNER));
        assert_eq!(creation_note(ProtectionLevel::SystemLogin), Some(T1_NOTICE));
        assert_eq!(
            open_note(ProtectionLevel::SystemLogin),
            None,
            "the T1 notice is shown once"
        );
        assert_eq!(creation_note(ProtectionLevel::Hardware), None);
        assert_eq!(open_note(ProtectionLevel::Hardware), None);
    }

    /// K42: the explicit password-only choice is shown with its warning, which
    /// claims nothing about the profile yet, before the password is read;
    /// without it nothing is said.
    #[test]
    fn the_password_only_flag_prints_the_t2_warning() {
        let directory = tempfile::tempdir().unwrap();
        let mut chosen_notes = Vec::new();
        let mut followed_notes = Vec::new();

        new_profile_password(
            &args(&directory, None),
            FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
            &mut Scripted::piped(b"the new password\n"),
            &mut chosen_notes,
        )
        .unwrap();
        new_profile_password(
            &args(&directory, None),
            FirstRunChoice::FollowSelection,
            &mut Scripted::piped(b"the new password\n"),
            &mut followed_notes,
        )
        .unwrap();

        assert_eq!(
            String::from_utf8(chosen_notes).unwrap(),
            format!("{PASSWORD_ONLY_CHOICE}\n")
        );
        assert_eq!(followed_notes, Vec::<u8>::new());
    }

    #[test]
    fn key_loss_shows_the_restore_text_and_temporary_does_not() {
        let temporary = CommandError::Profile(ProfileError::KeyStoreSetUp(
            pigeon_sdk::profile::SetUpRefusal::AttemptListFull,
        ));
        let key_loss = CommandError::Profile(ProfileError::from(
            pigeon_crypto::error::LocalProtectionError::Factor(
                pigeon_crypto::factor::FactorError::KeyLost(
                    pigeon_platform::keystore::KeyLossReason::KeyMissing,
                ),
            ),
        ));
        let other = CommandError::Profile(ProfileError::AlreadyExists);

        assert_eq!(key_store_text(&temporary), Some(RETRY_TEXT));
        assert_eq!(key_store_text(&key_loss), Some(RESTORE_TEXT));
        assert_eq!(key_store_text(&other), None);
    }

    #[test]
    fn a_key_of_another_build_has_its_own_text_and_never_the_retry_text() {
        let refused = || {
            ProfileError::from(pigeon_crypto::error::LocalProtectionError::Factor(
                pigeon_crypto::factor::FactorError::Temporary(
                    pigeon_platform::keystore::TemporaryReason::PermissionDenied,
                ),
            ))
        };
        let plain = refused();
        let in_a_recovery = CommandError::Recovery(pigeon_sdk::RecoveryError::Profile(refused()));

        assert_eq!(key_store_text(&plain), Some(ANOTHER_BUILD_TEXT));
        assert_eq!(key_store_text(&in_a_recovery), Some(ANOTHER_BUILD_TEXT));
        assert_ne!(ANOTHER_BUILD_TEXT, RETRY_TEXT);
    }

    #[test]
    fn a_refused_t1_set_up_in_recover_shows_the_retry_text() {
        // `RecoveryError::Profile` and `CommandError::Recovery` are transparent, so the
        // source walk of `key_store_text` skips the `ProfileError` inside them.
        let refused = CommandError::Recovery(pigeon_sdk::RecoveryError::Profile(
            ProfileError::KeyStoreSetUp(pigeon_sdk::profile::SetUpRefusal::AttemptListMalformed),
        ));
        let key_loss = CommandError::Recovery(pigeon_sdk::RecoveryError::Profile(
            ProfileError::from(pigeon_crypto::error::LocalProtectionError::Factor(
                pigeon_crypto::factor::FactorError::KeyLost(
                    pigeon_platform::keystore::KeyLossReason::KeyMissing,
                ),
            )),
        ));
        let other = CommandError::Recovery(pigeon_sdk::RecoveryError::Profile(
            ProfileError::AlreadyExists,
        ));

        assert_eq!(key_store_text(&refused), Some(RETRY_TEXT));
        assert_eq!(key_store_text(&key_loss), Some(RESTORE_TEXT));
        assert_eq!(key_store_text(&other), None);
    }
}
