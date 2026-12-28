// SPDX-License-Identifier: AGPL-3.0-only
//! `recover --finish` and `recover --give-up`: settle the unconfirmed profile
//! that a recovery left behind (ADR 0025 section 2.8.4, the recovery paragraph,
//! points 2 and 3), or, with `--give-up`, delete the profile of a device that was
//! removed from the account (ADR 0025 section 9.9, recovery, point 6).
//!
//! Both settling operations sign a `DeviceList`, so the SDK takes the result of the gate
//! in front of the signature. Here the gate is the password the user typed (or
//! the password file): the commands run only after a password was read, and the
//! SDK unlocks the profile with it again, so a wrong password signs nothing.
//! Both need the seed, as the operations are made of the account the seed
//! derives; `recover` stays the only command that reads one.

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    OwnExitError, ProfileError, RecoveryError,
    error::SdkError,
    recovery::{Finish, GateResult, ProfileRemoved, Removal, StuckExit},
};
use zeroize::Zeroizing;

use super::{CommandError, find_account, recovery_connector};
use crate::args::RecoverArgs;

/// Why a profile was removed, in words, for the user.
const fn removal_reason(removal: Removal) -> &'static str {
    match removal {
        Removal::NothingWasSent => "nothing of this recovery ever left the device",
        Removal::KeyRevoked => "a list the node serves revokes this device's key",
    }
}

/// The word of a removal on standard output, one per variant, for scripts.
const fn removal_word(removal: Removal) -> &'static str {
    match removal {
        Removal::NothingWasSent => "nothing-was-sent",
        Removal::KeyRevoked => "key-revoked",
    }
}

/// What a refused `--finish` or `--give-up` is to the user: a profile whose
/// listing is confirmed already is told about `recover --resume`; any other
/// error is passed on as it is.
fn settle_refused(error: RecoveryError) -> CommandError {
    match error {
        RecoveryError::ListingAlreadyConfirmed => CommandError::ListingConfirmed,
        other => other.into(),
    }
}

/// What `--finish` says of the profile once the settling ended. Not before: the SDK opens the
/// profile inside that call and refuses there one whose listing is confirmed.
const SETTLED_NOTE: &str = "Settled the unconfirmed profile of this device on it.\n";

/// `recover --finish`: finds the account of `typed_seed`, shows it, and settles
/// the unconfirmed profile at `args.profile` on the list the node serves. A
/// listing the node shows is confirmed and the bundle and the one-time prekeys
/// are published; a listing the node does not hold is signed again above the kept
/// version. Standard output gets the account id and the version of the list that
/// lists this device.
///
/// # Errors
/// [`CommandError::SeedNotText`], and the errors of `find_account`;
/// [`CommandError::Recovery`] when the profile cannot be opened with the
/// password and the seed, is not unconfirmed, or the node refuses or does not
/// serve the list; [`CommandError::RecoveryRemoved`] when the node's list shows
/// this device's key revoked, so the profile was removed and the device is not
/// recovered.
pub async fn finish(
    args: &RecoverArgs,
    password: &[u8],
    typed_seed: Zeroizing<Vec<u8>>,
    notes: &mut impl std::io::Write,
) -> Result<(), CommandError> {
    let (candidate, account_id) = find_account(args, typed_seed, notes).await?;
    let outcome = candidate
        .finish(
            &recovery_connector(args),
            &args.profile.profile,
            password,
            GateResult::PasswordVerified,
            args.one_time_prekeys,
            &SystemClock,
        )
        .await
        .map_err(settle_refused)?;
    notes.write_all(SETTLED_NOTE.as_bytes())?;
    match outcome {
        Finish::Recovered(recovered) => {
            tracing::info!(
                device_list_version = recovered.device_list_version,
                one_time_prekeys = recovered.published.one_time_prekeys_stored,
                "recovery finished: device listed and published"
            );
            write_finished(
                &mut std::io::stdout().lock(),
                &account_id,
                recovered.device_list_version,
            )
            .map_err(CommandError::Output)
        }
        Finish::Removed(removal) => Err(CommandError::RecoveryRemoved {
            reason: removal_reason(removal),
        }),
    }
}

/// `recover --give-up`: finds the account of `typed_seed`, shows it, and gives up
/// the profile at `args.profile`.
///
/// A profile whose device the node's list shows as removed is deleted, with
/// nothing signed: what goes is printed first, and only `--accept-data-loss` goes
/// on. Any other state takes one of the two exits below.
///
/// An unconfirmed profile is given up with its key: a list that revokes its key is
/// signed and published, and the profile is removed only after a list the node
/// serves shows the key revoked. A confirmed or linked profile whose
/// publication is in progress is the exit of a publication stuck beyond the
/// re-sign window: what the exit would remove is printed first, and without
/// `--accept-data-loss` the command stops there with nothing signed or sent.
/// With the flag the SDK proves the refusal again at the node of the kept
/// publication and goes on only when it is the beyond-window one. Standard
/// output gets the account id and the word that says what happened.
///
/// # Errors
/// As [`finish`], without the bundle; [`CommandError::RemovedNeedsAcceptance`]
/// for the profile of a removed device and [`CommandError::StuckNeedsAcceptance`]
/// for a stuck one, with no `--accept-data-loss`;
/// [`CommandError::ConfirmedAndRemovalNotShown`] when no exit applies at this
/// node. The profile is kept on every error, except a file that the deletion could
/// not remove and [`CommandError::ProfileNotWhollyRemoved`], which name what is left.
pub async fn give_up(
    args: &RecoverArgs,
    password: &[u8],
    typed_seed: Zeroizing<Vec<u8>>,
    notes: &mut impl std::io::Write,
) -> Result<(), CommandError> {
    let (candidate, account_id) = find_account(args, typed_seed, notes).await?;
    let path = &args.profile.profile;
    let removed_device = candidate.preview_removed_device(path, password);
    notes.write_all(giving_up_note(&removed_device).as_bytes())?;
    let removal_not_shown = match removed_device {
        Ok(preview) => {
            writeln!(notes, "{REMOVED_DEVICE_HEADING}\n{preview}")?;
            if !args.accept_data_loss {
                return Err(CommandError::RemovedNeedsAcceptance);
            }
            let removed = candidate.delete_removed_device_profile(
                path,
                password,
                GateResult::PasswordVerified,
                preview,
            )?;
            wholly_removed(removed)?;
            return report_removal(notes, &account_id, Removal::KeyRevoked);
        }
        Err(error) => other_exit_applies(error)?,
    };
    let refused = |error| match error {
        RecoveryError::ListingAlreadyConfirmed if removal_not_shown => {
            CommandError::ConfirmedAndRemovalNotShown
        }
        other => settle_refused(other),
    };
    let stuck = match candidate.preview_stuck_publication(&args.profile.profile, password) {
        Ok(preview) => Some(preview),
        // Any other state is the giving up of an unconfirmed recovery, which
        // keeps every refusal of its own.
        Err(RecoveryError::PublicationNotStuck) => None,
        Err(other) => return Err(refused(other)),
    };
    let Some(preview) = stuck else {
        let removal = candidate
            .give_up(
                &recovery_connector(args),
                &args.profile.profile,
                password,
                GateResult::PasswordVerified,
            )
            .await
            .map_err(refused)?;
        return report_removal(notes, &account_id, removal);
    };
    writeln!(notes, "{STUCK_HEADING}\n{preview}\n{STUCK_CLOSING}")?;
    if !args.accept_data_loss {
        return Err(CommandError::StuckNeedsAcceptance);
    }
    let exit = candidate
        .give_up_stuck_publication(
            &recovery_connector(args),
            &args.profile.profile,
            password,
            GateResult::PasswordVerified,
            preview,
            &SystemClock,
        )
        .await
        .map_err(settle_refused)?;
    match exit {
        StuckExit::Removed(removal) => report_removal(notes, &account_id, removal),
        StuckExit::Resumed => {
            tracing::info!("stuck publication went through: nothing was revoked");
            notes.write_all(PUBLICATION_RESUMED_NOTE.as_bytes())?;
            write_publication_resumed(&mut std::io::stdout().lock(), &account_id)
                .map_err(CommandError::Output)
        }
    }
}

/// Which profile `--give-up` works on, from the answer of the preview of a removed device: only a
/// profile whose listing no node confirmed is called unconfirmed.
const fn giving_up_note<T>(removed_device: &Result<T, RecoveryError>) -> &'static str {
    match removed_device {
        Err(RecoveryError::Profile(ProfileError::ListingUnconfirmed)) => {
            "Giving up the unconfirmed profile of this device on it.\n"
        }
        _ => "Giving up the profile of this device on it.\n",
    }
}

/// Whether an error of the preview of a removed device leaves the other exits of
/// `--give-up` to try: `Ok` says that one of them may apply, and holds `true` when
/// the node's list did not show the removal.
///
/// # Errors
/// Any other error, which ends the command.
fn other_exit_applies(error: RecoveryError) -> Result<bool, CommandError> {
    match error {
        RecoveryError::RemovalNotShown => Ok(true),
        // `Store` is a profile that published its keys, whose cause the SDK keeps opaque. A store
        // that cannot be read gives the same error to the next exit, which reports it.
        RecoveryError::Profile(ProfileError::ListingUnconfirmed)
        | RecoveryError::NotARecoveryLeftover
        | RecoveryError::Sdk(SdkError::Store(_)) => Ok(false),
        other => Err(other.into()),
    }
}

/// Accepts only a removal that left nothing, so no other end is called done.
///
/// # Errors
/// [`CommandError::ProfileNotWhollyRemoved`] with what is still there.
fn wholly_removed(removed: ProfileRemoved) -> Result<(), CommandError> {
    OwnExitError::of_removal(removed).map_err(CommandError::ProfileNotWhollyRemoved)
}

/// What the deletion of a removed device's profile does, for the user to read above the preview.
const REMOVED_DEVICE_HEADING: &str = "This device was removed from the account. Deleting removes \
    this profile and everything stored in it, messages included. Your account, your other devices \
    and your recovery seed stay as they are.";

/// What the exit of a stuck publication does, for the user to read above the preview.
const STUCK_HEADING: &str = "Giving up this device revokes its key for good and removes this \
    profile and everything stored in it, messages included.";

/// How far the revocation of that exit reaches, for the user to read below the preview.
const STUCK_CLOSING: &str = "A key that published after the backup this profile was restored from \
    is revoked too: the revocation holds for every copy of the key. Your account and the other \
    devices stay as they are.";

/// What the exit says when the resend it makes first was taken by the node: the
/// profile is not stuck, so nothing was revoked and nothing was removed.
const PUBLICATION_RESUMED_NOTE: &str = "The node took the publication again, so this device is \
    not stuck: nothing was revoked and the profile was kept.\n";

/// Tells the user, on standard output and in the notes, that the profile was
/// removed and why.
fn report_removal(
    notes: &mut impl std::io::Write,
    account_id: &str,
    removal: Removal,
) -> Result<(), CommandError> {
    tracing::info!(
        reason = removal_word(removal),
        "recovery given up: profile removed"
    );
    notes.write_all(
        format!(
            "This device was given up: {}. The profile was removed.\n",
            removal_reason(removal)
        )
        .as_bytes(),
    )?;
    write_given_up(&mut std::io::stdout().lock(), account_id, removal).map_err(CommandError::Output)
}

/// What `recover --give-up` prints when the resend of a stuck profile was taken:
/// the account id and the word, one line each.
fn write_publication_resumed(
    out: &mut impl std::io::Write,
    account_id: &str,
) -> std::io::Result<()> {
    writeln!(out, "account-id {account_id}")?;
    writeln!(out, "publication-resumed")
}

/// What `recover --finish` and `recover --resume` print once the device is
/// listed and published: the account id and the version of the list that lists
/// this device, one line each.
pub(super) fn write_finished(
    out: &mut impl std::io::Write,
    account_id: &str,
    device_list_version: u64,
) -> std::io::Result<()> {
    writeln!(out, "account-id {account_id}")?;
    writeln!(out, "device-list-version {device_list_version}")
}

/// What `recover --give-up` prints once the profile is removed: the account id
/// and the word of the removal, one line each.
fn write_given_up(
    out: &mut impl std::io::Write,
    account_id: &str,
    removal: Removal,
) -> std::io::Result<()> {
    writeln!(out, "account-id {account_id}")?;
    writeln!(out, "profile-removed {}", removal_word(removal))
}

#[cfg(test)]
mod tests {
    use pigeon_platform::error_chain::chain_text;
    use pigeon_sdk::{ProfileError, profile::NodeFaultCause};

    use super::*;

    #[test]
    fn a_confirmed_listing_is_told_about_resume_and_any_other_error_is_passed_on() {
        let confirmed = settle_refused(RecoveryError::ListingAlreadyConfirmed).to_string();
        let other = settle_refused(RecoveryError::GateRefused);

        assert!(confirmed.contains("`recover --resume`"), "{confirmed}");
        assert!(
            matches!(other, CommandError::Recovery(RecoveryError::GateRefused)),
            "{other}"
        );
    }

    #[test]
    fn a_publication_stuck_beyond_the_window_is_told_the_exit_by_the_cli_and_not_by_the_sdk() {
        let stuck = RecoveryError::Profile(ProfileError::PublicationNodeFault {
            node_address: "node.example:1".to_owned(),
            cause: NodeFaultCause::BeyondWindow,
        });
        let other_cause = RecoveryError::Profile(ProfileError::PublicationNodeFault {
            node_address: "node.example:1".to_owned(),
            cause: NodeFaultCause::NoSuccessor,
        });
        let sdk_text = stuck.to_string();

        let told = settle_refused(stuck);

        assert!(
            matches!(told, CommandError::PublicationBeyondWindow(_)),
            "{told}"
        );
        assert!(!sdk_text.contains("recover"), "{sdk_text}");
        let chain = chain_text(&told);
        assert_eq!(
            chain
                .matches(&NodeFaultCause::BeyondWindow.to_string())
                .count(),
            1,
            "the cause is printed once: {chain}"
        );
        assert!(chain.contains("run `recover --give-up`"), "{chain}");
        assert!(
            !told.to_string().contains(&sdk_text),
            "the exit does not repeat the SDK text: {told}"
        );
        assert!(
            matches!(
                settle_refused(other_cause),
                CommandError::Recovery(RecoveryError::Profile(_))
            ),
            "another cause is passed on as it is"
        );
    }

    #[test]
    fn only_a_removal_that_left_nothing_is_called_done() {
        wholly_removed(ProfileRemoved::Complete).unwrap();

        for (removed, left) in [
            (
                ProfileRemoved::T1ItemKept,
                "its key store item could not be removed yet",
            ),
            (
                ProfileRemoved::UnusableT1LocatorKept,
                "an unusable key store locator was kept",
            ),
            (
                ProfileRemoved::LocatorKept,
                "a locator file could not be removed",
            ),
        ] {
            let error = wholly_removed(removed).unwrap_err();

            assert_eq!(
                error.to_string(),
                format!("the profile is removed, but {left}")
            );
        }
    }

    #[test]
    fn an_exit_that_cannot_tell_the_removal_leaves_the_other_exits_and_any_other_error_ends() {
        assert!(other_exit_applies(RecoveryError::RemovalNotShown).unwrap());
        for error in [
            RecoveryError::Profile(ProfileError::ListingUnconfirmed),
            RecoveryError::NotARecoveryLeftover,
        ] {
            assert!(!other_exit_applies(error).unwrap());
        }

        let ended = other_exit_applies(RecoveryError::GateRefused).unwrap_err();

        assert!(
            matches!(ended, CommandError::Recovery(RecoveryError::GateRefused)),
            "{ended}"
        );
    }

    #[test]
    fn each_removal_has_its_own_reason_and_its_own_word_for_scripts() {
        assert_eq!(
            removal_reason(Removal::KeyRevoked),
            "a list the node serves revokes this device's key"
        );
        assert_eq!(
            removal_reason(Removal::NothingWasSent),
            "nothing of this recovery ever left the device"
        );
        assert_eq!(removal_word(Removal::KeyRevoked), "key-revoked");
        assert_eq!(removal_word(Removal::NothingWasSent), "nothing-was-sent");
    }

    #[test]
    fn a_finish_prints_the_account_and_the_version_of_the_list_that_lists_the_device() {
        let mut out = Vec::new();

        write_finished(&mut out, "ab", 7).unwrap();

        assert_eq!(
            String::from_utf8(out).unwrap(),
            "account-id ab\ndevice-list-version 7\n"
        );
    }

    #[test]
    fn a_give_up_prints_the_account_and_the_word_of_the_removal() {
        let mut out = Vec::new();

        write_given_up(&mut out, "ab", Removal::KeyRevoked).unwrap();
        write_given_up(&mut out, "cd", Removal::NothingWasSent).unwrap();

        assert_eq!(
            String::from_utf8(out).unwrap(),
            "account-id ab\nprofile-removed key-revoked\n\
             account-id cd\nprofile-removed nothing-was-sent\n"
        );
    }

    #[test]
    fn a_stuck_profile_that_the_node_took_again_prints_the_account_and_the_word_for_scripts() {
        let mut out = Vec::new();

        write_publication_resumed(&mut out, "ab").unwrap();

        assert_eq!(
            String::from_utf8(out).unwrap(),
            "account-id ab\npublication-resumed\n"
        );
    }

    #[test]
    fn the_refusal_without_the_flag_names_the_flag_and_says_nothing_was_changed() {
        let text = CommandError::StuckNeedsAcceptance.to_string();

        assert!(text.contains("`--accept-data-loss`"), "{text}");
        assert!(text.contains("nothing was changed"), "{text}");
        assert!(text.contains("run `recover` again"), "{text}");
    }

    #[test]
    fn a_finish_that_removed_the_profile_says_the_device_was_not_recovered_and_to_recover_again() {
        let error = CommandError::RecoveryRemoved {
            reason: removal_reason(Removal::KeyRevoked),
        };

        assert_eq!(
            error.to_string(),
            "this device was not recovered: a list the node serves revokes this device's key; \
             the profile was removed, run `recover` again"
        );
    }
}
