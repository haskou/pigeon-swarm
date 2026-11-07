// SPDX-License-Identifier: AGPL-3.0-only
//! `recover --finish` and `recover --give-up`: settle the unconfirmed profile
//! that a recovery left behind (ADR 0025 section 2.8.4, the recovery paragraph,
//! points 2 and 3; card PS-733 for the operations, PS-692 for the commands).
//!
//! Both operations sign a `DeviceList`, so the SDK takes the result of the gate
//! in front of the signature. Here the gate is the password the user typed (or
//! the password file): the commands run only after a password was read, and the
//! SDK unlocks the profile with it again, so a wrong password signs nothing.
//! Both need the seed, as the operations are made of the account the seed
//! derives; `recover` stays the only command that reads one.

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    Libp2pConnector, RecoveryError,
    recovery::{Finish, GateResult, Removal},
};
use zeroize::Zeroizing;

use super::{CommandError, find_account};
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
        other => CommandError::Recovery(other),
    }
}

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
            &Libp2pConnector,
            &args.profile.profile,
            password,
            GateResult::PasswordVerified,
            args.one_time_prekeys,
            &SystemClock,
        )
        .await
        .map_err(settle_refused)?;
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
/// the unconfirmed profile at `args.profile`: a list that revokes its key is
/// signed and published, and the profile is removed only after a list the node
/// serves shows the key revoked. Standard output gets the account id and the
/// word that says why the profile went.
///
/// # Errors
/// As [`finish`], without the bundle; the profile is kept on every error.
pub async fn give_up(
    args: &RecoverArgs,
    password: &[u8],
    typed_seed: Zeroizing<Vec<u8>>,
    notes: &mut impl std::io::Write,
) -> Result<(), CommandError> {
    let (candidate, account_id) = find_account(args, typed_seed, notes).await?;
    let removal = candidate
        .give_up(
            &Libp2pConnector,
            &args.profile.profile,
            password,
            GateResult::PasswordVerified,
        )
        .await
        .map_err(settle_refused)?;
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
    write_given_up(&mut std::io::stdout().lock(), &account_id, removal)
        .map_err(CommandError::Output)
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
