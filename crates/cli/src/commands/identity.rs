// SPDX-License-Identifier: AGPL-3.0-only
//! The identity and recovery commands (`create-identity`'s publication, `recover`,
//! `answer-change`), with their account-finding and answer helpers.

use std::path::Path;

use pigeon_platform::clock::{Clock, SystemClock};
use pigeon_sdk::{
    ChangeId, DeviceIdentity, NoticeAnswer, Profile, ProfileError, PublishRequest,
    RecoveryCandidate, RecoveryError, error::SdkError,
};
use zeroize::Zeroizing;

use super::{CommandError, connector, recovery_connector, revoke_device::hand_off_lines};
use crate::{
    args::{AnswerChangeArgs, CreateIdentityArgs, RecoverArgs, RecoverMode},
    notices::SEED_SENTENCE,
};

/// `answer-change`: answers one own-device change of `profile`, `mine` or
/// `not-mine` (ADR 0027 section 2.4). The answer is local: nothing is signed,
/// revoked or sent. Standard output gets one line, and for `not-mine` the
/// pointer to the seed-exposure guidance.
///
/// # Errors
/// [`CommandError::Answer`] when no notice has the change id or it was
/// answered already; a notices record that does not decode.
pub fn answer_change(args: &AnswerChangeArgs, profile: &Profile) -> Result<(), CommandError> {
    answer_change_to(args, profile, &mut std::io::stdout().lock())
}

/// [`answer_change`] writing to `out`. For `not-mine` the lines that name the
/// command that revokes what the notices of the change name follow the answer
/// (they are read before the answer is stored; the answer revokes nothing).
pub(super) fn answer_change_to(
    args: &AnswerChangeArgs,
    profile: &Profile,
    out: &mut impl std::io::Write,
) -> Result<(), CommandError> {
    let change = ChangeId::new(args.change);
    let hand_off = if args.answer == NoticeAnswer::NotMine {
        hand_off_lines(profile, change)?
    } else {
        Vec::new()
    };
    profile.answer_own_device_list_change(change, args.answer)?;
    write_answer(out, args.change, args.answer).map_err(CommandError::Output)?;
    for line in hand_off {
        writeln!(out, "{line}").map_err(CommandError::Output)?;
    }
    Ok(())
}

/// What `answer-change` prints once the answer is stored.
pub(super) fn write_answer(
    out: &mut impl std::io::Write,
    change: u64,
    answer: NoticeAnswer,
) -> std::io::Result<()> {
    let word = match answer {
        NoticeAnswer::Mine => "mine",
        NoticeAnswer::NotMine => "not-mine",
    };
    writeln!(out, "change {change} answered: {word}")?;
    writeln!(
        out,
        "The answer is local: nothing was signed, revoked or sent, and the account did not change."
    )?;
    if answer == NoticeAnswer::NotMine {
        writeln!(out, "{SEED_SENTENCE}")?;
    }
    Ok(())
}

/// What `recover` says on `notes` once the account is found and before anything
/// is made or changed: the account the seed derives, so the user can check that
/// it is theirs (spec section 3.5; the safety number belongs to F09). A typo seed
/// never gets here: no node holds its account. `--finish` and `--give-up` speak of the profile
/// themselves, once it was opened: the words depend on what the profile is.
pub(super) fn found_account_note(mode: RecoverMode, account_id: &str) -> String {
    let next = match mode {
        RecoverMode::Recover => {
            "If this is not your account, stop now (Ctrl-C): nothing has been made yet.\n\
             Making the profile of this device takes about a second.\n"
        }
        RecoverMode::Finish | RecoverMode::GiveUp => "",
        RecoverMode::Resume => {
            "Publishing the bundle and the one-time prekeys of the profile of this device; \
             no device list is signed.\n"
        }
    };
    format!("Account found on the node: {account_id}\n{next}")
}

/// The first half of every `recover` mode: derives the account of `typed_seed`,
/// finds it on the node, and shows it on `notes` before the profile is touched.
/// Returns the candidate and the account id as hexadecimal.
///
/// The seed is held by the SDK from here on; the typed copy is wiped before
/// this returns, not when the command ends.
///
/// # Errors
/// [`CommandError::SeedNotText`] for a seed line that is not text;
/// [`CommandError::SeedRefused`] for a typed seed that is not a seed (a wrong
/// length, a character that is not accepted, check letters that do not
/// match), before any node is asked;
/// [`CommandError::Recovery`] when the node does not know the account (a typo
/// seed), serves a record that does not verify, or holds no device list;
/// [`CommandError::Terminal`] when `notes` cannot be written.
pub(super) async fn find_account(
    args: &RecoverArgs,
    typed_seed: Zeroizing<Vec<u8>>,
    notes: &mut impl std::io::Write,
) -> Result<(RecoveryCandidate, String), CommandError> {
    let text = std::str::from_utf8(&typed_seed).map_err(|_| CommandError::SeedNotText)?;
    let environment = crate::profile::profile_environment().with_first_run_choice(args.first_run);
    let candidate = pigeon_sdk::recovery::begin_recovery_in(
        &recovery_connector(args),
        &args.node,
        text,
        environment,
    )
    .await
    .map_err(|error| match error {
        RecoveryError::Seed(_) => CommandError::SeedRefused(error),
        other => CommandError::Recovery(other),
    })?;
    drop(typed_seed);
    let account_id = pigeon_sdk::lowercase_hex(candidate.account_id().as_bytes());
    tracing::info!(account_id = %account_id, "account found on the node");
    notes.write_all(found_account_note(args.mode, &account_id).as_bytes())?;
    notes.flush()?;
    Ok((candidate, account_id))
}

/// `recover`: find the account of `typed_seed` on the node, show it, make the
/// profile at `args.profile` under `password`, list this device and publish its
/// bundle and one-time prekeys (flow F08, identity part).
///
/// The seed is held by the SDK only until the profile has sealed it; this
/// function keeps no copy. `notes` gets the account id before the profile is
/// made; standard output gets the account id and the device id, as two lines,
/// once the device is listed; the log gets the same ids and the version of the
/// new `DeviceList`.
///
/// # Errors
/// [`CommandError::SeedNotText`] for a seed line that is not text;
/// [`CommandError::SeedRefused`] for a typed seed that is not a seed (a wrong
/// length, a character that is not accepted, check letters that do not
/// match), before any node is asked;
/// [`CommandError::Recovery`] when the node does not know the account, serves a
/// record that does not verify, or refuses the listing;
/// [`CommandError::UnconfirmedProfile`] when the recovery stopped and left its
/// profile on disk; [`CommandError::Sdk`] for the transport.
pub async fn recover(
    args: &RecoverArgs,
    password: &[u8],
    typed_seed: Zeroizing<Vec<u8>>,
    notes: &mut impl std::io::Write,
) -> Result<(), CommandError> {
    recover_at(args, password, typed_seed, notes, &SystemClock).await
}

/// [`recover`] with the clock the bundle and the prekeys are signed at, so a
/// test can stop a recovery after its list is published.
///
/// # Errors
/// As [`recover`].
pub(super) async fn recover_at(
    args: &RecoverArgs,
    password: &[u8],
    typed_seed: Zeroizing<Vec<u8>>,
    notes: &mut impl std::io::Write,
    clock: &dyn Clock,
) -> Result<(), CommandError> {
    let (candidate, account_id) = find_account(args, typed_seed, notes).await?;
    // The lowest free id of the fetched list: the id `activate` gives the
    // device, read before the candidate is consumed.
    let device_id = candidate.device_id()?;
    let recovered = candidate
        .activate(
            &recovery_connector(args),
            &args.profile.profile,
            password,
            args.one_time_prekeys,
            clock,
        )
        .await
        .map_err(|error| settled_or_failed(error, &args.profile.profile))?;
    tracing::info!(
        device_id = device_id.get(),
        device_list_version = recovered.device_list_version,
        one_time_prekeys = recovered.published.one_time_prekeys_stored,
        "device listed and published"
    );
    println!("account-id {account_id}");
    println!("device-id {}", device_id.get());
    Ok(())
}

/// The reason `recover` gives when the node's list no longer lets this device
/// keep the id it chose. The SDK reports two causes under one error
/// (`RecoveryError::DeviceIdTaken`): the list the node serves already revokes
/// this device's key, or another device took its id. Both end the same way, so
/// the text names both and points to the operation that settles them.
const KEY_CANNOT_STAY_LISTED: &str = "the list the node serves revokes this device's key, or another device took the device \
     id this device chose";

/// What a failed `activate` is to the user. One fact decides, never the error
/// (ADR 0025 2.8.4, the recovery paragraph): whether the profile is still on
/// disk. A profile the recovery left behind is unconfirmed, whatever stopped the
/// recovery (a refusal, a timeout, a list not served back), and the message tells
/// the user to keep it and to settle it with `--finish` or `--give-up`, or with
/// `--resume` when only the bundle and the prekeys are missing. Without a profile
/// nothing left the device and the error is passed on as it is.
pub(super) fn settled_or_failed(error: RecoveryError, profile: &Path) -> CommandError {
    // A path that already held a profile is refused before anything is made: that
    // profile is not one this recovery left.
    let refused_existing = matches!(error, RecoveryError::Profile(ProfileError::AlreadyExists));
    if refused_existing || !profile.exists() {
        return CommandError::Recovery(error);
    }
    let reason = match error {
        RecoveryError::DeviceIdTaken => KEY_CANNOT_STAY_LISTED.to_owned(),
        // The SDK text ends in "try again", which a plain `recover` cannot do on
        // a path that holds the kept profile (it is refused).
        RecoveryError::VersionFloorNotReached => {
            "the node kept reporting a newer device list than this device could sign above"
                .to_owned()
        }
        other => other.to_string(),
    };
    CommandError::UnconfirmedProfile {
        reason,
        profile: profile.to_path_buf(),
    }
}

/// `create-identity`, second half: publish the records and the one-time
/// prekeys of a confirmed identity on the node.
///
/// The profile of `identity` keeps the device key and the registration id the
/// records carry, the ids of the published one-time prekeys and, sealed under
/// its root key, their private halves, written before anything is sent. The
/// copy of the private halves in the returned value is dropped (and wiped) when
/// the command ends. The account id is public and goes to standard output as
/// one line.
///
/// # Errors
/// [`CommandError::FirstRecordsNotConfirmed`] when the first records were signed and kept and
/// the send did not end in a read-back (a node that cannot be reached, refuses a record or does
/// not serve the records back after the keep): it names `resend-first-publication`. Any other
/// [`CommandError`] for a failure before the keep, when nothing was kept and nothing was sent,
/// and when the state of the profile cannot be read (that is logged as a warning).
pub async fn publish_identity(
    args: &CreateIdentityArgs,
    identity: &mut DeviceIdentity,
) -> Result<(), CommandError> {
    publish_identity_at(args, identity, &SystemClock).await
}

/// [`publish_identity`] with the clock the first records are signed at, so a test can stop the
/// node after the probe, when the records are about to be signed.
///
/// # Errors
/// As [`publish_identity`].
pub(super) async fn publish_identity_at(
    args: &CreateIdentityArgs,
    identity: &mut DeviceIdentity,
    clock: &dyn Clock,
) -> Result<(), CommandError> {
    let request = PublishRequest {
        node_address: args.node.clone(),
        networks: args.networks.clone(),
        one_time_prekeys: args.one_time_prekeys,
    };
    let sent = identity
        .publish(
            &connector(std::slice::from_ref(&args.node), args.dial.third_party),
            &request,
            clock,
        )
        .await;
    let published =
        sent.map_err(|cause| failed_publication(cause, identity, &args.profile.profile))?;
    let account_id = pigeon_sdk::lowercase_hex(&published.account_id);
    tracing::info!(
        account_id = %account_id,
        one_time_prekeys = published.one_time_prekeys_stored,
        "identity published and read back"
    );
    if published.one_time_prekeys_rejected > 0 {
        tracing::warn!(
            rejected = published.one_time_prekeys_rejected,
            "the node did not add some one-time prekeys"
        );
    }
    println!("account-id {account_id}");
    Ok(())
}

/// What a failed first send is to the user: one fact decides, never the error. A publication
/// kept on the profile (its record and its private prekeys, written in one transaction before
/// the first request) means the first records are signed and kept, and the way on is
/// `resend-first-publication`; with nothing kept (and nothing sent) the error passes on as it
/// is. A state that cannot be read is logged, and the error of the send stays the error.
fn failed_publication(cause: SdkError, identity: &DeviceIdentity, profile: &Path) -> CommandError {
    match identity.publication_status() {
        Ok(status) if status.pending_at.is_some() => CommandError::FirstRecordsNotConfirmed {
            profile: profile.to_path_buf(),
            cause,
        },
        Ok(_) => CommandError::Sdk(cause),
        Err(unread) => {
            tracing::warn!(
                error = %unread,
                "the state of the first publication could not be read after a failed send"
            );
            CommandError::Sdk(cause)
        }
    }
}
