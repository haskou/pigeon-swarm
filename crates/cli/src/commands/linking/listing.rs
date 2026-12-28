// SPDX-License-Identifier: AGPL-3.0-only
//! Steps 3 and 4 on the existing device (spec section 3.2; ADR 0025 section 2.8.4, rules A1 to A9):
//! the account number of this account and an exact `yes` (A6), then the reply of the new device,
//! read through the one reader that asks the linking state first (A1), and the listing in
//! `DeviceList` v+1, which the SDK signs and publishes.
//!
//! The pending linking lives 10 minutes after the send (LV10): its deadline ends the question and
//! the wait for the reply, also while a line is awaited, and every end without a listing says that
//! the seed was already sent. The wait reads the own mailbox through the linking-only read of the
//! SDK: a blob that is not the linking handler's stays at the node, unopened and unconfirmed, so
//! the next `receive` shows it. A read that comes back full with no linking blob ends the wait (the
//! reply may be behind the blobs it left): nothing is lost, and the user reads the mailbox with
//! `receive` and links again.
//!
//! Overflow grants are never taken from the listed device: they are dropped and wiped with it when
//! the listing ends (spec section 3.8.11), and the user was told after the send.

use std::{
    future::Future,
    io::{Read, Write},
    time::Duration,
};

use pigeon_sdk::{
    DeviceFingerprint, Profile, Receiver,
    error::SdkError,
    linking::{OwnLinking, PENDING_LINKING_TIMEOUT, PendingLinking, ReplyEvent, StepFour},
    linking_code::CheckCode,
    port::{IntroNode, NetworkEntry, OwnMailboxNode},
};

use super::{
    LinkingFailure,
    refusal::{after_send, step_four_failure},
    screens::{existing_account_number, listed_lines},
    wait::{Deadline, Interrupt, Lines, Waited, or_interrupt, race},
};
use crate::{
    args::ApproveLinkArgs,
    commands::{
        CommandError, POLL_INTERVAL,
        revoke_device::{answer, connect},
    },
};

/// What the wait pauses for between two tries: a read that failed on both sources (the SDK
/// returns it at once, so without the pause the wait would reconnect in a loop), a linking blob
/// that was dropped, and a listing that consumed nothing. Waiting for the reply is the SDK's: it
/// reads at a notice while a stream is up and at [`POLL_INTERVAL`] while it is not (ADR 0036
/// section 2.4).
const RETRY_PAUSE: Duration = POLL_INTERVAL;

/// The pending linking of the existing device, as steps 3 and 4 use it.
pub trait PendingSide {
    /// The account number to show; `None` once the linking is over (the SDK
    /// wipes it at its timeout).
    fn account_number(&mut self) -> impl Future<Output = Option<CheckCode>>;

    /// Records the user's yes; `false` when the linking is over.
    fn confirm(&mut self) -> impl Future<Output = bool>;

    /// Ends the linking and wipes it (`cancel_pending`).
    fn end(&mut self) -> impl Future<Output = ()>;

    /// Whether the linking is over (its timeout passed, or it ended).
    fn over(&mut self) -> impl Future<Output = bool>;
}

/// The profile's own linking state.
pub struct OwnPending<'profile>(pub &'profile OwnLinking);

impl PendingSide for OwnPending<'_> {
    async fn account_number(&mut self) -> Option<CheckCode> {
        self.0
            .lock()
            .await
            .pending()
            .map(|pending| pending.account_number())
    }

    async fn confirm(&mut self) -> bool {
        self.0
            .lock()
            .await
            .pending()
            .map(PendingLinking::confirm_account_number)
            .is_some()
    }

    async fn end(&mut self) {
        self.0.lock().await.cancel_pending();
    }

    async fn over(&mut self) -> bool {
        self.0.lock().await.pending().is_none()
    }
}

/// The deadline of the pending linking (LV10), read from the SDK.
struct PendingTimeout<'side, P>(&'side mut P);

impl<P: PendingSide> Deadline for PendingTimeout<'_, P> {
    type End = ();

    async fn check(&mut self) -> Option<()> {
        self.0.over().await.then_some(())
    }
}

/// Step 3: shows the account number on `notes` and waits for an exact `yes`
/// on `lines`, while the pending linking lives.
///
/// # Errors
/// [`LinkingFailure::ExistingNumbersNotConfirmed`] for every other answer
/// (the linking is ended); [`LinkingFailure::NoAnswerAfterSend`] at the
/// timeout; [`LinkingFailure::CancelledAfterSend`] for Ctrl-C.
pub async fn confirm_listing_number<P, S>(
    pending: &mut P,
    lines: &mut Lines<S>,
    interrupt: &mut Interrupt,
    notes: &mut impl Write,
) -> Result<(), CommandError>
where
    P: PendingSide,
    S: Read + Send + 'static,
{
    let Some(number) = pending.account_number().await else {
        return Err(LinkingFailure::NoAnswerAfterSend.into());
    };
    notes.write_all(existing_account_number(&number).as_bytes())?;
    notes.flush()?;
    let answered = race(
        || lines.read(|source| answer::confirmed(source)),
        interrupt,
        &mut PendingTimeout(pending),
    )
    .await;
    match answered {
        Waited::Read(Some(Ok(()))) => {
            if pending.confirm().await {
                Ok(())
            } else {
                Err(LinkingFailure::NoAnswerAfterSend.into())
            }
        }
        Waited::Read(Some(Err(_)) | None) => {
            pending.end().await;
            Err(LinkingFailure::ExistingNumbersNotConfirmed.into())
        }
        Waited::Over(()) => Err(LinkingFailure::NoAnswerAfterSend.into()),
        Waited::Interrupted => {
            pending.end().await;
            Err(LinkingFailure::CancelledAfterSend.into())
        }
    }
}

/// What one read of the own mailbox gave the listing.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::commands) enum ReplyRead {
    /// The confirmed reply is held: step four can run.
    Held,
    /// Nothing for the linking yet: read again.
    Nothing,
}

/// Step 4: reads the own mailbox until the reply is held, then lists the new
/// device; the result line goes to `out`. A refusal ends the linking.
///
/// # Errors
/// [`LinkingFailure::NewDeviceRefused`] for the reply of kind "refused";
/// [`LinkingFailure::ReplyRefused`] for a reply that breaks a rule;
/// [`LinkingFailure::NoAnswerAfterSend`] at the timeout; the failures of step
/// four; [`LinkingFailure::CancelledAfterSend`] for Ctrl-C.
pub async fn list_new_device<N, I>(
    args: &ApproveLinkArgs,
    profile: &Profile,
    inbox: &mut Receiver<'_, N, I>,
    interrupt: &mut Interrupt,
    out: &mut impl Write,
    notes: &mut impl Write,
) -> Result<(), CommandError>
where
    N: OwnMailboxNode,
    I: IntroNode,
{
    let mut pending = OwnPending(profile.linking());
    // Once the reply is held, the reader has taken it: step four is tried
    // again after a failed fetch (nothing was consumed), never read again.
    let mut held = false;
    loop {
        if pending.over().await {
            return Err(LinkingFailure::NoAnswerAfterSend.into());
        }
        if !held {
            let waited = race(
                || next_reply(inbox),
                interrupt,
                &mut PendingTimeout(&mut pending),
            )
            .await;
            match waited {
                Waited::Read(read) => held = matches!(read?, ReplyRead::Held),
                Waited::Over(()) => return Err(LinkingFailure::NoAnswerAfterSend.into()),
                Waited::Interrupted => {
                    pending.end().await;
                    return Err(LinkingFailure::CancelledAfterSend.into());
                }
            }
        }
        if held && step_four(args, profile, out, notes).await?.is_some() {
            return Ok(());
        }
        let pause = tokio::time::sleep(RETRY_PAUSE);
        if or_interrupt(pause, interrupt).await.is_none() {
            pending.end().await;
            return Err(LinkingFailure::CancelledAfterSend.into());
        }
    }
}

/// The next linking event of the own mailbox and intro queue, waited for by the
/// SDK: the reader that gives the linking handler its blobs first (A1) and
/// leaves every other blob at the node, so a message that arrives during the
/// wait is shown by the next `receive` (see the module documentation of the
/// guide, "approve-link"). The wait is as long as the linking lives; the
/// deadline of the pending linking ends it first.
async fn next_reply<N: OwnMailboxNode, I: IntroNode>(
    inbox: &mut Receiver<'_, N, I>,
) -> Result<ReplyRead, CommandError> {
    let event = inbox
        .receive_linking(PENDING_LINKING_TIMEOUT, POLL_INTERVAL)
        .await;
    reply_read(event)
}

/// What one linking-only read of the own mailbox means for the wait.
///
/// # Errors
/// [`LinkingFailure::NewDeviceRefused`] for the reply of kind "refused";
/// [`LinkingFailure::ReplyRefused`] for a reply that breaks a rule;
/// [`LinkingFailure::OwnMailboxFull`] for a read that may have left the reply
/// behind; the failure of every other error of the read, told as an end after
/// the send. A transport error is no end: the read is made again.
pub(in crate::commands) fn reply_read(
    read: Result<ReplyEvent, SdkError>,
) -> Result<ReplyRead, CommandError> {
    match read {
        Ok(ReplyEvent::Held) => Ok(ReplyRead::Held),
        Ok(ReplyEvent::Cancelled) => Err(LinkingFailure::NewDeviceRefused.into()),
        Ok(ReplyEvent::Dropped) | Err(SdkError::Transport(_)) => Ok(ReplyRead::Nothing),
        Err(SdkError::Linking(reply)) => Err(LinkingFailure::ReplyRefused(reply).into()),
        Err(SdkError::OwnMailboxPageFull) => Err(LinkingFailure::OwnMailboxFull.into()),
        Err(other) => Err(after_send(other)),
    }
}

/// A9: lists the new device in `DeviceList` v+1 through the node of
/// `--node`, from the records this profile published. `Some` once listed;
/// `None` when nothing was consumed (the node cannot be reached, or its list
/// cannot be fetched) and the wait goes on.
async fn step_four(
    args: &ApproveLinkArgs,
    profile: &Profile,
    out: &mut impl Write,
    notes: &mut impl Write,
) -> Result<Option<()>, CommandError> {
    // Before the listing, every error of this device is one after the send.
    let account = profile.device_account().map_err(after_send)?;
    let account_id = account.account_id().map_err(after_send)?;
    let records = profile
        .published_records(&account_id)
        .map_err(after_send)?
        .ok_or_else(|| after_send(SdkError::OwnRecordsNotPublished))?;
    let (identity_doc_bytes, _) = records.records_to_hand_out().map_err(after_send)?;
    let public = NetworkEntry::public();
    let Ok(mut directory) = connect(public, &args.node, args.dial.third_party).await else {
        // Nothing was consumed: the node is asked again until the timeout.
        tracing::warn!("the node of --node cannot be reached for the listing");
        return Ok(None);
    };
    let listed = profile
        .linking()
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut directory,
            profile,
            account: &account,
            identity_doc: records.identity_doc(),
            identity_doc_bytes,
            held_device_list: records.kept_list(),
        })
        .await;
    let linked = match listed {
        Ok(Some(linked)) => linked,
        Ok(None) => return Err(LinkingFailure::NoAnswerAfterSend.into()),
        Err(error) => {
            return match step_four_failure(error) {
                None => Ok(None),
                Some(failure) => Err(failure.into()),
            };
        }
    };
    let fingerprint = DeviceFingerprint::of(linked.device_key());
    let (line, note) = listed_lines(linked.device_id(), &fingerprint, linked.list_version());
    writeln!(out, "{line}").map_err(CommandError::Output)?;
    writeln!(notes, "{note}")?;
    Ok(Some(()))
}
