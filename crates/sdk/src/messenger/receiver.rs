// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the own mailbox and the own intro queue of a device.
//!
//! The [`Receiver`] has two sources (ADR 0021 sections 2.7 and 2.13): the own
//! mailbox, read on a class U connection with the mailbox key, and the own
//! device intro queue, read on a class N connection with the device key (the
//! read names the own account, which a class U connection must never do). They
//! never share a connection.
//!
//! **Every blob of both sources goes to the linking state first** (rule A1 of
//! ADR 0025 section 2.8.4), then to the profile's inbox: a blob that names the
//! pending temporary identity is the linking handler's and is never given to the
//! normal handler, whatever the handler does with it.
//!
//! **Confirming** (ADR 0021 sections 2.7 and 2.8). Reading removes nothing: the
//! node deletes a blob only when the receiver confirms it, so the receiver
//! confirms a blob only when it is done with it, and never earlier:
//!
//! - a blob that can never open ([`refusal`]: garbled, replayed, from an
//!   unknown sender, refused by the contact rules) is confirmed in the round it
//!   is classed, which frees its share of the blob and byte caps of the queue;
//! - a blob that opened is confirmed after the caller has its outcome: by the
//!   next [`Receiver::poll`], or by [`Receiver::confirm_delivered`], which a
//!   caller that must show the message first calls once it did;
//! - a blob refused for a local cause (contention, no held prekeys, a database
//!   fault) is never confirmed and is opened again by the next poll, so no
//!   honest message is deleted unopened.
//!
//! **Prekeys.** After the first round of [`Receiver::poll`] that read both
//! sources and handled no blob, the receiver refills the one-time prekeys on its
//! class N connection and settles the custody of the retired ones (`prekeys`).
//!
//! The receiver names a blob by the digest of the bytes it read (see
//! `cursor`), keeps those digests in memory only and prunes them to the latest
//! answer, so a blob that the node drops (expiry, another reader's confirm)
//! never shifts what the receiver skips. After a restart nothing is remembered:
//! a delivered blob that the node still serves opens as a replay, which is
//! permanent, shows nothing and is confirmed.

use std::{collections::VecDeque, sync::Arc, time::Duration};

use pigeon_core::payload::BlobSource;
use pigeon_crypto::clock::Clock;
use pigeon_platform::error_chain::chain_text;
use pigeon_store::own_mailboxes::OwnMailbox;

use self::answer::{PutOn, put_on};
use self::cursor::{Digest, SourceCursor};
use crate::{
    device_account::DeviceAccount,
    error::{SdkError, TransportError},
    linking::{InboxOutcome, OwnLinking, ReplyEvent},
    port::{IntroNode, OutboundNode, OwnMailboxNode},
    profile::{Profile, devices::grants::receive::HeldGrantConfirmer},
};

mod answer;
mod confirm;
mod cursor;
mod handler;
mod open;
mod prekeys;
mod refusal;
#[cfg(test)]
mod tests;

pub(crate) use self::handler::{Opens, ProfileOpens};

/// The shortest wait between two reads of the own mailbox that
/// [`Receiver::receive`] accepts: 500 ms.
///
/// A protocol floor, not a setting (spec section 4.5, "Reading the own
/// mailbox", and the decision log in section 1): a zero or tiny interval makes back-to-back fetches
/// that load the node, so no caller can lower it and no configuration file holds it.
pub const MIN_RECEIVE_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Reads the mailbox that [`Messenger::publish_inbox`](super::Messenger::publish_inbox)
/// opened and the intro queue of the same device.
pub struct Receiver<'profile, N: OwnMailboxNode, I: IntroNode> {
    /// The class U connection: the own mailbox.
    mailbox_node: N,
    /// The class N connection: the own intro queue, and the delivery of the
    /// answer to an accepted correspondent's intro message (`answer`).
    intro_node: I,
    /// The `Put` of `intro_node` when it writes into mailboxes: set only by
    /// [`Receiver::over`]; `None` in the tests that build a receiver from parts,
    /// whose answers go through the intro queue.
    put: Option<PutOn<I>>,
    account: Arc<DeviceAccount>,
    /// The clock of the confirm time of the own mailbox (ADR 0021 section 2.11).
    clock: Arc<dyn Clock>,
    /// The profile, for the intro read and confirm (its device key proves them)
    /// and for the removed-state permit those take.
    profile: &'profile Profile,
    /// The normal handler: reached only by blobs the linking state left alone.
    opens: Box<dyn Opens + 'profile>,
    /// The class N directory connection that confirms a grant received on a
    /// `0x01` record (`device_send/grant_confirm.rs`); `None` when the node
    /// could not be dialled, and then every such grant is dropped.
    directory: Option<Box<dyn HeldGrantConfirmer + 'profile>>,
    mailbox: OwnMailbox,
    /// The linking state of the device, asked first about every blob.
    linking: OwnLinking,
    /// The digests of the blobs of the mailbox that were handled (see
    /// `cursor`): the node returns the whole mailbox, oldest first, and drops
    /// only what a confirm names or what expired.
    mailbox_cursor: SourceCursor,
    /// The same for the intro queue.
    intro_cursor: SourceCursor,
    /// What an own-mailbox read made for a send
    /// ([`Receiver::take_grants_from_mailbox`]) opened: a message that arrived
    /// meanwhile is kept here and returned by the next [`Receiver::poll`], never
    /// lost to the send that happened to read it.
    opened_early: VecDeque<Parked>,
    /// The error of the last read of each source, `None` when that read worked:
    /// a source that fails does not hide the other one, and the failure stays
    /// visible here ([`Receiver::last_mailbox_error`]).
    last_errors: LastErrors,
    /// The prekey step ran (`prekeys`): it runs once per receiver.
    prekeys_kept: bool,
}

/// An outcome that waits for the next [`Receiver::poll`], with the digest of
/// the blob it came from.
struct Parked {
    outcome: InboxOutcome,
    digest: Digest,
}

/// What the last read of each source ended with.
#[derive(Default)]
struct LastErrors {
    mailbox: Option<TransportError>,
    intro: Option<TransportError>,
}

/// What a read round takes out of the blobs it reads (the one seam between
/// [`Receiver::poll`] and [`Receiver::poll_linking`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Take {
    /// Every blob: the linking state first, then the normal handler (rule A1).
    Everything,
    /// Only the blobs the linking state takes. A blob it leaves alone is not
    /// opened, not marked handled and not confirmed: the node keeps it for a
    /// later read of the kind [`Take::Everything`].
    LinkingOnly,
}

/// How one source read ended, once a transport failure is kept apart.
enum Read {
    Blob(InboxOutcome),
    Nothing,
    Failed(TransportError),
}

impl<'profile, N: OwnMailboxNode, I: IntroNode> Receiver<'profile, N, I> {
    /// The receiver of `profile`: its inbox opens the blobs and its one linking
    /// state is asked first.
    pub(super) fn over(
        profile: &'profile Profile,
        account: Arc<DeviceAccount>,
        clock: Arc<dyn Clock>,
        (mailbox_node, intro_node): (N, I),
        (mailbox, directory): (OwnMailbox, Option<Box<dyn HeldGrantConfirmer + 'profile>>),
    ) -> Self
    where
        I: OutboundNode,
    {
        Self {
            mailbox_node,
            intro_node,
            put: Some(put_on::<I>),
            account,
            clock: Arc::clone(&clock),
            profile,
            opens: Box::new(ProfileOpens::new(profile.inbox(clock))),
            directory,
            mailbox,
            linking: profile.linking().clone(),
            mailbox_cursor: SourceCursor::default(),
            intro_cursor: SourceCursor::default(),
            opened_early: VecDeque::new(),
            last_errors: LastErrors::default(),
            prekeys_kept: false,
        }
    }

    /// A receiver over the given parts, for the tests that play the two sources
    /// with scripted nodes and count the blobs that reach the handler. Its
    /// clock is the system clock; [`Receiver::with_clock`] replaces it.
    #[cfg(test)]
    pub(crate) fn from_parts(
        profile: &'profile Profile,
        account: Arc<DeviceAccount>,
        (mailbox_node, intro_node): (N, I),
        opens: Box<dyn Opens + 'profile>,
        (mailbox, linking): (OwnMailbox, OwnLinking),
    ) -> Self {
        Self {
            mailbox_node,
            intro_node,
            put: None,
            account,
            clock: Arc::new(pigeon_platform::clock::SystemClock),
            profile,
            opens,
            directory: None,
            mailbox,
            linking,
            mailbox_cursor: SourceCursor::default(),
            intro_cursor: SourceCursor::default(),
            opened_early: VecDeque::new(),
            last_errors: LastErrors::default(),
            prekeys_kept: false,
        }
    }

    /// This receiver reading the time of its confirms from `clock`.
    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Reads the own mailbox and then the own intro queue once and returns the
    /// first new blob that the linking handler takes or that opens as a message.
    ///
    /// Each source is read on its own: a transport error of one is kept
    /// ([`Receiver::last_mailbox_error`], [`Receiver::last_intro_error`]) and
    /// logged without any blob bytes, and the other source is still read. The
    /// intro queue is held by the first intro node only (rule C1), so a node
    /// that refuses that read must not hide a message waiting in the mailbox.
    ///
    /// After it reads a source, the poll confirms the blobs of that source whose
    /// confirm is due: the ones that can never open, and the ones whose outcome
    /// the caller of the last poll has taken (see the module documentation). A
    /// confirm that fails is logged and sent again by a later poll while the
    /// node still serves the blob; it never fails the poll.
    ///
    /// The linking state is the one of this device ([`Messenger::linking`](super::Messenger::linking)),
    /// the instance that ran `offer` and `send`: it alone knows the pending
    /// temporary identity. The caller does not pass one, so a fresh state with
    /// nothing pending cannot void rule A1. A task that holds the
    /// guard of [`OwnLinking::lock`] makes this wait, so release the guard
    /// before polling from the same task.
    ///
    /// # Errors
    /// [`SdkError::Transport`] only when both sources fail (the error of the
    /// mailbox; the intro error is behind [`Receiver::last_intro_error`]);
    /// [`SdkError::OwnDeviceRemoved`] for a removed device (its intro read signs
    /// with the device key), which ends the poll at once; [`SdkError::Linking`]
    /// when the linking handler took a reply that broke the strict reader (the
    /// linking is over and the blob is not handed on), also at once.
    pub async fn poll(&mut self) -> Result<Option<InboxOutcome>, SdkError> {
        self.poll_taking(Take::Everything).await
    }

    /// [`Receiver::poll`] for a caller that waits for the linking handler's
    /// blob alone, as the existing device does while it waits for the reply of
    /// the new device: returns the event of the first blob the linking state
    /// takes, and leaves every other blob where it is.
    ///
    /// A blob the linking state does not take is never opened (no session or
    /// ratchet state moves), never marked handled and never confirmed, so the
    /// node keeps it and a later [`Receiver::poll`] or [`Receiver::receive`]
    /// reads it as usual. A blob the linking handler took is confirmed once, by
    /// the next poll of either kind, as for [`Receiver::poll`]. A blob that can
    /// never open is not looked at here, so it stays until a normal poll
    /// confirms it. The rest is as for [`Receiver::poll`]: both sources, the
    /// errors of one source kept apart, a parked linking event first (a parked
    /// message stays parked for the next normal poll).
    ///
    /// # Errors
    /// [`SdkError::OwnMailboxPageFull`] when the answer of the own mailbox is
    /// full (64 blobs, or more than 768 KiB of them: spec section 3.8.8,
    /// "Paging a capped answer") and the linking handler took none of its blobs:
    /// the node serves
    /// the oldest blobs first and only a confirm advances the page, so the reply
    /// may be behind them. Nothing is confirmed by this refusal; read with
    /// [`Receiver::receive`] and link again. The errors of [`Receiver::poll`]
    /// otherwise.
    pub async fn poll_linking(&mut self) -> Result<Option<ReplyEvent>, SdkError> {
        let taken = self.poll_taking(Take::LinkingOnly).await?;
        Ok(taken.and_then(|outcome| match outcome {
            InboxOutcome::Linking(event) => Some(event),
            // Only the linking state takes a blob in this mode; nothing else
            // can come out of it.
            InboxOutcome::Message(..)
            | InboxOutcome::UnconfirmedMessage(_)
            | InboxOutcome::Control => None,
        }))
    }

    /// The round of [`Receiver::poll`] and [`Receiver::poll_linking`].
    async fn poll_taking(&mut self, take: Take) -> Result<Option<InboxOutcome>, SdkError> {
        self.release_delivered();
        if let Some(parked) = self.take_parked(take) {
            self.mailbox_cursor.deliver(parked.digest);
            return Ok(Some(parked.outcome));
        }
        let mailbox = self.poll_source(BlobSource::Mailbox, take).await;
        let mailbox = self.settle(BlobSource::Mailbox, mailbox)?;
        let mailbox = match mailbox {
            Read::Blob(outcome) => return Ok(Some(outcome)),
            other => other,
        };
        let intro = self.poll_source(BlobSource::IntroQueue, take).await;
        let intro = self.settle(BlobSource::IntroQueue, intro)?;
        if let Read::Blob(outcome) = intro {
            return Ok(Some(outcome));
        }
        // Both sources were read and neither gave a blob to handle: only now
        // may a key be wiped, and only a round that opens blobs counts.
        if take == Take::Everything {
            self.keep_prekeys_after_reads().await;
        }
        match (mailbox, intro) {
            (Read::Failed(error), Read::Failed(_)) => Err(error.into()),
            _ => Ok(None),
        }
    }

    /// The parked outcome the next round hands out: the oldest, for a normal
    /// poll; the oldest linking event, for a linking-only one, which leaves the
    /// parked messages in their order.
    fn take_parked(&mut self, take: Take) -> Option<Parked> {
        match take {
            Take::Everything => self.opened_early.pop_front(),
            Take::LinkingOnly => {
                let first = self
                    .opened_early
                    .iter()
                    .position(|parked| matches!(parked.outcome, InboxOutcome::Linking(_)))?;
                self.opened_early.remove(first)
            }
        }
    }

    /// The error of the last read of the own mailbox, `None` when it worked.
    #[must_use]
    pub const fn last_mailbox_error(&self) -> Option<&TransportError> {
        self.last_errors.mailbox.as_ref()
    }

    /// The error of the last read of the own intro queue, `None` when it
    /// worked. A node that is not the custodian of the queue answers `DENIED`.
    #[must_use]
    pub const fn last_intro_error(&self) -> Option<&TransportError> {
        self.last_errors.intro.as_ref()
    }

    /// Keeps the transport error of one source read in its slot (and logs it
    /// typed, no bytes), clears the slot when the read worked, and lets every
    /// other error end the poll.
    fn settle(
        &mut self,
        source: BlobSource,
        read: Result<Option<InboxOutcome>, SdkError>,
    ) -> Result<Read, SdkError> {
        let slot = match source {
            BlobSource::Mailbox => &mut self.last_errors.mailbox,
            BlobSource::IntroQueue => &mut self.last_errors.intro,
        };
        match read {
            Ok(found) => {
                *slot = None;
                Ok(found.map_or(Read::Nothing, Read::Blob))
            }
            Err(SdkError::Transport(error)) => {
                tracing::warn!(?source, error = %chain_text(&error), "a source of the receiver cannot be read");
                *slot = Some(error.clone());
                Ok(Read::Failed(error))
            }
            Err(other) => Err(other),
        }
    }

    /// Whether this receiver reads the mailbox of `profile`.
    pub(super) fn is_of(&self, profile: &Profile) -> bool {
        std::ptr::eq(self.profile, profile)
    }

    /// Polls every `interval` until a message opens, the linking handler takes
    /// a blob, or `timeout` passes. See [`Receiver::poll`] for the linking
    /// state.
    ///
    /// An `interval` below [`MIN_RECEIVE_POLL_INTERVAL`] is refused before the
    /// node is asked anything.
    ///
    /// # Errors
    /// [`SdkError::PollIntervalBelowFloor`] when `interval` is below the floor;
    /// [`SdkError::NothingReceived`] at the timeout, or, when a source failed on
    /// its last read, that source's [`SdkError::Transport`] (never a silent
    /// timeout over a node that could not be read); the errors of
    /// [`Receiver::poll`].
    pub async fn receive(
        &mut self,
        timeout: Duration,
        interval: Duration,
    ) -> Result<InboxOutcome, SdkError> {
        if interval < MIN_RECEIVE_POLL_INTERVAL {
            return Err(SdkError::PollIntervalBelowFloor {
                minimum: MIN_RECEIVE_POLL_INTERVAL,
            });
        }
        let attempt = async {
            loop {
                if let Some(outcome) = self.poll().await? {
                    return Ok(outcome);
                }
                tokio::time::sleep(interval).await;
            }
        };
        match tokio::time::timeout(timeout, attempt).await {
            Ok(settled) => settled,
            Err(_elapsed) => Err(self.timeout_error()),
        }
    }

    /// What `receive` reports at the timeout: the error of the source that
    /// failed on its last read, else nothing was received.
    fn timeout_error(&self) -> SdkError {
        self.last_errors
            .mailbox
            .iter()
            .chain(self.last_errors.intro.iter())
            .next()
            .map_or(SdkError::NothingReceived, |error| {
                SdkError::Transport(error.clone())
            })
    }
}
