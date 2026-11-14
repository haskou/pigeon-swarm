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
//! normal handler, whatever the handler does with it. A blob that does not open
//! (garbled, replayed, from an unknown sender) is skipped and logged without any
//! of its bytes. Each source has its own cursor: reading removes nothing, so a
//! blob is tried once per source and not once per poll.

use std::{collections::VecDeque, sync::Arc, time::Duration};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::clock::Clock;
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::{
    device_account::DeviceAccount,
    error::{SdkError, TransportError},
    linking::{InboxOutcome, OwnLinking},
    mailbox_vault::MailboxVault,
    port::{IntroNode, OwnIntroQueue, OwnMailboxNode},
    profile::{InboxError, Profile, ProfileInbox},
};

mod handler;

pub(crate) use self::handler::{Opens, ProfileOpens};

/// The shortest wait between two reads of the own mailbox that
/// [`Receiver::receive`] accepts: 500 ms.
///
/// A protocol floor, not a setting (spec section 4.5, "Reading the own
/// mailbox", and the decision log in section 1; user decision 2026-10-29, card
/// PS-731): a zero or tiny interval makes back-to-back fetches that load the
/// node, so no caller can lower it and no configuration file holds it.
pub const MIN_RECEIVE_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Reads the mailbox that [`Messenger::publish_inbox`](super::Messenger::publish_inbox)
/// opened and the intro queue of the same device.
pub struct Receiver<'profile, N: OwnMailboxNode, I: IntroNode> {
    /// The class U connection: the own mailbox.
    mailbox_node: N,
    /// The class N connection: the own intro queue.
    intro_node: I,
    account: Arc<DeviceAccount>,
    /// The profile, for the intro read (its device key proves it) and for the
    /// removed-state permit that read takes.
    profile: &'profile Profile,
    /// The normal handler: reached only by blobs the linking state left alone.
    opens: Box<dyn Opens + 'profile>,
    mailbox: OwnMailbox,
    /// The linking state of the device, asked first about every blob.
    linking: OwnLinking,
    /// How many blobs of the mailbox were already looked at. The node returns
    /// the whole mailbox, oldest first, and does not drop what it returned.
    seen_mailbox: usize,
    /// How many blobs of the intro queue were already looked at (the same rule).
    seen_intro: usize,
    /// What an own-mailbox read made for a send
    /// ([`Receiver::take_grants_from_mailbox`]) opened: a message that arrived
    /// meanwhile is kept here and returned by the next [`Receiver::poll`], never
    /// lost to the send that happened to read it.
    opened_early: VecDeque<InboxOutcome>,
    /// The error of the last read of each source, `None` when that read worked:
    /// a source that fails does not hide the other one, and the failure stays
    /// visible here ([`Receiver::last_mailbox_error`]).
    last_errors: LastErrors,
}

/// What the last read of each source ended with.
#[derive(Default)]
struct LastErrors {
    mailbox: Option<TransportError>,
    intro: Option<TransportError>,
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
        mailbox: OwnMailbox,
    ) -> Self {
        Self {
            mailbox_node,
            intro_node,
            account,
            profile,
            opens: Box::new(ProfileOpens::new(profile.inbox(clock))),
            mailbox,
            linking: profile.linking().clone(),
            seen_mailbox: 0,
            seen_intro: 0,
            opened_early: VecDeque::new(),
            last_errors: LastErrors::default(),
        }
    }

    /// A receiver over the given parts, for the tests that play the two sources
    /// with scripted nodes and count the blobs that reach the handler.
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
            account,
            profile,
            opens,
            mailbox,
            linking,
            seen_mailbox: 0,
            seen_intro: 0,
            opened_early: VecDeque::new(),
            last_errors: LastErrors::default(),
        }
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
    /// The linking state is the one of this device ([`Messenger::linking`](super::Messenger::linking)),
    /// the instance that ran `offer` and `send`: it alone knows the pending
    /// temporary identity. The caller does not pass one, so a fresh state with
    /// nothing pending cannot void rule A1 (card PS-730). A task that holds the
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
        if let Some(outcome) = self.opened_early.pop_front() {
            return Ok(Some(outcome));
        }
        let mailbox = self.poll_mailbox().await;
        let mailbox = self.settle(BlobSource::Mailbox, mailbox)?;
        let mailbox = match mailbox {
            Read::Blob(outcome) => return Ok(Some(outcome)),
            other => other,
        };
        let intro = self.poll_intro().await;
        match (mailbox, self.settle(BlobSource::IntroQueue, intro)?) {
            (_, Read::Blob(outcome)) => Ok(Some(outcome)),
            (Read::Failed(error), Read::Failed(_)) => Err(error.into()),
            _ => Ok(None),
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
                tracing::warn!(?source, %error, "a source of the receiver cannot be read");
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

    /// Reads the own mailbox once, on the class U connection, for a send whose
    /// `Put` was refused: a grant that the contact wrote there after it rotated
    /// its mailbox is stored by the profile inbox (intake of ADR 0021 section
    /// 2.5) before the send retries. It is the same read as [`Receiver::poll`]
    /// makes: the linking state first (rule A1), the cursor of the mailbox moves
    /// past every blob looked at, so no blob is opened twice, and what opened as
    /// a message or as a linking event waits for the next `poll`.
    ///
    /// # Errors
    /// As [`Receiver::poll`] for the mailbox source.
    pub(super) async fn take_grants_from_mailbox(&mut self) -> Result<(), SdkError> {
        let blobs = self.mailbox_node.fetch(self.mailbox.mailbox_key()).await?;
        while let Some(blob) = blobs.get(self.seen_mailbox) {
            let outcome = self.route(blob, BlobSource::Mailbox).await?;
            self.seen_mailbox += 1;
            self.opened_early.extend(outcome);
        }
        Ok(())
    }

    /// The own mailbox, on the class U connection.
    async fn poll_mailbox(&mut self) -> Result<Option<InboxOutcome>, SdkError> {
        let blobs = self.mailbox_node.fetch(self.mailbox.mailbox_key()).await?;
        while let Some(blob) = blobs.get(self.seen_mailbox) {
            let outcome = self.route(blob, BlobSource::Mailbox).await?;
            self.seen_mailbox += 1;
            if outcome.is_some() {
                return Ok(outcome);
            }
        }
        Ok(None)
    }

    /// The own intro queue, on the class N connection.
    async fn poll_intro(&mut self) -> Result<Option<InboxOutcome>, SdkError> {
        let permit = self.profile.refuse_when_removed()?;
        let queue = OwnIntroQueue::of(self.profile);
        let blobs = self.intro_node.read_own_intro(&queue, permit).await?;
        while let Some(blob) = blobs.get(self.seen_intro) {
            let outcome = self.route(blob, BlobSource::IntroQueue).await?;
            self.seen_intro += 1;
            if outcome.is_some() {
                return Ok(outcome);
            }
        }
        Ok(None)
    }

    /// One blob of `source`: the linking state first (A1), the handler only for
    /// what it left alone. The cursor moves after this returns, so a poll that is
    /// dropped while it waits for the linking state (an `offer` holds it across
    /// a dial) does not lose the blob it never routed.
    async fn route(
        &mut self,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<Option<InboxOutcome>, SdkError> {
        let account: &Account = self.account.account();
        let opens = &mut *self.opens;
        let mut handler = |account: &Account, blob: &[u8]| opens.open(account, blob, source);
        match ProfileInbox::open_or_link_with(&self.linking, &mut handler, account, blob).await {
            Ok(outcome) => Ok(Some(outcome)),
            Err(InboxError::Linking(error)) => Err(error.into()),
            Err(InboxError::Receive(error)) => {
                tracing::warn!(%error, "skipped a blob that does not open");
                Ok(None)
            }
        }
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
