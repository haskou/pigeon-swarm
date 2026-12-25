// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the own mailbox and the own intro queue of a device (ADR 0021
//! sections 2.7 and 2.13). The [`Receiver`] has two sources: the own mailbox,
//! read on a class U connection with the mailbox key, and the own device intro
//! queue, read on a class N connection with the device key (the read names the
//! own account, which class U must never do). They never share a connection.
//!
//! **Every blob of both sources goes to the linking state first** (rule A1 of
//! ADR 0025 section 2.8.4), then to the profile's inbox: a blob that names the
//! pending temporary identity is never given to the normal handler.
//!
//! **Confirming** (ADR 0021 sections 2.7 and 2.8): reading removes nothing. A
//! blob that can never open is confirmed in the round it is classed
//! ([`refusal`]); one that opened, after the caller has its outcome
//! ([`Receiver::confirm_delivered`] or the next [`Receiver::poll`]). A refusal
//! for a local cause is never confirmed: no honest message is deleted unopened.

use std::{collections::VecDeque, sync::Arc, time::Duration};

use pigeon_core::{payload::BlobSource, schedule::period_elapsed, time::seconds_of};
use pigeon_crypto::clock::Clock;
use pigeon_platform::error_chain::chain_text;
use pigeon_store::{own_mailboxes::OwnMailbox, received_grants::ReceivedGrant};

use self::cursor::{Digest, SourceCursor};
use self::notice::Notices;
use self::reads::Reads;
use super::pacing::{GrantGiver, GrantedMailbox, OutboxPacing};
use crate::{
    closing::Closing,
    contact_card::CardNodes,
    device_account::DeviceAccount,
    error::{SdkError, TransportError},
    grant_node::address_of_node,
    linking::{InboxOutcome, OwnLinking, ReplyEvent},
    port::{IntroNode, OwnMailboxNode},
    profile::{Profile, ReceiverDirectory, SweepSeat},
};

mod ack;
mod answer;
mod confirm;
mod cursor;
mod handler;
mod handout;
mod hold;
mod look;
mod notice;
mod open;
mod prekeys;
mod reads;
mod refusal;
#[cfg(test)]
mod tests;

pub(crate) use self::handler::{Opens, ProfileOpens};
pub(crate) use self::handout::Handout;
pub use self::reads::{InboxReads, SourceRead};

/// The shortest wait between two reads of the own mailbox that
/// [`Receiver::receive`] accepts: 500 ms.
///
/// A protocol floor, not a setting (ADR 0021 section 2.0, "Reading the own mailbox", and section
/// 10, row "Receive poll interval floor: 500 ms"): a zero or tiny interval makes back-to-back
/// fetches that load the node, so no caller can lower it and no configuration file holds it.
pub const MIN_RECEIVE_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// How often a receiver that stays open runs the prekey step and tries to dial a missing directory
/// connection (ADR 0014 section 2.6.1).
const DAILY: Duration = Duration::from_hours(24);

/// The wall clock of `profile` in Unix seconds, 0 for one that gives no time, so what a receiver
/// does once a day is then done once.
fn seconds_on(profile: &Profile) -> u64 {
    profile.read_begins_at().map_or(0, seconds_of)
}

/// Refuses an `interval` below [`MIN_RECEIVE_POLL_INTERVAL`], before any node is asked.
///
/// # Errors
/// [`SdkError::PollIntervalBelowFloor`].
pub(crate) fn check_poll_interval(interval: Duration) -> Result<(), SdkError> {
    if interval < MIN_RECEIVE_POLL_INTERVAL {
        return Err(SdkError::PollIntervalBelowFloor {
            minimum: MIN_RECEIVE_POLL_INTERVAL,
        });
    }
    Ok(())
}

/// Reads the mailbox that [`Messenger::publish_inbox`](super::Messenger::publish_inbox)
/// opened and the intro queue of the same device.
pub struct Receiver<'profile, N: OwnMailboxNode, I: IntroNode> {
    /// The class U connection: the own mailbox.
    mailbox_node: N,
    /// The class N connection: the own intro queue, and the delivery of the
    /// answer to an accepted correspondent's intro message (`answer`).
    intro_node: I,
    account: Arc<DeviceAccount>,
    /// The clock of the confirm time of the own mailbox (ADR 0021 section 2.11).
    clock: Arc<dyn Clock>,
    /// The profile, for the intro read and confirm (its device key proves them)
    /// and for the removed-state permit those take.
    profile: &'profile Profile,
    /// The normal handler: reached only by blobs the linking state left alone.
    opens: Box<dyn Opens + 'profile>,
    /// The class N directory connection, with its three duties: keeping a
    /// grant received on a `0x01` record (`GrantKeeper`,
    /// `device_send/grant_confirm.rs`), answering an intro (`IntroAnswerer`)
    /// and keeping the prekeys (`PrekeyUpkeep`). `None` when the node could not
    /// be dialled, and then every such grant is dropped and nothing is
    /// answered or kept until a later dial works
    /// (`Messenger::dial_missing_directory`).
    directory: Option<Box<dyn ReceiverDirectory + 'profile>>,
    /// The address of the intro node, the only one a missing directory connection is dialled at.
    named_node: String,
    /// When the directory connection was dialled last (unix seconds on the wall clock of the
    /// profile).
    directory_dialled_at: u64,
    mailbox: OwnMailbox,
    /// The linking state of the device, asked first about every blob.
    linking: OwnLinking,
    /// The digests of the blobs of the mailbox that were handled (see
    /// `cursor`): the node returns the whole mailbox, oldest first, and drops
    /// only what a confirm names or what expired.
    mailbox_cursor: SourceCursor,
    /// The same for the intro queue.
    intro_cursor: SourceCursor,
    /// What was opened and the caller has not taken yet. A blob that opens is put
    /// here before the first await that follows its open, and leaves only when a
    /// round returns it, so a read that is dropped while it waits (a cut
    /// `receive`, a closing owner) leaves the message for the next round instead
    /// of losing it: a message that arrived during a send
    /// ([`Receiver::take_grants_from_mailbox`]) waits here the same way.
    opened_early: VecDeque<Opened>,
    /// What the reads of each source ended with (`reads`): a source that fails
    /// or gives no answer does not hide the other one, and that stays visible
    /// here ([`Receiver::inbox_reads`], [`Receiver::last_mailbox_error`]). Boxed: the futures of
    /// the callers hold a receiver by value, and the two states would grow each of them.
    reads: Box<Reads>,
    /// The error of the last fetch of a contact's list that a message waits for (`hold`): `None`
    /// when it was cut before an answer.
    list_error: Option<TransportError>,
    /// When the prekey step ran last (`prekeys`; unix seconds on the wall clock of the profile):
    /// it runs once a day. The wipes of the retired prekeys have their own times, in the profile.
    prekeys_kept_at: Option<u64>,
    /// Every owed acknowledgement was tried since this receiver was made, or since a settle that
    /// did not end (`ack`).
    owed_settled: bool,
    /// This receiver's place in the sweep state of the profile: the expired seen message ids are
    /// swept once every receiver has caught up (`Profile::sweep_seen_ids_until`).
    seat: SweepSeat<'profile>,
    /// The waits and the refused grants of the outbox of the messenger that made this receiver:
    /// an acknowledgement this receiver queues holds its address back (`ack`).
    pacing: Arc<OutboxPacing>,
    /// The class U node of the own mailbox when the roles are split, else `None`: a `Put`
    /// never goes there (ADR 0021 section 2.13.1, Q3; see [`Receiver::withholds_put_at`]).
    class_u_node: Option<String>,
    /// The notify streams of the two sources and the floor under every read
    /// (`notice`).
    notices: Notices,
    /// The request to close the handle: the settle of what is owed (`ack`), the opening of an
    /// answer read for a send (`open`), the sweep and the prune stop at it.
    closing: Closing,
}

/// What a [`Receiver`] is made of, named: the profile, account and clock, the
/// two connections, the mailbox, the directory connection and the waits of the
/// outbox the messenger shares.
pub(super) struct ReceiverParts<'profile, N, I> {
    pub(super) profile: &'profile Profile,
    pub(super) account: Arc<DeviceAccount>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) mailbox_node: N,
    pub(super) intro_node: I,
    pub(super) mailbox: OwnMailbox,
    pub(super) directory: Option<Box<dyn ReceiverDirectory + 'profile>>,
    /// The address of the intro node.
    pub(super) named_node: String,
    pub(super) pacing: Arc<OutboxPacing>,
    /// The class U node when the roles are split, else `None`.
    pub(super) class_u_node: Option<String>,
    /// The request to close the handle of the messenger that makes the receiver.
    pub(super) closing: Closing,
}

/// An outcome that waits for the next [`Receiver::poll`], with the source and
/// the digest of the blob it came from.
struct Opened {
    outcome: InboxOutcome,
    source: BlobSource,
    digest: Digest,
}

/// What a read round takes out of the blobs it reads (the one seam between
/// [`Receiver::poll`] and [`Receiver::poll_linking`], and between
/// [`Receiver::receive`] and [`Receiver::receive_linking`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Take {
    /// Every blob: the linking state first, then the normal handler (rule A1).
    Everything,
    /// Only the blobs the linking state takes. A blob it leaves alone is not
    /// opened, not marked handled and not confirmed: the node keeps it for a
    /// later read of the kind [`Take::Everything`].
    LinkingOnly,
}

/// The linking event of an outcome of a [`Take::LinkingOnly`] round; `None` for
/// any other outcome, which that round never gives.
fn linking_event(outcome: &InboxOutcome) -> Option<ReplyEvent> {
    match outcome {
        InboxOutcome::Linking(event) => Some(*event),
        InboxOutcome::Message(..)
        | InboxOutcome::UnconfirmedMessage(_)
        | InboxOutcome::MessageRequest { .. }
        | InboxOutcome::Control => None,
    }
}

/// How one source read ended, once a transport failure is kept apart.
enum Read {
    Blob(Opened),
    /// No blob to hand out. The time (unix milliseconds) is when a read to the end began: the
    /// answer was not full, and every blob in it was opened or refused for good.
    Nothing(Option<u64>),
    Failed(TransportError),
}

/// The normal handler of a receiver beside its `directory` connection. The inbox refuses a message
/// for a fetch of its contact's list only for a connection that makes that fetch.
fn handler_beside<'profile>(
    directory: Option<&mut Box<dyn ReceiverDirectory + 'profile>>,
    profile: &'profile Profile,
    clock: &Arc<dyn Clock>,
) -> Box<dyn Opens + 'profile> {
    let mut inbox = profile.inbox(Arc::clone(clock));
    if directory.is_some_and(|directory| directory.contacts().is_some()) {
        inbox = inbox.asking_for_contact_lists();
    }
    Box::new(ProfileOpens::new(inbox))
}

impl<'profile, N: OwnMailboxNode, I: IntroNode> Receiver<'profile, N, I> {
    /// The receiver over `parts`: its inbox opens the blobs and its one linking
    /// state is asked first.
    pub(super) fn over(mut parts: ReceiverParts<'profile, N, I>) -> Self {
        let opens = handler_beside(parts.directory.as_mut(), parts.profile, &parts.clock);
        let linking = parts.profile.linking().clone();
        Self::assemble(parts, opens, linking)
    }

    /// A receiver over the given parts, for the tests that play the two sources
    /// with scripted nodes and count the blobs that reach the handler. Its
    /// clock is the system clock; [`Receiver::with_clock`] replaces it.
    #[cfg(test)]
    pub(crate) fn from_parts(
        profile: &'profile Profile,
        account: Arc<DeviceAccount>,
        mailbox_node: N,
        intro_node: I,
        opens: Box<dyn Opens + 'profile>,
        mailbox: OwnMailbox,
        linking: OwnLinking,
    ) -> Self {
        let parts = ReceiverParts {
            profile,
            account,
            clock: Arc::new(pigeon_platform::clock::SystemClock),
            mailbox_node,
            intro_node,
            mailbox,
            directory: None,
            named_node: String::new(),
            pacing: Arc::new(OutboxPacing::new()),
            class_u_node: None,
            closing: Closing::never(),
        };
        Self::assemble(parts, opens, linking)
    }

    /// The receiver [`Receiver::over`] makes for a profile and its connections, for the tests of
    /// other modules that need the production wiring (which inbox is asked to hold a message
    /// back for the list of its contact) with scripted nodes.
    #[cfg(test)]
    pub(crate) fn over_for_tests(
        profile: &'profile Profile,
        account: Arc<DeviceAccount>,
        nodes: (N, I),
        mailbox: OwnMailbox,
        directory: Option<Box<dyn ReceiverDirectory + 'profile>>,
    ) -> Self {
        Self::over(ReceiverParts {
            profile,
            account,
            clock: Arc::new(pigeon_platform::clock::SystemClock),
            mailbox_node: nodes.0,
            intro_node: nodes.1,
            mailbox,
            directory,
            named_node: String::new(),
            pacing: Arc::new(OutboxPacing::new()),
            class_u_node: None,
            closing: Closing::never(),
        })
    }

    /// The receiver of `parts` with its handler and its linking
    /// state given: every cursor and flag starts empty.
    fn assemble(
        parts: ReceiverParts<'profile, N, I>,
        opens: Box<dyn Opens + 'profile>,
        linking: OwnLinking,
    ) -> Self {
        let ReceiverParts {
            profile,
            account,
            clock,
            mailbox_node,
            intro_node,
            mailbox,
            directory,
            named_node,
            pacing,
            class_u_node,
            closing,
        } = parts;
        let reads = Box::new(Reads::new(linking.monotonic_clock()));
        Self {
            mailbox_node,
            intro_node,
            account,
            clock,
            profile,
            opens,
            directory,
            named_node,
            // The dial of the opening was the first.
            directory_dialled_at: seconds_on(profile),
            mailbox,
            linking,
            mailbox_cursor: SourceCursor::default(),
            intro_cursor: SourceCursor::default(),
            opened_early: VecDeque::new(),
            reads,
            list_error: None,
            prekeys_kept_at: None,
            owed_settled: false,
            seat: profile.seen_sweep().seat(),
            pacing,
            class_u_node,
            notices: Notices::new(),
            closing,
        }
    }

    /// The address at which the missing directory connection is dialled now: a full day after the
    /// last dial, which counts from here, so one that is cut is not made again by the next read.
    /// `None` too for a receiver that has its connection.
    pub(super) fn directory_dial_starts(&mut self) -> Option<String> {
        let now = seconds_on(self.profile);
        if self.directory.is_some() || !period_elapsed(Some(self.directory_dialled_at), now, DAILY)
        {
            return None;
        }
        self.directory_dialled_at = now;
        Some(self.named_node.clone())
    }

    /// Takes the `directory` connection that a later dial opened, with the handler that goes with
    /// it. The handler before it kept nothing that is not in the store.
    pub(super) fn take_directory(&mut self, mut directory: Box<dyn ReceiverDirectory + 'profile>) {
        self.opens = handler_beside(Some(&mut directory), self.profile, &self.clock);
        self.directory = Some(directory);
    }

    /// Whether a `Put` at `address` is withheld: the roles are split and `address` is the node
    /// of the own mailbox, by text or by peer id. A `Put` is class N traffic with the clear
    /// sender header, so it never goes to the node that serves the class U reads from the same
    /// address (ADR 0021 sections 2.13.1, Q3, and 2.16.1, item 1). The one place of this rule.
    pub(crate) fn withholds_put_at(&self, address: &str) -> bool {
        let Some(class_u) = &self.class_u_node else {
            return false;
        };
        class_u == address
            || CardNodes::peer_id_bytes(address)
                .is_some_and(|peer_id| CardNodes::peer_id_bytes(class_u) == Some(peer_id))
    }

    /// Whether a `Put` with `grant` is withheld, so that the grant counts as none: it names a node
    /// that [`Receiver::withholds_put_at`] withholds, or it was refused in this open
    /// ([`Receiver::refuse_put_with`]).
    pub(crate) fn withholds_put_with(&self, grant: &ReceivedGrant) -> bool {
        self.pacing
            .is_grant_refused(&GrantGiver::of(grant), &GrantedMailbox::of(grant))
            || address_of_node(grant.node()).is_some_and(|address| self.withholds_put_at(&address))
    }

    /// Withholds every `Put` with `grant` until the device that gave it gives another one or the
    /// profile is opened again (ADR 0021 section 2.6.2, rule 11): its node refused it for good, or
    /// this device may not dial the address it names. The grants of other devices stay usable.
    pub(super) fn refuse_put_with(&self, grant: &ReceivedGrant) {
        self.pacing
            .refuse_grant(GrantGiver::of(grant), GrantedMailbox::of(grant));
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
        let taken = self.poll_taking(Take::Everything).await?;
        Ok(taken.map(|opened| self.deliver(opened)))
    }

    /// The outcome of `opened` goes to the caller of a poll: its confirm waits
    /// for the next one.
    fn deliver(&mut self, opened: Opened) -> InboxOutcome {
        self.cursor_mut(opened.source).deliver(opened.digest);
        opened.outcome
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
        Ok(taken
            .map(|opened| self.deliver(opened))
            .and_then(|outcome| linking_event(&outcome)))
    }

    /// [`Receiver::poll_linking`] repeated as [`Receiver::receive`] repeats
    /// [`Receiver::poll`]: waits for a notice while a stream is up and for
    /// `interval` while it is not (ADR 0036 section 2.3 item 4), and returns the
    /// event of the first blob the linking state takes. Every other blob stays
    /// at the node, as for [`Receiver::poll_linking`].
    ///
    /// An `interval` below [`MIN_RECEIVE_POLL_INTERVAL`] is refused before the
    /// node is asked anything.
    ///
    /// # Errors
    /// [`SdkError::PollIntervalBelowFloor`] when `interval` is below the floor;
    /// [`SdkError::NothingReceived`] at the timeout, or, when a source failed on
    /// its last read, that source's [`SdkError::Transport`]; the errors of
    /// [`Receiver::poll_linking`].
    pub async fn receive_linking(
        &mut self,
        timeout: Duration,
        interval: Duration,
    ) -> Result<ReplyEvent, SdkError> {
        let taken = self
            .receive_taking(Take::LinkingOnly, timeout, interval)
            .await?;
        // Only the linking state takes a blob in this mode, so every outcome is
        // a linking event.
        linking_event(&self.deliver(taken)).ok_or(SdkError::NothingReceived)
    }

    /// The round of [`Receiver::poll`] and [`Receiver::poll_linking`].
    ///
    /// The outcome it returns is not marked yet: the caller marks it as delivered
    /// ([`Receiver::poll`]) or as handed out (`handout`), with no await between.
    async fn poll_taking(&mut self, take: Take) -> Result<Option<Opened>, SdkError> {
        // First of all, so that no node, sender or removal keeps a round from it.
        if take == Take::Everything {
            self.profile.check_late_wipe();
        }
        self.release_delivered();
        if let Some(parked) = self.take_parked(take) {
            return Ok(Some(parked));
        }
        self.profile.start_receive_round();
        let mailbox = self.poll_source(BlobSource::Mailbox, take).await;
        let mailbox = Self::settle(BlobSource::Mailbox, mailbox)?;
        let mailbox = match mailbox {
            Read::Blob(outcome) => return Ok(Some(outcome)),
            other => other,
        };
        let intro = self.poll_source(BlobSource::IntroQueue, take).await;
        let intro = Self::settle(BlobSource::IntroQueue, intro)?;
        if let Read::Blob(outcome) = intro {
            return Ok(Some(outcome));
        }
        // Neither source gave a blob to handle. What needs a proof that nothing waits asks for
        // it: the wipe of the retired prekeys for a read to the end of every own network, the
        // sweep of the expired seen message ids for two answers and no held blob. The upkeep of
        // the prekeys and the prune of the history need none: a node that refuses its reads must
        // not stop the one, nor keep the rows the user chose to delete.
        if take == Take::Everything {
            if let (Read::Nothing(Some(began)), Read::Nothing(Some(_))) = (&mailbox, &intro) {
                self.profile
                    .record_read_to_end(self.mailbox.network(), *began);
            }
            self.profile.wipe_read_to_end();
            self.keep_prekeys_after_reads().await;
            if !self.holds_a_message()
                && matches!((&mailbox, &intro), (Read::Nothing(_), Read::Nothing(_)))
            {
                self.seat.caught_up();
                self.profile.sweep_seen_ids_until(&self.closing);
            }
            self.profile.prune_history_until(&self.closing);
        }
        match (mailbox, intro) {
            (Read::Failed(error), Read::Failed(_)) => Err(error.into()),
            _ => Ok(None),
        }
    }

    /// The parked outcome the next round hands out: the oldest, for a normal
    /// poll; the oldest linking event, for a linking-only one, which leaves the
    /// parked messages in their order.
    fn take_parked(&mut self, take: Take) -> Option<Opened> {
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

    /// The error of the last read of the own mailbox that ended, a read for a send included; `None`
    /// when it worked or when the node gives no answer ([`Receiver::inbox_reads`]).
    #[must_use]
    pub const fn last_mailbox_error(&self) -> Option<&TransportError> {
        self.reads.error(BlobSource::Mailbox)
    }

    /// The error of the last read of the own intro queue that ended; `None` when
    /// it worked or when the node gives no answer ([`Receiver::inbox_reads`]). A
    /// node that is not the custodian of the queue answers `DENIED`.
    #[must_use]
    pub const fn last_intro_error(&self) -> Option<&TransportError> {
        self.reads.error(BlobSource::IntroQueue)
    }

    /// What the reads of the own mailbox and of the own intro queue ended with, up to now.
    ///
    /// A read that the window of [`Receiver::receive`] cuts gives no error, so
    /// [`Receiver::last_mailbox_error`] and [`Receiver::last_intro_error`] stay `None` for a node
    /// that never answers, and only this call tells. It asks the node nothing.
    ///
    /// What a front end can conclude for each source:
    ///
    /// - [`SourceRead::Failed`]: the last read that ended failed. It is told at once, so no wait is
    ///   needed before it is shown.
    /// - [`SourceRead::NoAnswer`]: no answer came inside the windows of the program. The node may be
    ///   silent, and it may also work and need longer than one window for a read: each window drops
    ///   the read it cuts with its later answer, so no message arrives from such a node either. How
    ///   long a silence is worth showing is the choice of the front end.
    /// - [`SourceRead::Answered`] and [`SourceRead::NotRead`]: nothing speaks against the node.
    ///
    /// The mailbox comes first: while it gives no answer the intro queue is not reached and keeps
    /// the state it had, so that state is then an old one.
    #[must_use]
    pub fn inbox_reads(&self) -> InboxReads {
        self.reads.now()
    }

    /// Logs the transport error of one source read (typed, no bytes) and hands it on as an
    /// outcome of the round, and lets every other error end the poll. The read itself recorded
    /// how it ended ([`Receiver::read`]).
    fn settle(source: BlobSource, read: Result<Read, SdkError>) -> Result<Read, SdkError> {
        read.or_else(|error| match error {
            SdkError::Transport(error) => {
                tracing::warn!(?source, error = %chain_text(&error), "a source of the receiver cannot be read");
                Ok(Read::Failed(error))
            }
            other => Err(other),
        })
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
    /// timeout over a node that could not be read), or, when a message of a
    /// contact waits at the node for the list of its sender, the
    /// [`SdkError::Transport`] of the fetch of that list; the errors of
    /// [`Receiver::poll`].
    pub async fn receive(
        &mut self,
        timeout: Duration,
        interval: Duration,
    ) -> Result<InboxOutcome, SdkError> {
        let taken = self
            .receive_taking(Take::Everything, timeout, interval)
            .await?;
        Ok(self.deliver(taken))
    }

    /// The loop of [`Receiver::receive`] and [`Receiver::receive_linking`] that
    /// leaves the outcome unmarked. A poll that the timeout cuts has parked what
    /// it opened, so the next round returns it.
    async fn receive_taking(
        &mut self,
        take: Take,
        timeout: Duration,
        interval: Duration,
    ) -> Result<Opened, SdkError> {
        check_poll_interval(interval)?;
        let timer = self.profile.timer();
        let attempt = async {
            loop {
                self.notices.round_started(timer);
                if let Some(opened) = self.poll_taking(take).await? {
                    return Ok(opened);
                }
                let held = match take {
                    Take::Everything => self.held_wait(interval),
                    Take::LinkingOnly => None,
                };
                self.wait_for_round(interval, held).await;
            }
        };
        match pigeon_crypto::clock::timeout(timer, timeout, attempt).await {
            Ok(settled) => settled,
            Err(_elapsed) => {
                self.reads.window_ends();
                Err(self.timeout_error(take))
            }
        }
    }

    /// What `receive` reports at the timeout: the error of the source that
    /// failed on its last read, else of the list that a held message waits for,
    /// else nothing was received.
    fn timeout_error(&self, take: Take) -> SdkError {
        let held = match take {
            Take::Everything => self.held_error(),
            Take::LinkingOnly => None,
        };
        self.last_mailbox_error()
            .or_else(|| self.last_intro_error())
            .cloned()
            .or(held)
            .map_or(SdkError::NothingReceived, SdkError::Transport)
    }
}
