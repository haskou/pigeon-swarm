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
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{own_mailboxes::OwnMailbox, received_grants::ReceivedGrant};

use self::after_open::AfterOpen;
use self::cursor::{Digest, SourceCursor};
use self::notice::Notices;
use self::prekeys::PREKEY_RETRY;
use self::reads::Reads;
use self::round::{Outcome, Owed, Rounds};
use super::pacing::{GrantGiver, GrantedMailbox, OutboxPacing};
use crate::{
    closing::Closing,
    contact_card::CardNodes,
    device_account::DeviceAccount,
    error::{SdkError, TransportError},
    grant_node::address_of_node,
    linking::{InboxOutcome, OwnLinking, ReplyEvent},
    port::{IntroNode, OwnMailboxNode},
    profile::{Profile, ReceiverDirectory, SweepSeat, UseOfNetwork},
};

mod ack;
mod after_open;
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
mod renewal;
mod round;
#[cfg(test)]
mod tests;

pub(crate) use self::handler::{Opens, ProfileOpens};
pub(crate) use self::handout::Handout;
pub use self::reads::{InboxReads, SourceRead};
pub(super) use self::renewal::Renewal;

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
pub struct Receiver<'profile, N: OwnMailboxNode, I: IntroNode + 'profile> {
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
    /// The class N directory connection; the trait [`ReceiverDirectory`] names its duties. `None`
    /// when the node could not be dialled, and then none of them is done until a later dial works
    /// (`Messenger::dial_missing_directory`): a grant that must be confirmed first is dropped, and
    /// so is the answer to an intro.
    directory: Option<Box<dyn ReceiverDirectory + 'profile>>,
    /// The way to another connection of the intro queue, for one that is spent. Boxed, as `reads`.
    intro_renewal: Box<Renewal<'profile, I>>,
    /// The same for the directory connection.
    directory_renewal: Box<Renewal<'profile, Box<dyn ReceiverDirectory + 'profile>>>,
    /// The address of the intro node, the only one a missing directory connection is dialled at.
    named_node: String,
    /// When the directory connection was dialled last (unix seconds on the wall clock of the
    /// profile).
    directory_dialled_at: u64,
    mailbox: OwnMailbox,
    /// The use of the network of `mailbox` that this receiver was opened in: every read, every
    /// confirm and every write of it asks whether that use still lasts.
    used: UseOfNetwork,
    /// The linking state of the device, asked first about every blob.
    linking: OwnLinking,
    /// The digests of the blobs of the mailbox that were handled (see
    /// `cursor`): the node returns the whole mailbox, oldest first, and drops
    /// only what a confirm names or what expired. Boxed, as `reads`.
    mailbox_cursor: Box<SourceCursor>,
    /// The same for the intro queue.
    intro_cursor: Box<SourceCursor>,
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
    /// The round that is open, which goes on over the calls (`round`). Boxed for the same reason.
    rounds: Box<Rounds>,
    /// The work that a received message or the day set off and that has no end yet (`after_open`).
    /// Boxed for the same reason.
    after_open: Box<AfterOpen<'profile>>,
    /// Since when the calls of the program ended no round (unix seconds on the wall clock of the
    /// profile): the start of the first one after the last end; `None` when none began since.
    no_end_since: Option<u64>,
    /// A call was dropped while its confirm of the intro queue was out (`confirm`).
    confirm_is_out: bool,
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
    /// The use of the network of `mailbox` that this receiver works in.
    pub(super) used: UseOfNetwork,
    pub(super) directory: Option<Box<dyn ReceiverDirectory + 'profile>>,
    pub(super) intro_renewal: Renewal<'profile, I>,
    pub(super) directory_renewal: Renewal<'profile, Box<dyn ReceiverDirectory + 'profile>>,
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

/// Whether a `Put` at `address` is withheld: the roles are split and `address` is `class_u_node`,
/// the node of the own mailbox, by text or by peer id. A `Put` is class N traffic with the clear
/// sender header, so it never goes to the node that serves the class U reads from the same address
/// (ADR 0021 sections 2.13.1, Q3, and 2.16.1, item 1). The one place of this rule.
fn withholds_put_at(class_u_node: Option<&str>, address: &str) -> bool {
    let Some(class_u) = class_u_node else {
        return false;
    };
    class_u == address
        || CardNodes::peer_id_bytes(address)
            .is_some_and(|peer_id| CardNodes::peer_id_bytes(class_u) == Some(peer_id))
}

/// Whether a `Put` with `grant` is withheld, so that the grant counts as none: it names a node that
/// [`withholds_put_at`] withholds, or it was refused in this open ([`Receiver::refuse_put_with`]).
fn withholds_put_with(
    pacing: &OutboxPacing,
    class_u_node: Option<&str>,
    grant: &ReceivedGrant,
) -> bool {
    pacing.is_grant_refused(&GrantGiver::of(grant), &GrantedMailbox::of(grant))
        || address_of_node(grant.node())
            .is_some_and(|address| withholds_put_at(class_u_node, &address))
}

/// The normal handler of a receiver of `network` beside its `directory` connection. The inbox
/// refuses a message for a fetch of its contact's list only for a connection that makes that fetch.
fn handler_beside<'profile>(
    directory: Option<&mut Box<dyn ReceiverDirectory + 'profile>>,
    profile: &'profile Profile,
    clock: &Arc<dyn Clock>,
    used: &UseOfNetwork,
) -> Box<dyn Opens + 'profile> {
    let mut inbox = profile.inbox(Arc::clone(clock)).reading(used);
    if directory.is_some_and(|directory| directory.contacts().is_some()) {
        inbox = inbox.asking_for_contact_lists();
    }
    Box::new(ProfileOpens::new(inbox))
}

/// The use of the network of `mailbox`, for a receiver that a test makes from its parts.
#[cfg(test)]
fn use_of_the_mailbox(profile: &Profile, mailbox: &OwnMailbox) -> UseOfNetwork {
    profile.use_for_tests(mailbox.network().as_bytes())
}

impl<'profile, N: OwnMailboxNode, I: IntroNode> Receiver<'profile, N, I> {
    /// The receiver over `parts`: its inbox opens the blobs and its one linking
    /// state is asked first.
    pub(super) fn over(mut parts: ReceiverParts<'profile, N, I>) -> Self {
        let opens = handler_beside(
            parts.directory.as_mut(),
            parts.profile,
            &parts.clock,
            &parts.used,
        );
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
            used: use_of_the_mailbox(profile, &mailbox),
            mailbox,
            directory: None,
            intro_renewal: Renewal::none(),
            directory_renewal: Renewal::none(),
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
            used: use_of_the_mailbox(profile, &mailbox),
            mailbox,
            directory,
            intro_renewal: Renewal::none(),
            directory_renewal: Renewal::none(),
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
            used,
            directory,
            intro_renewal,
            directory_renewal,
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
            intro_renewal: Box::new(intro_renewal),
            directory_renewal: Box::new(directory_renewal),
            named_node,
            // The dial of the opening was the first.
            directory_dialled_at: seconds_on(profile),
            mailbox,
            used,
            linking,
            mailbox_cursor: Box::default(),
            intro_cursor: Box::default(),
            opened_early: VecDeque::new(),
            reads,
            rounds: Box::default(),
            after_open: Box::default(),
            no_end_since: None,
            confirm_is_out: false,
            seat: profile.seen_sweep().seat(),
            pacing,
            class_u_node,
            notices: Notices::new(),
            closing,
        }
    }

    /// The use of the network and the address at which the missing directory connection is dialled
    /// now: a full day after the last dial, which counts from here, so one that is cut is not made
    /// again by the next read. `None` too for a receiver that has its connection.
    pub(super) fn directory_dial_starts(&mut self) -> Option<(UseOfNetwork, String)> {
        let now = seconds_on(self.profile);
        if self.directory.is_some() || !period_elapsed(Some(self.directory_dialled_at), now, DAILY)
        {
            return None;
        }
        self.directory_dialled_at = now;
        Some((self.used.clone(), self.named_node.clone()))
    }

    /// Takes the `directory` connection that a later dial opened, with the handler that goes with
    /// it. The handler before it kept nothing that is not in the store.
    pub(super) fn take_directory(&mut self, mut directory: Box<dyn ReceiverDirectory + 'profile>) {
        self.opens = handler_beside(Some(&mut directory), self.profile, &self.clock, &self.used);
        self.directory = Some(directory);
    }

    /// Whether a `Put` at `address` is withheld ([`withholds_put_at`]).
    #[cfg(test)]
    pub(crate) fn withholds_put_at(&self, address: &str) -> bool {
        withholds_put_at(self.class_u_node.as_deref(), address)
    }

    /// Whether a `Put` with `grant` is withheld ([`withholds_put_with`]).
    pub(crate) fn withholds_put_with(&self, grant: &ReceivedGrant) -> bool {
        withholds_put_with(&self.pacing, self.class_u_node.as_deref(), grant)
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
        let taken = self.poll_once(Take::Everything).await?;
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
        let taken = self.poll_once(Take::LinkingOnly).await?;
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

    /// A call of the program begins: a read that the last one asked for too late to end is asked for
    /// anew (`round`).
    fn call_begins(&mut self) {
        let dropped = self.rounds.call_begins(|source| self.reads.age(source));
        if let Some(source) = dropped {
            self.reads.forgets(source);
        }
    }

    /// One call of the program that reads once: the shared step of [`Receiver::poll`],
    /// [`Receiver::poll_linking`] and `poll_handing` (`handout`).
    async fn poll_once(&mut self, take: Take) -> Result<Option<Opened>, SdkError> {
        self.call_begins();
        self.poll_taking(take).await
    }

    /// The round of a poll or of a turn of [`Receiver::receive`]: a new one, or the one that a
    /// dropped call left (`round`).
    ///
    /// The outcome it returns is not marked yet: the caller marks it as delivered
    /// ([`Receiver::poll`]) or as handed out (`handout`), with no await between.
    async fn poll_taking(&mut self, take: Take) -> Result<Option<Opened>, SdkError> {
        // First of all, so that no node, sender or removal keeps a round from it.
        if take == Take::Everything {
            self.profile.check_late_wipe();
        }
        self.reads.nobody_waits();
        self.after_open.round_begins();
        self.release_delivered();
        let ended = match self.take_parked(take) {
            Some(parked) => Ok(Some(parked)),
            None => self.go_on_with_round(take).await,
        };
        // A call dropped in the await above never gets here, and leaves the round to the next one.
        match &ended {
            Ok(Some(opened)) => self.rounds.handed_out(opened.source),
            Ok(None) | Err(_) => self.rounds.over(),
        }
        ended
    }

    /// Does what the round still owes: the read of a source with no outcome, the confirm after a
    /// read, and the end of the round.
    ///
    /// # Errors
    /// [`SdkError::NetworkNotInUse`], before anything else, when the use of the network is over.
    async fn go_on_with_round(&mut self, take: Take) -> Result<Option<Opened>, SdkError> {
        self.profile.check_use(&self.used)?;
        if self.rounds.goes_on_or_begins(take, self.reads.instant()) {
            self.profile.start_receive_round();
            self.notices.new_round();
        }
        if take == Take::Everything {
            self.desk().look();
            self.keep_up_without_an_end().await;
        }
        loop {
            while let Some(source) = self.reads.takes_one_with_no_end() {
                self.rounds.got_no_end(source);
            }
            let Some(owed) = self.rounds.owes() else {
                break;
            };
            match owed {
                Owed::Read(source) => {
                    if let Some(opened) = self.poll_source(source, take).await? {
                        return Ok(Some(opened));
                    }
                }
                Owed::Confirm(source) => self.confirm_in_round(source).await,
            }
        }
        self.end_round(take).await
    }

    /// When the calls of an hour ended no round, does what the end of one does and needs no proof. So
    /// slow nodes, a program that pauses or a message in every call do not keep the prekeys of the
    /// device as they are for ever.
    async fn keep_up_without_an_end(&mut self) {
        let now = seconds_on(self.profile);
        let since = *self.no_end_since.get_or_insert(now);
        if period_elapsed(Some(since), now, PREKEY_RETRY) {
            self.no_end_since = Some(now);
            self.upkeep().await;
        }
    }

    /// The prune of the history and the prekey step, each when it is due. The step waits for its node,
    /// and a call can be cut there, so it is the last.
    async fn upkeep(&mut self) {
        self.profile.prune_history_until(&self.closing);
        self.keep_prekeys_after_reads().await;
    }

    /// The end of a round in which neither source gave a blob to hand out.
    async fn end_round(&mut self, take: Take) -> Result<Option<Opened>, SdkError> {
        // The use may have ended while a node was asked: nothing is proven for the network then.
        self.profile.check_use(&self.used)?;
        // Neither source gave a blob to handle. What needs a proof that nothing waits asks for
        // it: the wipe of the retired prekeys for a read to the end of every own network, the
        // sweep of the expired seen message ids for two answers and no held blob. The upkeep of
        // the prekeys and the prune of the history need none: a node that refuses its reads must
        // not stop the one, nor keep the rows the user chose to delete.
        if take == Take::Everything {
            self.no_end_since = None;
            if let Some((Outcome::Nothing(Some(mailbox)), Outcome::Nothing(Some(queue)))) =
                self.rounds.outcomes()
            {
                // The older of the two: a first message that came to one source after its read was
                // asked for has a key that the wipe must leave.
                let began = *mailbox.min(queue);
                self.profile
                    .record_read_to_end(self.mailbox.network(), began);
            }
            self.profile.wipe_read_to_end();
            self.upkeep().await;
            if !self.holds_a_message()
                && matches!(
                    self.rounds.outcomes(),
                    Some((Outcome::Nothing(_), Outcome::Nothing(_)))
                )
            {
                self.seat.caught_up();
                self.profile.sweep_seen_ids_until(&self.closing);
            }
        }
        match self.rounds.outcomes() {
            Some((Outcome::Failed(error), Outcome::Failed(_))) => Err(error.clone().into()),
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
    /// - [`SourceRead::NoAnswer`]: no read since the last answer got one, and none of them failed. The
    ///   node may be silent, and it may also work on a slow line: the read goes on over the windows
    ///   of the program, and its messages arrive when the answer does. A silent node becomes
    ///   [`SourceRead::Failed`] when a request of the read is over its time, 30 s at most. A read
    ///   that times out at its 60 s is no failure, because a request of it may have had less time;
    ///   the next read tells a node that is gone. A node that gives its number and then loses each
    ///   connection can stay here, so a silence that lasts is worth showing. How long a silence is
    ///   worth showing is the choice of the front end.
    /// - [`SourceRead::Answered`] and [`SourceRead::NotRead`]: nothing speaks against the node.
    ///
    /// The mailbox comes first, except after some messages of it in a row: while it gives no answer
    /// the intro queue is reached only once that read ended with an error or two got no end in 60 s
    /// each. Until then the queue keeps the state it had, so that state is an old one.
    #[must_use]
    pub fn inbox_reads(&self) -> InboxReads {
        self.reads.now()
    }

    /// Logs the transport error of one source read (typed, no bytes) and hands it back as an
    /// outcome of the round, and lets every other error end the poll. The read itself recorded how
    /// it ended ([`Receiver::answered`]).
    fn settle(source: BlobSource, error: SdkError) -> Result<TransportError, SdkError> {
        match error {
            SdkError::Transport(error) => {
                tracing::warn!(?source, error = %chain_text(&error), "a source of the receiver cannot be read");
                Ok(error)
            }
            other => Err(other),
        }
    }

    /// The use of its network that this receiver works in, which a send through it works in too.
    pub(super) const fn used(&self) -> &UseOfNetwork {
        &self.used
    }

    /// Refuses this receiver for a call of a messenger of `profile` in `network` unless it reads
    /// the mailbox of that profile in that network.
    ///
    /// # Errors
    /// [`SdkError::ReceiverOfAnotherProfile`] and [`SdkError::ReceiverOfAnotherNetwork`];
    /// [`SdkError::NetworkNotInUse`] when the use this receiver works in is over.
    pub(super) fn check_reads(
        &self,
        profile: &Profile,
        network: &NetworkId,
    ) -> Result<(), SdkError> {
        if !std::ptr::eq(self.profile, profile) {
            return Err(SdkError::ReceiverOfAnotherProfile);
        }
        if self.mailbox.network() != network {
            return Err(SdkError::ReceiverOfAnotherNetwork);
        }
        self.profile.check_use(&self.used)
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
    /// its last read, that source's [`SdkError::Transport`] (a node that only
    /// left its reads without an answer gives no error here:
    /// [`Receiver::inbox_reads`] tells it), or, when a message of a contact
    /// waits at the node for the list of its sender, the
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
        self.call_begins();
        let timer = self.profile.timer();
        let attempt = async {
            loop {
                self.notices.floor_starts(timer);
                if let Some(opened) = self.poll_taking(take).await? {
                    return Ok(opened);
                }
                let held = match take {
                    Take::Everything => self.held_wait(interval),
                    Take::LinkingOnly => None,
                };
                self.wait_for_round(take, interval, held).await;
            }
        };
        match pigeon_crypto::clock::timeout(timer, timeout, attempt).await {
            Ok(settled) => settled,
            Err(_elapsed) => {
                self.reads.window_ends();
                self.rounds.call_ends(|source| self.reads.age(source));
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
