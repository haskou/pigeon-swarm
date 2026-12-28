// SPDX-License-Identifier: AGPL-3.0-only
//! The work that a received message or the day sets off and that asks a node: the list of the
//! sender, the own list, a received grant, the answer to a first message, the acknowledgement, and
//! the prekey step (ADR 0021 section 2.6.2, "The work after an open").
//!
//! The program waits for the inbox in short windows and drops the wait for each command, and on a
//! slow line no answer comes in one window. So the work is a record here and not a future: a call
//! that is dropped leaves the record and the request that is out, and the next call starts the work
//! again from its first check and goes on with that request. Everything the work depends on (a
//! removed device, a deleted contact, its trust) is read again each time, and no permit is kept.
//!
//! One work at a time asks. Its order: what an entry began, the list a held message waits for, the
//! own list, the entries from the oldest on, the prekey step.
//!
//! | state | event | next |
//! | --- | --- | --- |
//! | none | an open, a list that is due, a day that is over | queued |
//! | queued | its turn | its checks, then its first request is out |
//! | out | an answer | its checks, what the answer says is written, the next request or done |
//! | out | the window, a command, or [`WORK_WAIT`] | stays out; nothing failed |
//! | out | [`WORK_LIMIT`], or no answer in the time of a request | over, as below |
//! | out, and nobody looked for [`READ_LIMIT`] | the next call | its answer is thrown away, asked anew; the time of a list begins again |
//! | the same, a prekey step | the next call | goes on: an answer to a publication has no age |
//! | out, on a connection that is spent | the next call | asked anew on another connection; a batch of one-time prekeys goes out marked as sent before |
//! | over, with a request that is out | another work begins | that request is dropped |
//! | any | [`MOST_TURNS`] in one round | stays as it is; the next round goes on |
//! | any | the receiver is dropped | gone, as below |
//!
//! | work | over with no answer | gone with the receiver |
//! | --- | --- | --- |
//! | list of a sender | the fetch failed; the hold decides (`hold`) | nobody made the fetch |
//! | own list | the one try of the open is spent | the try is left |
//! | grant | dropped: the next first message brings another one | dropped |
//! | answer | dropped as a grant is at [`WORK_LIMIT`]; else the fan-out tells the device | dropped |
//! | acknowledgement | stays owed in the store | stays owed |
//! | prekey step | the next one in [`PREKEY_RETRY`](super::prekeys::PREKEY_RETRY) | the bundle and the batch are kept, and sent again |

use std::{
    collections::VecDeque,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use pigeon_core::send::list_hold::FETCH_LIMIT;
use pigeon_crypto::{account::AccountId, clock::Clock, local_protection::MonotonicClock};
use pigeon_platform::error_chain::chain_text;
use pigeon_store::own_mailboxes::OwnMailbox;
use tokio::select;

use super::{Receiver, Renewal, notice::Notices};
use crate::{
    closing::Closing,
    device_account::DeviceAccount,
    error::TransportError,
    messenger::pacing::OutboxPacing,
    port::{IntroNode, OwnMailboxNode, READ_LIMIT},
    profile::{
        AckDue, ContactListFetch, PrekeyStep, Profile, ReceiverDirectory, Replies, UseOfNetwork,
        devices::grants::{
            gate::{Held, HeldOwnGrant},
            receive::{AnswerEnd, GrantTurn, PendingAnswer},
        },
    },
};

/// How long a message that was opened, or a round, waits for new work: 2 s. On a line that answers,
/// all of it is done by then and the message is handed out after it. A message must not wait for a
/// node that is silent, and the work goes on after it was handed out.
const WORK_WAIT: Duration = Duration::from_secs(2);

/// The longest that one work asks: 120 s from its first request, the time of four requests. The
/// prekey step has four at most (the bundle, the batch that was kept, a new one, and one more after a
/// `STALE`), and one or two more after a lost connection (in a private network again for each
/// connection that is lost between two calls); what does not fit is left to the next step.
/// A received write key waits in memory for no longer.
const WORK_LIMIT: Duration = FETCH_LIMIT;

/// The most messages whose replies wait: one full page of a read.
const MOST_ENTRIES: usize = 64;

/// The most turns that the work gets in one round: 323. It is enough for all that can wait at one
/// time: five for each entry (its four parts, and one more for an answer that is sealed before it
/// has the connection of the queue), both lists and the prekey step. So work that is ready again
/// each time ends here and does not keep the thread of the program. A turn is counted, not a work
/// that ended, because one that waits for that connection never ends.
/// A round that goes on over several calls gives them anew in each call.
const MOST_TURNS: usize = 5 * MOST_ENTRIES + 3;

/// A grant that waits to be kept.
enum Grant {
    Correspondent(GrantTurn),
    /// It waits for the own list, which another work fetches.
    Own(HeldOwnGrant),
}

/// What one open still owes, done in the order of the fields: the grant may confirm the session
/// that the answer and the acknowledgement are sealed on.
#[derive(Default)]
pub(super) struct Entry {
    grant: Option<Grant>,
    pub(super) answer: Option<PendingAnswer>,
    ack: Option<AckDue>,
    /// The account whose grant the open carried: what is owed to it can go now.
    granted: Option<AccountId>,
    /// A part of it began: no list of another message goes in between.
    began: bool,
}

impl Entry {
    const fn is_done(&self) -> bool {
        self.grant.is_none()
            && self.answer.is_none()
            && self.ack.is_none()
            && self.granted.is_none()
    }

    /// The part that is due now.
    const fn next(&self) -> Part {
        if self.grant.is_some() {
            Part::Grant
        } else if self.answer.is_some() {
            Part::Answer
        } else if self.ack.is_some() {
            Part::Ack
        } else {
            Part::Owed
        }
    }
}

/// A part of an [`Entry`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Grant,
    Answer,
    Ack,
    Owed,
}

/// The work that began and has no end yet.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Work {
    ContactList,
    OwnList,
    Entry(Part),
    Prekeys,
}

pub(super) struct Begun {
    work: Work,
    /// When it began, or began again, and when a call last took it up, on the monotonic clock.
    at: Duration,
    seen_at: Duration,
}

/// What stopped a run of the work.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Stop {
    /// Nothing is left, or no turn of this round is.
    Idle,
    /// A list was asked for and has an end: a message that waited for it may be opened.
    ListEnded,
    /// The next request goes on the connection of the intro queue, which the run was not given.
    NeedsQueueNode,
    /// A part of an entry ended, so the connection of the intro queue is not needed for it any more:
    /// what is waited on there goes on beside the next work.
    QueueNodeIsFree,
}

/// The work of one receiver.
#[derive(Default)]
pub(super) struct AfterOpen<'profile> {
    pub(super) begun: Option<Begun>,
    /// The contact whose list a held message waits for and that is asked for next.
    pub(super) wanted: Option<AccountId>,
    /// The fetch of that list, once it began.
    pub(super) list: Option<ContactListFetch<'profile>>,
    /// The error of the last fetch of a contact's list that a message waits for: `None` while one
    /// is out.
    pub(super) list_error: Option<TransportError>,
    /// A message, or a grant of a sibling, waits for the own list.
    pub(super) own_list_wanted: bool,
    /// The last fetch of the own list was answered and observed.
    pub(super) own_list_learned: bool,
    pub(super) entries: VecDeque<Entry>,
    pub(super) prekeys: Option<PrekeyStep>,
    /// When the last prekey step ended (unix seconds on the wall clock of the profile), and how
    /// long after it the next one is due. The wipes of the retired prekeys have their own times, in
    /// the profile.
    pub(super) prekeys_kept: Option<(u64, Duration)>,
    /// Every owed acknowledgement was tried since this receiver was made, or since a settle that
    /// did not end (`ack`).
    pub(super) owed_settled: bool,
    /// The turns that the work got in this round, [`MOST_TURNS`] at most.
    turns: usize,
}

impl AfterOpen<'_> {
    /// A round begins: the work gets its turns anew.
    pub(super) const fn round_begins(&mut self) {
        self.turns = 0;
    }

    /// Whether the work gets no turn any more in this round: what is left waits for the next one.
    pub(super) const fn has_no_turn_left(&self) -> bool {
        self.turns >= MOST_TURNS
    }

    /// Whether a work began and has no end yet: it holds the one place of the directory connection.
    pub(super) const fn is_busy(&self) -> bool {
        self.begun.is_some()
    }

    /// Whether the work that goes on is the delivery of a sealed answer, which holds the place of
    /// the confirm on the connection of the intro queue.
    pub(super) fn delivers_an_answer(&self) -> bool {
        // An answer is sealed at its turn and not before.
        let front = self.entries.front().and_then(|entry| entry.answer.as_ref());
        front.is_some_and(|answer| answer.sealed.is_some())
    }

    /// Settles what is owed to `account`, in the network of the receiver, behind the work that is
    /// out.
    pub(super) fn queue_settle_of(&mut self, account: AccountId) {
        self.queue(Entry {
            granted: Some(account),
            ..Entry::default()
        });
    }

    /// Queues the replies of an open. A grant of a device whose older grant still waits takes its
    /// place, and one answer waits for a device at a time. With the queue full, the grant and the
    /// answer are dropped as a receiver that is dropped drops them; the acknowledgement stays owed.
    /// `false` when nothing was queued.
    fn queue(&mut self, mut replies: Entry) -> bool {
        if let Some(Grant::Correspondent(turn)) = &mut replies.grant {
            for entry in &mut self.entries {
                let Some(Grant::Correspondent(waiting)) = &mut entry.grant else {
                    continue;
                };
                turn.held = turn.held.take().and_then(|held| waiting.absorbs(held));
            }
            if turn.held.is_none() {
                replies.grant = None;
            }
        }
        if let Some(answer) = &replies.answer {
            let sender = answer.token.sender();
            let waits = |entry: &Entry| {
                let waiting = entry.answer.as_ref();
                waiting.is_some_and(|waiting| waiting.token.sender() == sender)
            };
            if self.entries.iter().any(waits) {
                replies.answer = None;
            }
        }
        if replies.is_done() {
            return false;
        }
        if self.entries.len() >= MOST_ENTRIES {
            // The next drain of the outbox tries what is owed.
            self.owed_settled = false;
            return false;
        }
        self.entries.push_back(replies);
        true
    }
}

/// The parts of a receiver that the work needs. They are lent one by one, so that a receiver can
/// wait for the notices of its connections while the work goes on.
pub(super) struct Desk<'a, 'profile, I> {
    pub(super) profile: &'profile Profile,
    pub(super) account: &'a DeviceAccount,
    pub(super) clock: &'a Arc<dyn Clock>,
    pub(super) monotonic: Arc<dyn MonotonicClock>,
    /// The use of the network that the work is for.
    pub(super) used: &'a UseOfNetwork,
    pub(super) directory: &'a mut Option<Box<dyn ReceiverDirectory + 'profile>>,
    /// The way to another directory connection, for one that is spent.
    pub(super) directory_renewal: &'a mut Renewal<'profile, Box<dyn ReceiverDirectory + 'profile>>,
    /// The connection of the intro queue; `None` when it is waited on for something else.
    pub(super) queue_node: Option<&'a mut I>,
    pub(super) work: &'a mut AfterOpen<'profile>,
    pub(super) pacing: &'a OutboxPacing,
    /// The class U node when the roles are split, else `None`.
    pub(super) class_u_node: Option<&'a str>,
    pub(super) closing: &'a Closing,
}

impl<I: IntroNode> Desk<'_, '_, I> {
    /// Does the work that is left, one after the other. A call that is dropped loses nothing. None
    /// is taken up once the use of the network is over: what is left stays undone.
    pub(super) async fn run(&mut self) -> Stop {
        while self.profile.check_use(self.used).is_ok()
            && let Some(work) = self.takes_up()
        {
            self.renews_the_directory().await;
            // The dial of another connection is a wait too.
            if self.profile.check_use(self.used).is_err() {
                return Stop::Idle;
            }
            let stop = match work {
                Work::ContactList => {
                    self.fetch_contact_list().await;
                    Some(Stop::ListEnded)
                }
                Work::OwnList => {
                    self.fetch_own_list().await;
                    Some(Stop::ListEnded)
                }
                Work::Entry(part) => {
                    if self.do_part(part).await == AnswerEnd::NeedsNode {
                        return Stop::NeedsQueueNode;
                    }
                    self.part_is_over(part);
                    Some(Stop::QueueNodeIsFree)
                }
                Work::Prekeys => {
                    self.keep_prekeys().await;
                    None
                }
            };
            self.work.begun = None;
            if let Some(stop) = stop {
                return stop;
            }
        }
        Stop::Idle
    }

    /// Opens another directory connection in the place of a spent one, for the work that begins or
    /// goes on: without work a lost connection stays lost. With no new one the spent one stays, and
    /// the requests of the work fail as on any lost connection. A prekey step is told: what it had
    /// out on the lost connection goes out on the new one as sent before.
    async fn renews_the_directory(&mut self) {
        if !self.directory.as_ref().is_some_and(|held| held.is_spent()) {
            return;
        }
        if self.profile.permit_in(self.used).is_err() {
            self.directory_renewal.forget();
            return;
        }
        match self.directory_renewal.connection().await {
            Ok(directory) => {
                *self.directory = Some(directory);
                if let Some(step) = &mut self.work.prekeys {
                    step.connection_was_lost();
                }
            }
            Err(error) => {
                tracing::debug!(error = %chain_text(&error), "a lost directory connection was not opened again");
            }
        }
    }

    /// One look at the work, without a wait: takes an answer that is there and asks what is next.
    pub(super) fn look(&mut self) {
        // Nothing waits for the waker: the next call polls the work again.
        let mut context = Context::from_waker(Waker::noop());
        while let Poll::Ready(Stop::ListEnded | Stop::QueueNodeIsFree) =
            Box::pin(self.run()).as_mut().poll(&mut context)
        {}
    }

    /// The work to go on with, or the next one, which begins now. `None` with none left, or with no
    /// turn left in this round: then all of it stays as it is for the next one.
    fn takes_up(&mut self) -> Option<Work> {
        if self.work.has_no_turn_left() {
            return None;
        }
        self.work.turns += 1;
        let now = self.monotonic.now();
        if let Some(begun) = &mut self.work.begun {
            // What it waits for may lie there since the last call, and be as old as that.
            let is_old = now.saturating_sub(begun.seen_at) > READ_LIMIT;
            let work = begun.work;
            if is_old && matches!(work, Work::ContactList | Work::OwnList) {
                // Nobody waited meanwhile, so that time says nothing about the node.
                begun.at = now;
            }
            let is_over = now.saturating_sub(begun.at) > WORK_LIMIT;
            begun.seen_at = now;
            if !is_over {
                // The answer to a publication is the one to those bytes at any age, and sent again
                // as the first they would be taken for bytes that no node stored.
                if is_old && work != Work::Prekeys {
                    self.forgets_request();
                }
                return Some(work);
            }
            self.gives_up(work);
        }
        let work = self.next()?;
        // What an earlier work left out and never took is as old as that work.
        self.forgets_request();
        if let (Work::Entry(_), Some(entry)) = (work, self.work.entries.front_mut()) {
            entry.began = true;
        }
        self.work.begun = Some(Begun {
            work,
            at: now,
            seen_at: now,
        });
        Some(work)
    }

    /// The work that is next, in the order of the module documentation.
    fn next(&mut self) -> Option<Work> {
        let part = self
            .work
            .entries
            .front()
            .map(|entry| (entry.began, entry.next()));
        if let Some((true, part)) = part {
            return Some(self.of_entry(part));
        }
        if self.begins_contact_list() {
            return Some(Work::ContactList);
        }
        if self.work.own_list_wanted {
            return Some(Work::OwnList);
        }
        if let Some((_, part)) = part {
            return Some(self.of_entry(part));
        }
        self.work.prekeys.is_some().then_some(Work::Prekeys)
    }

    /// The work for `part` of the oldest entry. The grant of a sibling is kept after the own list
    /// was served in this open (row G6 of the grant gate), so the one fetch of the open comes
    /// first.
    fn of_entry(&self, part: Part) -> Work {
        let waits_for_the_own_list = part == Part::Grant
            && matches!(
                self.work.entries.front(),
                Some(Entry {
                    grant: Some(Grant::Own(_)),
                    ..
                })
            )
            && !self.profile.own_list_served()
            && self.can_fetch_own_list();
        if waits_for_the_own_list {
            Work::OwnList
        } else {
            Work::Entry(part)
        }
    }

    /// `work` is over its time and has no answer.
    fn gives_up(&mut self, work: Work) {
        self.work.begun = None;
        match work {
            Work::ContactList => self.contact_list_failed(TransportError::TimedOut),
            Work::OwnList => self.own_list_ended(false),
            Work::Entry(part) => self.part_is_over(part),
            Work::Prekeys => self.prekeys_ended(true),
        }
    }

    // The replies of an open

    /// Does `part` of the oldest entry.
    async fn do_part(&mut self, part: Part) -> AnswerEnd {
        match part {
            Part::Grant => self.keep_grant().await,
            Part::Answer => return self.answer().await,
            Part::Ack => {
                let due = self
                    .work
                    .entries
                    .front()
                    .and_then(|entry| entry.ack.clone());
                if let Some(due) = due {
                    self.queue_ack(&due).await;
                }
            }
            Part::Owed => {
                let account = self.work.entries.front().and_then(|entry| entry.granted);
                if let Some(account) = account {
                    self.settle_owed(Some(&account)).await;
                }
            }
        }
        AnswerEnd::Over
    }

    /// `part` of the oldest entry was done, or cannot be done.
    fn part_is_over(&mut self, part: Part) {
        let Some(entry) = self.work.entries.front_mut() else {
            return;
        };
        match part {
            Part::Grant => entry.grant = None,
            Part::Answer => entry.answer = None,
            Part::Ack => entry.ack = None,
            Part::Owed => entry.granted = None,
        }
        if entry.is_done() {
            self.work.entries.pop_front();
        }
    }

    /// The gate of the grant that the open held, by its kind: kept or dropped. Without a directory
    /// connection a correspondent's grant is dropped, and so is a sibling's unless a list was
    /// already served in this open.
    async fn keep_grant(&mut self) {
        let Some(entry) = self.work.entries.front_mut() else {
            return;
        };
        match &mut entry.grant {
            Some(Grant::Correspondent(turn)) => {
                let keeper = self
                    .directory
                    .as_mut()
                    .and_then(|directory| directory.grants());
                if let Some(keeper) = keeper {
                    // Boxed: it holds a confirmation of the send path, which would grow the future
                    // of every poll and every send.
                    Box::pin(keeper.confirm(
                        self.profile,
                        self.account.account(),
                        self.clock,
                        turn,
                    ))
                    .await;
                }
            }
            Some(Grant::Own(_)) if self.profile.own_list_served() => {
                if let Some(Grant::Own(held)) = entry.grant.take() {
                    self.profile.keep_own_grant(held);
                }
            }
            Some(Grant::Own(_)) | None => {}
        }
    }

    /// Drops the request that is out on the directory connection, with its answer.
    pub(super) fn forgets_request(&mut self) {
        if let Some(directory) = self.directory.as_mut() {
            directory.forget_request();
        }
    }
}

impl<'profile, N: OwnMailboxNode, I: IntroNode> Receiver<'profile, N, I> {
    /// The desk of the work, and what is waited on beside it: the connection of the own mailbox
    /// and, unless the work has it, the one of the intro queue. While a confirm is out the work
    /// does not get that one: the confirm and the delivery of an answer share one place of it.
    pub(super) fn desk_beside_notices(&mut self) -> BesideNotices<'_, 'profile, N, I> {
        let delivers = !self.confirm_is_out && self.after_open.delivers_an_answer();
        let (for_the_work, for_notices) = if delivers {
            (Some(&mut self.intro_node), None)
        } else {
            (None, Some(&mut self.intro_node))
        };
        BesideNotices {
            desk: Desk {
                profile: self.profile,
                account: self.account.as_ref(),
                clock: &self.clock,
                monotonic: self.linking.monotonic_clock(),
                used: &self.used,
                directory: &mut self.directory,
                directory_renewal: &mut self.directory_renewal,
                queue_node: for_the_work,
                work: &mut self.after_open,
                pacing: &self.pacing,
                class_u_node: self.class_u_node.as_deref(),
                closing: &self.closing,
            },
            used: &self.used,
            mailbox: &self.mailbox,
            mailbox_node: &mut self.mailbox_node,
            queue_node: for_notices,
            notices: &mut self.notices,
        }
    }

    /// The desk of the work, for a call that waits for nothing beside it.
    pub(super) fn desk(&mut self) -> Desk<'_, 'profile, I> {
        let confirm_is_out = self.confirm_is_out;
        let BesideNotices {
            mut desk,
            queue_node,
            ..
        } = self.desk_beside_notices();
        if !confirm_is_out {
            desk.queue_node = desk.queue_node.or(queue_node);
        }
        desk
    }

    /// Waits for the work, [`WORK_WAIT`] at most, until nothing is left or, with `until_a_list`,
    /// until a list has an end.
    pub(super) async fn wait_for_work(&mut self, until_a_list: bool) {
        let mut over = self.profile.timer().sleep(WORK_WAIT);
        loop {
            let mut desk = self.desk();
            let stop = select! {
                biased;
                // Boxed: the work holds a seal of the send path, which would grow the future of
                // every poll and every send.
                stop = Box::pin(desk.run()) => stop,
                () = &mut over => return,
            };
            match stop {
                Stop::ListEnded if until_a_list => return,
                Stop::ListEnded | Stop::QueueNodeIsFree => {}
                Stop::Idle | Stop::NeedsQueueNode => return,
            }
        }
    }

    /// After an open that succeeded, or that refused a copy shown before (which hands only its
    /// acknowledgement): the receive-side R3 of the grant first, then the answer, only for a blob
    /// of the intro queue and never for one that a send read from the own mailbox, then the
    /// acknowledgement of the text, then what is owed to a giver. The message waits for it for a
    /// short time only.
    pub(super) async fn finish_open(&mut self, replies: Replies, is_of_the_queue: bool) {
        // Every reply is named, so a reply added to `Replies` does not compile
        // until it is handled here.
        let Replies {
            held,
            answer,
            ack,
            granted,
            // Consumed by `route_through_handler`, before the open is final.
            list_due: _,
        } = replies;
        if let Some(due) = &ack {
            // Before any wait: a call that is dropped, a full queue or a profile that is closed
            // leaves it owed, and the commit that queues it settles it.
            self.profile.keep_ack_owed(due, &self.used);
        }
        let queued = self.after_open.queue(Entry {
            grant: held.map(|held| match held {
                Held::Correspondent(held) => Grant::Correspondent(GrantTurn::new(held)),
                Held::Own(held) => Grant::Own(held),
            }),
            answer: answer.filter(|_| is_of_the_queue).map(PendingAnswer::new),
            ack,
            granted,
            began: false,
        });
        if queued {
            self.wait_for_work(false).await;
        }
    }
}

/// What [`Receiver::desk_beside_notices`] lends.
pub(super) struct BesideNotices<'a, 'profile, N, I> {
    pub(super) desk: Desk<'a, 'profile, I>,
    pub(super) used: &'a UseOfNetwork,
    pub(super) mailbox: &'a OwnMailbox,
    pub(super) mailbox_node: &'a mut N,
    /// `None` while the work delivers an answer on it.
    pub(super) queue_node: Option<&'a mut I>,
    pub(super) notices: &'a mut Notices,
}
