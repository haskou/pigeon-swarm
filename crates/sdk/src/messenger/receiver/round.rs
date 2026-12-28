// SPDX-License-Identifier: AGPL-3.0-only
//! A round of a [`Receiver`]: one read of each source, then the end of the round, which is what the
//! receiver does when it was given nothing to hand out (the wipe of the retired prekeys, the prune,
//! the prekey step and the sweep).
//!
//! The caller may drop a round at any await, and on a slow line it drops it at each window. So a
//! round goes on over calls: the next call asks only the source that has no outcome yet, and the
//! end runs once both have one.
//!
//! | a call finds | it does |
//! | --- | --- |
//! | no round, one of another [`Take`], or one with an outcome over 60 s old | begins a round |
//! | a source with no outcome | reads it, or goes on with its read |
//! | a source whose outcome is written and whose confirm was cut | goes on with the confirm alone |
//! | both outcomes | the end of the round, then no round |
//!
//! | the wait for the queue finds | it does |
//! | --- | --- |
//! | the answer, or an error | writes the outcome of the queue |
//! | a frame of the mailbox stream, which was up | drops the outcome of the mailbox and reads it again; the read of the queue stays out |
//! | the mailbox stream is not up, and [`WITHOUT_A_STREAM`] is over | the same |
//! | either of the two, in the turn of the queue | nothing: the wait goes on to its end |
//!
//! A blob that is handed out and an error that ends the poll leave no round either. An outcome that
//! is too old proves nothing about now: a message may wait since. One that says that the source gave
//! no answer in its turn proves nothing either way, so it does not get old.
//!
//! The mailbox comes first, except after [`MESSAGES_IN_A_ROW`] messages of it with no look at the
//! queue: a mailbox that always has one more must not hide the first messages of the queue. A queue
//! that cannot be read must not hold back the mailbox either, for the queue of split roles is at the
//! node of another operator: after a read of it that failed its turn comes after
//! [`AFTER_A_FAILED_READ`] messages, until one is answered.
//!
//! Nor may one source keep the other one from its answer for ever. A number of the node is signed
//! only inside its 30 s and only while its source is waited for, so a read can get to its 60 s with
//! no end: news of the mailbox ended each wait for the queue, or the program pauses longer than that
//! between its calls and both reads do not fit in one of them. So there is a [`Turn`]:
//!
//! | event | next |
//! | --- | --- |
//! | a read gets no end in its 60 s | the turn of its source: it is read first, and no news ends the wait for the queue |
//! | the same, in the turn of the other source whose read was asked for | nothing: that turn goes on |
//! | a read of the mailbox for news took longer than [`SLOW_NEWS`], and the queue has no outcome in this round | the turn of the queue |
//! | a read of the source ends | no turn |
//! | a read that was asked for in the turn gets no end either | the source has failed in this round; the turn of the other one |
//! | a call begins, and the one before it asked for the read of the turn late, over 30 s ago | the read is asked for anew, first in this call |
//!
//! Late is after another read of the same call: a program that pauses gives such a read less time than
//! it needs, and its number can not be signed any more after 30 s. One that its call waited for for so
//! long has its number, and is asked for anew only over 60 s. So in windows without a pause nothing is
//! asked for twice.
//!
//! So each source has a call for itself before the other one is read again, and a source that never
//! answers holds back neither the other one nor the end of the round.

use std::time::Duration;

use pigeon_core::payload::BlobSource;

use super::Take;
use crate::{error::TransportError, port::READ_LIMIT};

/// How many messages of the mailbox are handed out in a row before the queue gets its turn: 8. Each
/// message ends its round before the queue, so without a bound a full mailbox keeps the queue
/// unread for as long as it has messages. The turn costs one read of the queue for 8 messages, an
/// eighth more requests in a burst.
const MESSAGES_IN_A_ROW: u8 = 8;

/// The same while the last read of the queue failed: 64, one full page of the mailbox. A turn costs
/// up to 60 s then, the limit of a read.
const AFTER_A_FAILED_READ: u8 = 64;

/// How long a read of the mailbox for news may take before the queue has its turn: 15 s, half of the
/// time in which a number of the queue can be signed.
const SLOW_NEWS: Duration = Duration::from_secs(15);

/// How long the queue is waited for before the mailbox is read again when no stream tells its news:
/// 10 s after the later of the outcome of the mailbox and the start of the read of the queue. The
/// first round of every open runs before the stream is up.
const WITHOUT_A_STREAM: Duration = Duration::from_secs(10);

/// How the read of one source ended, when it handed out nothing.
pub(super) enum Outcome {
    /// The time (unix milliseconds) is when a read to the end was asked for: the answer was not
    /// full, and every blob in it was opened or refused for good.
    Nothing(Option<u64>),
    Failed(TransportError),
}

/// The outcome of one source in a round.
struct Ended {
    outcome: Outcome,
    /// When the outcome was written, on the monotonic clock; `None` for one that does not get old.
    at: Option<Duration>,
    /// The confirm of what the read refused was sent, or was refused.
    confirmed: bool,
}

/// What a round still owes one source.
pub(super) enum Owed {
    /// Its read.
    Read(BlobSource),
    /// The confirm after its read.
    Confirm(BlobSource),
}

/// The round that is open.
struct Round {
    take: Take,
    /// The mailbox has news, so it is read before the queue however many messages came in a row.
    mailbox_has_news: bool,
    mailbox: Option<Ended>,
    intro_queue: Option<Ended>,
}

/// The source that is read first until a read of it ends. It lives over the rounds, because each
/// message that is handed out ends one.
struct Turn {
    source: BlobSource,
    read: TurnRead,
}

/// The one read of a [`Turn`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum TurnRead {
    /// It was not asked for since the turn began.
    Due,
    /// It was asked for after another read of the same call, which waited for it for as long as a
    /// number can be signed when `had_its_number`.
    AskedLate { had_its_number: bool },
    /// It was asked for, and has or had its time.
    Asked,
}

impl Turn {
    const fn of(source: BlobSource) -> Self {
        Self {
            source,
            read: TurnRead::Due,
        }
    }

    fn was_asked(&self) -> bool {
        self.read != TurnRead::Due
    }
}

/// The rounds of one receiver.
#[derive(Default)]
pub(super) struct Rounds {
    open: Option<Round>,
    /// The messages of the mailbox that were handed out since the queue was last read.
    in_a_row: u8,
    /// The last read of the queue failed.
    queue_failed: bool,
    /// Without one the mailbox is read first, or the queue after some messages in a row.
    turn: Option<Turn>,
    /// The call that is out waited for a read.
    call_has_read: bool,
}

impl Rounds {
    /// Goes on with the open round when it is one for `take` and no outcome of it is too old at
    /// `now`; else begins one. `true` for a new round.
    pub(super) fn goes_on_or_begins(&mut self, take: Take, now: Duration) -> bool {
        let goes_on = self.open.as_ref().is_some_and(|round| {
            let outcomes = [&round.mailbox, &round.intro_queue];
            round.take == take
                && outcomes
                    .into_iter()
                    .flatten()
                    .filter_map(|ended| ended.at)
                    .all(|at| now.saturating_sub(at) <= READ_LIMIT)
        });
        if !goes_on {
            self.open = Some(Round {
                take,
                mailbox_has_news: false,
                mailbox: None,
                intro_queue: None,
            });
        }
        !goes_on
    }

    /// The round is over: the next call begins one.
    pub(super) fn over(&mut self) {
        self.open = None;
    }

    /// What the round owes next, in the order of its sources; `None` when both have an outcome.
    pub(super) fn owes(&self) -> Option<Owed> {
        let round = self.open.as_ref()?;
        let turn_after = if self.queue_failed {
            AFTER_A_FAILED_READ
        } else {
            MESSAGES_IN_A_ROW
        };
        let queue_first = match &self.turn {
            Some(turn) => turn.source == BlobSource::IntroQueue,
            None => self.in_a_row >= turn_after && !round.mailbox_has_news,
        };
        let order = if queue_first {
            [BlobSource::IntroQueue, BlobSource::Mailbox]
        } else {
            [BlobSource::Mailbox, BlobSource::IntroQueue]
        };
        order.into_iter().find_map(|source| match round.of(source) {
            None => Some(Owed::Read(source)),
            Some(ended) => (!ended.confirmed).then_some(Owed::Confirm(source)),
        })
    }

    /// The mailbox has news while the queue is read: its outcome of this round, if there is one,
    /// proves nothing any more.
    pub(super) fn mailbox_has_news(&mut self) {
        if let Some(round) = &mut self.open {
            round.mailbox = None;
            round.mailbox_has_news = true;
        }
    }

    /// A call begins. Returns the source whose read is not gone on with: the one of a turn that the
    /// last call asked for late, when its `age` leaves it no number to sign.
    pub(super) fn call_begins(
        &mut self,
        age: impl FnOnce(BlobSource) -> Option<Duration>,
    ) -> Option<BlobSource> {
        self.call_has_read = false;
        let turn = self.turn.as_mut()?;
        let TurnRead::AskedLate { had_its_number } = turn.read else {
            return None;
        };
        let limit = if had_its_number {
            READ_LIMIT
        } else {
            READ_LIMIT / 2
        };
        let is_dropped = age(turn.source).is_some_and(|age| age > limit);
        turn.read = if is_dropped {
            TurnRead::Due
        } else {
            TurnRead::Asked
        };
        is_dropped.then_some(turn.source)
    }

    /// The time of a call is over, and it waited to its end for the read that is out.
    pub(super) fn call_ends(&mut self, age: impl FnOnce(BlobSource) -> Option<Duration>) {
        if let Some(turn) = &mut self.turn
            && let TurnRead::AskedLate { had_its_number } = &mut turn.read
        {
            *had_its_number = age(turn.source).is_some_and(|age| age >= READ_LIMIT / 2);
        }
    }

    /// The call waits for `source` from now on: for a new read, or it `goes_on` with one.
    pub(super) fn waits_for(&mut self, source: BlobSource, goes_on: bool) {
        let is_late = std::mem::replace(&mut self.call_has_read, true);
        if let Some(turn) = &mut self.turn
            && turn.source == source
            && !goes_on
        {
            turn.read = if is_late {
                TurnRead::AskedLate {
                    had_its_number: false,
                }
            } else {
                TurnRead::Asked
            };
        }
    }

    /// The read of `source` got no end in its time, and nobody goes on with it.
    pub(super) fn got_no_end(&mut self, source: BlobSource) {
        if !self.has_the_turn(source, Turn::was_asked) {
            self.gives_a_turn(source);
            return;
        }
        self.read_ended(source, true);
        self.turn = Some(Turn::of(match source {
            BlobSource::Mailbox => BlobSource::IntroQueue,
            BlobSource::IntroQueue => BlobSource::Mailbox,
        }));
        self.end(source, Outcome::Failed(TransportError::TimedOut), None);
        self.confirmed(source);
    }

    /// `source` has the turn, unless the other one has it and its read was asked for: that read alone
    /// ends it, and an old one of `source` is only forgotten.
    fn gives_a_turn(&mut self, source: BlobSource) {
        if !self.turn.as_ref().is_some_and(Turn::was_asked) {
            self.turn = Some(Turn::of(source));
        }
    }

    /// Whether news of the mailbox may end the wait for the queue.
    pub(super) fn news_counts(&self) -> bool {
        !self.has_the_turn(BlobSource::IntroQueue, |_| true)
    }

    fn has_the_turn(&self, source: BlobSource, and: impl Fn(&Turn) -> bool) -> bool {
        let turn = self.turn.as_ref();
        turn.is_some_and(|turn| turn.source == source && and(turn))
    }

    /// When the mailbox is read again beside the read of the queue that was asked for at
    /// `queue_asked`, if no stream tells its news.
    pub(super) fn mailbox_due_without_a_stream(&self, queue_asked: Duration) -> Duration {
        let mailbox = self.open.as_ref().and_then(|round| round.mailbox.as_ref());
        let read = mailbox
            .and_then(|ended| ended.at)
            .map_or(queue_asked, |at| at.max(queue_asked));
        read.saturating_add(WITHOUT_A_STREAM)
    }

    /// An outcome of `source` goes to the caller, which ends the round.
    pub(super) fn handed_out(&mut self, source: BlobSource) {
        self.over();
        if source == BlobSource::Mailbox {
            self.in_a_row = self.in_a_row.saturating_add(1);
        }
    }

    /// The read of `source` ended after the time it `took`.
    pub(super) fn was_read(&mut self, source: BlobSource, failed: bool, took: Duration) {
        // Once the queue ended in this round, the read may be slow because of the turn of the queue.
        let for_news = self
            .open
            .as_ref()
            .is_some_and(|round| round.mailbox_has_news && round.intro_queue.is_none());
        // The connection may see the end of the 60 s before a call does.
        let got_no_end = took >= READ_LIMIT && !self.has_the_turn(source, Turn::was_asked);
        self.read_ended(source, failed);
        if source == BlobSource::Mailbox && for_news && took > SLOW_NEWS {
            self.gives_a_turn(BlobSource::IntroQueue);
        } else if got_no_end {
            self.gives_a_turn(source);
        }
    }

    /// No read of `source` is out any more.
    fn read_ended(&mut self, source: BlobSource, failed: bool) {
        if source == BlobSource::IntroQueue {
            self.in_a_row = 0;
            self.queue_failed = failed;
        }
        if self.has_the_turn(source, |_| true) {
            self.turn = None;
        }
    }

    /// Writes the outcome of `source` down, before its confirm is awaited.
    pub(super) fn ended(&mut self, source: BlobSource, outcome: Outcome, at: Duration) {
        self.end(source, outcome, Some(at));
    }

    fn end(&mut self, source: BlobSource, outcome: Outcome, at: Option<Duration>) {
        let ended = Some(Ended {
            outcome,
            at,
            confirmed: false,
        });
        if let Some(round) = &mut self.open {
            *round.of_mut(source) = ended;
        }
    }

    /// The confirm after the read of `source` ended.
    pub(super) fn confirmed(&mut self, source: BlobSource) {
        let round = self.open.as_mut();
        if let Some(ended) = round.and_then(|round| round.of_mut(source).as_mut()) {
            ended.confirmed = true;
        }
    }

    /// The outcomes of the mailbox and of the queue, once both are written.
    pub(super) fn outcomes(&self) -> Option<(&Outcome, &Outcome)> {
        let round = self.open.as_ref()?;
        let mailbox = &round.mailbox.as_ref()?.outcome;
        let intro_queue = &round.intro_queue.as_ref()?.outcome;
        Some((mailbox, intro_queue))
    }
}

impl Round {
    const fn of(&self, source: BlobSource) -> Option<&Ended> {
        match source {
            BlobSource::Mailbox => self.mailbox.as_ref(),
            BlobSource::IntroQueue => self.intro_queue.as_ref(),
        }
    }

    const fn of_mut(&mut self, source: BlobSource) -> &mut Option<Ended> {
        match source {
            BlobSource::Mailbox => &mut self.mailbox,
            BlobSource::IntroQueue => &mut self.intro_queue,
        }
    }
}
