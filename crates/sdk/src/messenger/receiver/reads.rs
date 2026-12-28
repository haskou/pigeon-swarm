// SPDX-License-Identifier: AGPL-3.0-only
//! What the reads of each source of a [`Receiver`](super::Receiver) ended with: answered, failed,
//! or left without an answer by the node.
//!
//! The third case needs its own record, because no error tells it. A caller that receives in
//! short windows cuts every read of a silent node long before the request limit of the transport,
//! so the read gives no error, and without this record such a node reads as one that works.
//!
//! | State | the read is answered | the read fails | the window of `receive` cuts the read, or it times out at its 60 s |
//! | --- | --- | --- | --- |
//! | not read, answered | answered | failed | no answer since that read began |
//! | no answer since *t* | answered | failed | no answer since *t* |
//! | failed | answered | failed | failed: silence takes no failure back |
//!
//! Everything else leaves the state as it is: a call that its caller drops, that another command
//! cuts or that a close ends says nothing about the node, and neither does a window that ends while
//! nobody waits for a read.
//!
//! A read that times out at its 60 s ([`READ_LIMIT`]) is no failure: a number that a call took too late
//! was asked for anew inside them, so the node may answer each request in time. One that gives no
//! answer to a request for 30 s ends the read before, and that is a failure.
//!
//! It also keeps when the read of each source was asked for. A read goes on after a cut
//! ([`OwnMailboxNode::fetch_on`](crate::port::OwnMailboxNode::fetch_on)), and what its answer
//! proves counts from the first call of it, never from the call that gets the answer.

use std::{sync::Arc, time::Duration};

use pigeon_core::payload::BlobSource;
use pigeon_crypto::local_protection::MonotonicClock;

use crate::{error::TransportError, port::READ_LIMIT};

/// What the reads of one source of a receiver ended with, up to now.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the states of a source, which a front end must each show: a new one must break its build, never read as a node that works"
)]
pub enum SourceRead {
    /// No read of this source has ended, and no window of a receive has cut one.
    NotRead,
    /// The node answered the last read that ended.
    Answered,
    /// The node left every read since its last answer without one, until the window of the receive
    /// was over or the 60 s of the read were.
    NoAnswer {
        /// The time since the first of those reads began, the time in which the computer slept
        /// included.
        waited: Duration,
    },
    /// The last read that ended failed with this error.
    Failed(TransportError),
}

/// What the reads of the two sources of a receiver ended with, up to now
/// ([`Receiver::inbox_reads`](super::Receiver::inbox_reads)).
///
/// A round reads the own mailbox first, except after some messages of it in a row. While its node
/// gives no answer, such a round reaches the intro queue only once that read ended with an error or two
/// of them got no end in 60 s each; until then the state of the queue stays what it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxReads {
    mailbox: SourceRead,
    intro_queue: SourceRead,
}

impl InboxReads {
    /// The reads of the own mailbox.
    #[must_use]
    pub const fn mailbox(&self) -> &SourceRead {
        &self.mailbox
    }

    /// The reads of the own intro queue, which holds the first messages.
    #[must_use]
    pub const fn intro_queue(&self) -> &SourceRead {
        &self.intro_queue
    }
}

/// The state of one source: [`SourceRead`] with an instant in place of the time since it.
#[derive(Debug, Default)]
enum State {
    #[default]
    NotRead,
    Answered,
    NoAnswer {
        since: Duration,
    },
    Failed(TransportError),
}

impl State {
    fn at(&self, now: Duration) -> SourceRead {
        match self {
            Self::NotRead => SourceRead::NotRead,
            Self::Answered => SourceRead::Answered,
            Self::NoAnswer { since } => SourceRead::NoAnswer {
                waited: now.saturating_sub(*since),
            },
            Self::Failed(error) => SourceRead::Failed(error.clone()),
        }
    }
}

/// Whether a read may go on with one that an earlier call left out.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Reading {
    /// It may: a round of a poll, which takes any answer that is not too old.
    GoesOn,
    /// It asks anew: a read that a command makes to learn what waits since the command began.
    Anew,
}

/// When a read was first asked for.
#[derive(Clone, Copy)]
struct Asked {
    /// In unix milliseconds on the wall clock of the profile; `None` for a clock that gives no
    /// time.
    began: Option<u64>,
    at: Duration,
}

/// One source: how its reads ended, and the read that has no end yet.
#[derive(Default)]
struct Source {
    state: State,
    /// Stays over a call that is dropped, until the read ends or another one replaces it.
    asked: Option<Asked>,
}

impl Source {
    /// The read that was asked for at `since` has no answer, and that is no failure.
    fn got_no_answer(&mut self, since: Duration) {
        match self.state {
            State::NotRead | State::Answered => self.state = State::NoAnswer { since },
            State::NoAnswer { .. } | State::Failed(_) => {}
        }
    }
}

/// The record of the reads of both sources.
pub(super) struct Reads {
    clock: Arc<dyn MonotonicClock>,
    mailbox: Source,
    intro_queue: Source,
    /// The source whose read a call of the receiver waits for now.
    awaited: Option<BlobSource>,
}

impl Reads {
    pub(super) fn new(clock: Arc<dyn MonotonicClock>) -> Self {
        Self {
            clock,
            mailbox: Source::default(),
            intro_queue: Source::default(),
            awaited: None,
        }
    }

    /// A call of the receiver begins, and waits for no read yet.
    pub(super) const fn nobody_waits(&mut self) {
        self.awaited = None;
    }

    /// A call waits for the read of `source` from now on: `true` when it goes on with the one that
    /// an earlier call left out, `false` for a new one, which began at `began`. A read over the
    /// limit is not gone on with.
    pub(super) fn asks(
        &mut self,
        source: BlobSource,
        reading: Reading,
        began: Option<u64>,
    ) -> bool {
        self.awaited = Some(source);
        let at = self.clock.now();
        let asked = &mut self.source_mut(source).asked;
        let goes_on = reading == Reading::GoesOn
            && asked.is_some_and(|asked| at.saturating_sub(asked.at) <= READ_LIMIT);
        if !goes_on {
            *asked = Some(Asked { began, at });
        }
        goes_on
    }

    /// The read of `source` ended, with `error` when it failed. Returns when it was first asked
    /// for, in unix milliseconds.
    pub(super) fn ended(
        &mut self,
        source: BlobSource,
        error: Option<&TransportError>,
    ) -> Option<u64> {
        self.awaited = None;
        let now = self.clock.now();
        let source = self.source_mut(source);
        let asked = source.asked.take();
        let had_its_time = asked.filter(|asked| now.saturating_sub(asked.at) >= READ_LIMIT);
        match (error, had_its_time) {
            (Some(TransportError::TimedOut), Some(asked)) => source.got_no_answer(asked.at),
            (Some(error), _) => source.state = State::Failed(error.clone()),
            (None, _) => source.state = State::Answered,
        }
        asked?.began
    }

    /// The window of the receive is over, and cut the wait for a read, if there was one. The read
    /// goes on, so its first call still counts.
    pub(super) fn window_ends(&mut self) {
        let Some(source) = self.awaited.take() else {
            return;
        };
        let source = self.source_mut(source);
        if let Some(asked) = source.asked {
            source.got_no_answer(asked.at);
        }
    }

    /// The read of `source` that is out is not gone on with.
    pub(super) fn forgets(&mut self, source: BlobSource) {
        self.source_mut(source).asked = None;
    }

    /// How long ago the read of `source` that is out was asked for.
    pub(super) fn age(&self, source: BlobSource) -> Option<Duration> {
        let asked_at = self.asked_at(source)?;
        Some(self.clock.now().saturating_sub(asked_at))
    }

    /// The source whose read has no end and is over the limit, so that no call goes on with it: it is
    /// forgotten here, one at a time.
    pub(super) fn takes_one_with_no_end(&mut self) -> Option<BlobSource> {
        let now = self.clock.now();
        [BlobSource::Mailbox, BlobSource::IntroQueue]
            .into_iter()
            .find(|source| {
                let asked = &mut self.source_mut(*source).asked;
                let is_old = |asked: &mut Asked| now.saturating_sub(asked.at) > READ_LIMIT;
                asked.take_if(is_old).is_some()
            })
    }

    /// When the read of `source` that is out was first asked for, on the clock of
    /// [`Reads::instant`].
    pub(super) fn asked_at(&self, source: BlobSource) -> Option<Duration> {
        let source = match source {
            BlobSource::Mailbox => &self.mailbox,
            BlobSource::IntroQueue => &self.intro_queue,
        };
        source.asked.map(|asked| asked.at)
    }

    /// The instant now, for the age of an outcome.
    pub(super) fn instant(&self) -> Duration {
        self.clock.now()
    }

    /// The error of the last read of `source` that ended; `None` when that read was answered or the
    /// node gives no answer.
    pub(super) const fn error(&self, source: BlobSource) -> Option<&TransportError> {
        let source = match source {
            BlobSource::Mailbox => &self.mailbox,
            BlobSource::IntroQueue => &self.intro_queue,
        };
        match &source.state {
            State::Failed(error) => Some(error),
            State::NotRead | State::Answered | State::NoAnswer { .. } => None,
        }
    }

    /// Both sources, as they are now.
    pub(super) fn now(&self) -> InboxReads {
        let now = self.clock.now();
        InboxReads {
            mailbox: self.mailbox.state.at(now),
            intro_queue: self.intro_queue.state.at(now),
        }
    }

    const fn source_mut(&mut self, source: BlobSource) -> &mut Source {
        match source {
            BlobSource::Mailbox => &mut self.mailbox,
            BlobSource::IntroQueue => &mut self.intro_queue,
        }
    }
}
