// SPDX-License-Identifier: AGPL-3.0-only
//! What the reads of each source of a [`Receiver`](super::Receiver) ended with: answered, failed,
//! or left without an answer by the node.
//!
//! The third case needs its own record, because no read ends with it. A caller that receives in
//! short windows cuts every read of a silent node long before the request limit of the transport,
//! so the read gives no error, and without this record such a node reads as one that works.
//!
//! | State | the read is answered | the read fails | the window of `receive` cuts the read |
//! | --- | --- | --- | --- |
//! | not read, answered | answered | failed | no answer since that read began |
//! | no answer since *t* | answered | failed | no answer since *t* |
//! | failed | answered | failed | failed: silence takes no failure back |
//!
//! Everything else leaves the state as it is: a call that its caller drops, that another command
//! cuts or that a close ends says nothing about the node, and neither does a window that ends while
//! no read is out.

use std::{sync::Arc, time::Duration};

use pigeon_core::payload::BlobSource;
use pigeon_crypto::local_protection::MonotonicClock;

use crate::error::TransportError;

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
    /// was over.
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
/// A round reads the own mailbox first. While its node gives no answer, no round reaches the intro
/// queue, whose state then stays what it was.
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

/// The record of the reads of both sources.
pub(super) struct Reads {
    clock: Arc<dyn MonotonicClock>,
    mailbox: State,
    intro_queue: State,
    /// The read that is out, with the instant it began. One that its caller dropped stays here until
    /// the next read, with which every round of a receive begins, so no window takes it for its own.
    out: Option<(BlobSource, Duration)>,
}

impl Reads {
    pub(super) fn new(clock: Arc<dyn MonotonicClock>) -> Self {
        Self {
            clock,
            mailbox: State::default(),
            intro_queue: State::default(),
            out: None,
        }
    }

    /// The node of `source` is asked now.
    pub(super) fn asks(&mut self, source: BlobSource) {
        self.out = Some((source, self.clock.now()));
    }

    /// The read of `source` that is out ended, with `error` when it failed.
    pub(super) fn ended(&mut self, source: BlobSource, error: Option<&TransportError>) {
        self.out = None;
        *self.state_mut(source) =
            error.map_or(State::Answered, |error| State::Failed(error.clone()));
    }

    /// The window of the receive is over, and cut the read that is out, if one is.
    pub(super) fn window_ends(&mut self) {
        let Some((source, began)) = self.out.take() else {
            return;
        };
        let state = self.state_mut(source);
        match state {
            State::NotRead | State::Answered => *state = State::NoAnswer { since: began },
            State::NoAnswer { .. } | State::Failed(_) => {}
        }
    }

    /// The error of the last read of `source` that ended; `None` when that read was answered or the
    /// node gives no answer.
    pub(super) const fn error(&self, source: BlobSource) -> Option<&TransportError> {
        let state = match source {
            BlobSource::Mailbox => &self.mailbox,
            BlobSource::IntroQueue => &self.intro_queue,
        };
        match state {
            State::Failed(error) => Some(error),
            State::NotRead | State::Answered | State::NoAnswer { .. } => None,
        }
    }

    /// Both sources, as they are now.
    pub(super) fn now(&self) -> InboxReads {
        let now = self.clock.now();
        InboxReads {
            mailbox: self.mailbox.at(now),
            intro_queue: self.intro_queue.at(now),
        }
    }

    const fn state_mut(&mut self, source: BlobSource) -> &mut State {
        match source {
            BlobSource::Mailbox => &mut self.mailbox,
            BlobSource::IntroQueue => &mut self.intro_queue,
        }
    }
}
