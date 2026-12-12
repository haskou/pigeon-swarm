// SPDX-License-Identifier: AGPL-3.0-only
//! The time of the node's side of a notify stream (ADR 0036 rule 4): when a
//! frame may be written and when an unanswered one ends the stream. The order
//! of bytes is `pigeon_proto::mailbox_v1::notify::NodeExchange`; this adds the
//! two limits, which come in as the constructor argument [`FrameLimits`].
//! Nothing here reads a clock or waits: the caller passes the time and sleeps
//! until the instant it is told, so a test runs a whole stream in no time.

#[cfg(test)]
use std::fmt;
use std::time::{Duration, Instant};

use pigeon_proto::mailbox_v1::notify::{
    ANSWER_SECONDS, HEARTBEAT_SECONDS, NodeExchange, NodeFrame, NotifyWireError, SubscribeStatus,
};

/// The heartbeat time and the answer time of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLimits {
    heartbeat: Duration,
    answer: Duration,
}

/// Why two durations are no [`FrameLimits`].
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameLimitsError {
    /// A heartbeat of no time is a frame without pause.
    ZeroHeartbeat,
    /// An answer time of none ends every stream at once.
    ZeroAnswer,
}

#[cfg(test)]
impl fmt::Display for FrameLimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ZeroHeartbeat => "the heartbeat time of a notify stream is zero",
            Self::ZeroAnswer => "the answer time of a notify stream is zero",
        })
    }
}

#[cfg(test)]
impl std::error::Error for FrameLimitsError {}

impl FrameLimits {
    /// The limits of the protocol: 30 s and 60 s (ADR 0036 rule 4).
    #[must_use]
    pub const fn protocol() -> Self {
        Self {
            heartbeat: Duration::from_secs(HEARTBEAT_SECONDS),
            answer: Duration::from_secs(ANSWER_SECONDS),
        }
    }

    /// Limits of `heartbeat` without a written frame and `answer` for a frame,
    /// so that a test runs a stream at other times than the protocol's. The
    /// product has the limits of [`FrameLimits::protocol`] only: a constructor
    /// it could reach would take any duration, and `Instant + Duration::MAX`
    /// panics in [`NodeFrames::step`].
    ///
    /// # Errors
    /// [`FrameLimitsError`] for a zero duration.
    #[cfg(test)]
    pub(super) const fn new(
        heartbeat: Duration,
        answer: Duration,
    ) -> Result<Self, FrameLimitsError> {
        if heartbeat.is_zero() {
            return Err(FrameLimitsError::ZeroHeartbeat);
        }
        if answer.is_zero() {
            return Err(FrameLimitsError::ZeroAnswer);
        }
        Ok(Self { heartbeat, answer })
    }

    /// The time without a written frame after which a heartbeat is due.
    #[must_use]
    pub const fn heartbeat(&self) -> Duration {
        self.heartbeat
    }

    /// The time a frame waits for its answer.
    #[must_use]
    pub const fn answer(&self) -> Duration {
        self.answer
    }
}

/// What the node does next on a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeStep {
    /// Write `byte` (the byte of `frame`); the next frame waits for its answer.
    Write {
        /// The frame written.
        frame: NodeFrame,
        /// Its byte.
        byte: u8,
    },
    /// Nothing is due before this instant, unless a landing sets the notice
    /// flag or the client's byte arrives.
    WaitUntil(Instant),
    /// The last frame was not answered in time: end the stream.
    AnswerExpired,
}

/// The node's side of one accepted stream.
#[derive(Debug, Clone, Copy)]
pub struct NodeFrames {
    limits: FrameLimits,
    exchange: NodeExchange,
    last_write: Instant,
}

impl NodeFrames {
    /// A stream whose subscribe was read at `now` and whose status is not
    /// written.
    #[must_use]
    pub const fn new(limits: FrameLimits, now: Instant) -> Self {
        Self {
            limits,
            exchange: NodeExchange::new(),
            last_write: now,
        }
    }

    /// The status byte to write at `now`; it counts as the first frame.
    ///
    /// # Errors
    /// As [`NodeExchange::send_status`].
    pub fn send_status(
        &mut self,
        status: SubscribeStatus,
        now: Instant,
    ) -> Result<u8, NotifyWireError> {
        let byte = self.exchange.send_status(status)?;
        self.last_write = now;
        Ok(byte)
    }

    /// Reads one byte of the client: it must answer the one unanswered frame.
    ///
    /// # Errors
    /// As [`NodeExchange::read_client_byte`]; any error ends the stream.
    pub fn read_client_byte(&mut self, byte: u8) -> Result<(), NotifyWireError> {
        self.exchange.read_client_byte(byte).map(|_alive| ())
    }

    /// What the node does at `now`, given whether something was stored since the
    /// last notice. A frame in flight waits for its answer until the answer
    /// time is over. With every frame answered, a notice goes at once, and a
    /// heartbeat when the heartbeat time passed since the last write.
    ///
    /// # Errors
    /// [`NotifyWireError`] before the status and after the end of the stream.
    pub fn step(
        &mut self,
        now: Instant,
        notice_pending: bool,
    ) -> Result<NodeStep, NotifyWireError> {
        self.exchange.check_open()?;
        if self.exchange.awaits_answer() {
            let deadline = self.last_write + self.limits.answer;
            return Ok(if now >= deadline {
                NodeStep::AnswerExpired
            } else {
                NodeStep::WaitUntil(deadline)
            });
        }
        let heartbeat_due = self.last_write + self.limits.heartbeat;
        let frame = if notice_pending {
            NodeFrame::Notice
        } else if now >= heartbeat_due {
            NodeFrame::Heartbeat
        } else {
            return Ok(NodeStep::WaitUntil(heartbeat_due));
        };
        let byte = self.exchange.send_frame(frame)?;
        self.last_write = now;
        Ok(NodeStep::Write { frame, byte })
    }
}
