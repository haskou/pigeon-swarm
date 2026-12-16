// SPDX-License-Identifier: AGPL-3.0-only
//! The status byte, the one-byte frames and the order in which they may be
//! written (ADR 0036 rule 3 item 4 and rule 4). The status counts as the first
//! frame. After each frame the client writes one `0x00`, and only then does the
//! node write the next, so a stream carries at most one node frame per round
//! trip and one client byte per node frame. Both machines are terminal on an
//! error: the stream ends.
//!
//! Every function that matches a state or a frame enum carries
//! `#[deny(clippy::wildcard_enum_match_arm)]`, so a state added later is a
//! compile error in each of them.

use super::NotifyWireError;

/// The first byte the node writes (ADR 0036 rule 3 item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscribeStatus {
    /// `0x00`: the stream is accepted and frames follow.
    Accepted,
    /// `0x01`: an unknown or removed id, or a proof that does not verify; the
    /// node closes the stream.
    Denied,
    /// `0x02`: the proof verified and the node is full; the node closes the
    /// stream.
    NoCapacity,
}

impl SubscribeStatus {
    /// The byte on the wire.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Accepted => 0x00,
            Self::Denied => 0x01,
            Self::NoCapacity => 0x02,
        }
    }

    /// Reads a status byte.
    ///
    /// # Errors
    /// [`NotifyWireError::NotAStatus`] for any other byte.
    pub const fn from_byte(byte: u8) -> Result<Self, NotifyWireError> {
        match byte {
            0x00 => Ok(Self::Accepted),
            0x01 => Ok(Self::Denied),
            0x02 => Ok(Self::NoCapacity),
            other => Err(NotifyWireError::NotAStatus(other)),
        }
    }
}

/// A frame the node writes after the status: a notice and a heartbeat have
/// the same size and differ only in their time (ADR 0036 rule 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeFrame {
    /// `0x00`: written after the heartbeat time with no frame written.
    Heartbeat,
    /// `0x01`: something was stored since the last notice.
    Notice,
}

impl NodeFrame {
    /// The byte on the wire.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Heartbeat => 0x00,
            Self::Notice => 0x01,
        }
    }

    /// Reads a frame of the node.
    ///
    /// # Errors
    /// [`NotifyWireError::NotANodeFrame`] for any byte but `0x00` and `0x01`.
    pub const fn from_byte(byte: u8) -> Result<Self, NotifyWireError> {
        match byte {
            0x00 => Ok(Self::Heartbeat),
            0x01 => Ok(Self::Notice),
            other => Err(NotifyWireError::NotANodeFrame(other)),
        }
    }
}

/// The byte of the one frame the client writes: `0x00`, alive, the answer to a
/// frame of the node (ADR 0036 rule 4).
pub const CLIENT_ALIVE_BYTE: u8 = 0x00;

/// The one frame the client writes: the answer to a frame of the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientFrame {
    /// [`CLIENT_ALIVE_BYTE`].
    Alive,
}

impl ClientFrame {
    /// Reads a frame of the client.
    ///
    /// # Errors
    /// [`NotifyWireError::NotAClientFrame`] for any byte but `0x00`.
    pub const fn from_byte(byte: u8) -> Result<Self, NotifyWireError> {
        match byte {
            CLIENT_ALIVE_BYTE => Ok(Self::Alive),
            other => Err(NotifyWireError::NotAClientFrame(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeState {
    /// The subscribe is read; the status is not written.
    AwaitingStatus,
    /// Everything written is answered.
    Idle,
    /// One frame (the status counts) is written and not answered.
    Unanswered,
    /// The status refused the stream, or an error ended it.
    Ended,
}

/// The order of the node side: what it may write and what a client byte may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeExchange {
    state: NodeState,
}

impl Default for NodeExchange {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeExchange {
    /// A stream whose subscribe was read and whose status is not written.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: NodeState::AwaitingStatus,
        }
    }

    /// Whether the node may write a frame now: the status was accepted and
    /// every frame is answered.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn may_write_frame(&self) -> bool {
        match self.state {
            NodeState::Idle => true,
            NodeState::AwaitingStatus | NodeState::Unanswered | NodeState::Ended => false,
        }
    }

    /// Whether the status was written and the stream is not ended.
    ///
    /// # Errors
    /// [`NotifyWireError::StatusOutOfOrder`] before the status and
    /// [`NotifyWireError::Ended`] after the end.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn check_open(&self) -> Result<(), NotifyWireError> {
        match self.state {
            NodeState::Idle | NodeState::Unanswered => Ok(()),
            NodeState::AwaitingStatus => Err(NotifyWireError::StatusOutOfOrder),
            NodeState::Ended => Err(NotifyWireError::Ended),
        }
    }

    /// Whether a frame is written and its answer is awaited.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn awaits_answer(&self) -> bool {
        match self.state {
            NodeState::Unanswered => true,
            NodeState::AwaitingStatus | NodeState::Idle | NodeState::Ended => false,
        }
    }

    /// The status byte to write. `Accepted` awaits the client's answer; a
    /// refusal ends the exchange (the node closes the stream).
    ///
    /// # Errors
    /// [`NotifyWireError::StatusOutOfOrder`] when the status was written.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn send_status(&mut self, status: SubscribeStatus) -> Result<u8, NotifyWireError> {
        match self.state {
            NodeState::AwaitingStatus => {}
            NodeState::Idle | NodeState::Unanswered | NodeState::Ended => {
                return Err(self.end(NotifyWireError::StatusOutOfOrder));
            }
        }
        self.state = match status {
            SubscribeStatus::Accepted => NodeState::Unanswered,
            SubscribeStatus::Denied | SubscribeStatus::NoCapacity => NodeState::Ended,
        };
        Ok(status.to_byte())
    }

    /// The byte of `frame` to write; the next frame waits for the answer.
    ///
    /// # Errors
    /// [`NotifyWireError::StatusOutOfOrder`] before the status,
    /// [`NotifyWireError::FrameBeforeAnswer`] while a frame is unanswered and
    /// [`NotifyWireError::Ended`] after the end.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn send_frame(&mut self, frame: NodeFrame) -> Result<u8, NotifyWireError> {
        match self.state {
            NodeState::Idle => {
                self.state = NodeState::Unanswered;
                Ok(frame.to_byte())
            }
            NodeState::AwaitingStatus => Err(self.end(NotifyWireError::StatusOutOfOrder)),
            NodeState::Unanswered => Err(self.end(NotifyWireError::FrameBeforeAnswer)),
            NodeState::Ended => Err(NotifyWireError::Ended),
        }
    }

    /// Reads one byte of the client. It must answer the one unanswered frame,
    /// and be `0x00`.
    ///
    /// # Errors
    /// [`NotifyWireError::UnansweredClientByte`] for a byte before the status
    /// or a second byte for one frame, [`NotifyWireError::NotAClientFrame`]
    /// for a byte but `0x00` and [`NotifyWireError::Ended`] after the end.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn read_client_byte(&mut self, byte: u8) -> Result<ClientFrame, NotifyWireError> {
        match self.state {
            NodeState::Unanswered => match ClientFrame::from_byte(byte) {
                Ok(frame) => {
                    self.state = NodeState::Idle;
                    Ok(frame)
                }
                Err(error) => Err(self.end(error)),
            },
            NodeState::AwaitingStatus | NodeState::Idle => {
                Err(self.end(NotifyWireError::UnansweredClientByte))
            }
            NodeState::Ended => Err(NotifyWireError::Ended),
        }
    }

    fn end(&mut self, error: NotifyWireError) -> NotifyWireError {
        self.state = NodeState::Ended;
        error
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientState {
    /// The subscribe is written; the status is not read.
    AwaitingStatus,
    /// A frame (the status counts) is read and not answered.
    AnswerOwed,
    /// Every frame read is answered.
    Idle,
    /// The status refused the stream, or an error ended it.
    Ended,
}

/// The order of the client side: one `0x00` per frame of the node, and the
/// node frames it accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientExchange {
    state: ClientState,
}

impl Default for ClientExchange {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientExchange {
    /// A stream whose subscribe is written and whose status is not read.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: ClientState::AwaitingStatus,
        }
    }

    /// Whether a frame of the node is read and its answer is owed.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn owes_answer(&self) -> bool {
        match self.state {
            ClientState::AnswerOwed => true,
            ClientState::AwaitingStatus | ClientState::Idle | ClientState::Ended => false,
        }
    }

    /// Reads the status byte. `Accepted` owes the answer; a refusal ends the
    /// exchange (the client treats the stream as down).
    ///
    /// # Errors
    /// [`NotifyWireError::NotAStatus`] for another byte and
    /// [`NotifyWireError::StatusOutOfOrder`] when the status was read.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn read_status(&mut self, byte: u8) -> Result<SubscribeStatus, NotifyWireError> {
        match self.state {
            ClientState::AwaitingStatus => {}
            ClientState::AnswerOwed | ClientState::Idle | ClientState::Ended => {
                return Err(self.end(NotifyWireError::StatusOutOfOrder));
            }
        }
        match SubscribeStatus::from_byte(byte) {
            Ok(status) => {
                self.state = match status {
                    SubscribeStatus::Accepted => ClientState::AnswerOwed,
                    SubscribeStatus::Denied | SubscribeStatus::NoCapacity => ClientState::Ended,
                };
                Ok(status)
            }
            Err(error) => Err(self.end(error)),
        }
    }

    /// Reads one frame of the node after the status.
    ///
    /// # Errors
    /// [`NotifyWireError::StatusOutOfOrder`] before the status,
    /// [`NotifyWireError::FrameBeforeAnswer`] while an answer is owed,
    /// [`NotifyWireError::NotANodeFrame`] for a byte but `0x00` and `0x01` and
    /// [`NotifyWireError::Ended`] after the end.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn read_frame(&mut self, byte: u8) -> Result<NodeFrame, NotifyWireError> {
        match self.state {
            ClientState::Idle => match NodeFrame::from_byte(byte) {
                Ok(frame) => {
                    self.state = ClientState::AnswerOwed;
                    Ok(frame)
                }
                Err(error) => Err(self.end(error)),
            },
            ClientState::AwaitingStatus => Err(self.end(NotifyWireError::StatusOutOfOrder)),
            ClientState::AnswerOwed => Err(self.end(NotifyWireError::FrameBeforeAnswer)),
            ClientState::Ended => Err(NotifyWireError::Ended),
        }
    }

    /// The one byte that answers the frame read last.
    ///
    /// # Errors
    /// [`NotifyWireError::NothingToAnswer`] when no frame is unanswered and
    /// [`NotifyWireError::Ended`] after the end.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn write_alive(&mut self) -> Result<u8, NotifyWireError> {
        match self.state {
            ClientState::AnswerOwed => {
                self.state = ClientState::Idle;
                Ok(CLIENT_ALIVE_BYTE)
            }
            ClientState::AwaitingStatus | ClientState::Idle => {
                Err(self.end(NotifyWireError::NothingToAnswer))
            }
            ClientState::Ended => Err(NotifyWireError::Ended),
        }
    }

    fn end(&mut self, error: NotifyWireError) -> NotifyWireError {
        self.state = ClientState::Ended;
        error
    }
}
