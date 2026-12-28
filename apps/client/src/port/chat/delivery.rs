// SPDX-License-Identifier: AGPL-3.0-only
//! What the app knows of an own message after it was sent: the key of the
//! message, its delivery state, and the order of two states of one message.
//!
//! A state says only what the account library proves. "Sent" means that a node
//! took a copy for every device of the contact, never that one of them has it
//! or that the contact read it.

use std::fmt;

/// The lasting key of one message of the history: the same after the app
/// closed and opened again, and different for two equal texts. Only a backend
/// (and a test double) makes one; the UI hands back one it was given and never
/// writes it into the page. `Debug` prints no byte.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RowKey([u8; 16]);

impl RowKey {
    /// The key of the message with the bytes `bytes`.
    #[must_use]
    pub(crate) const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The bytes of the key.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for RowKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RowKey(..)")
    }
}

/// Why the app gave a message up, when one reason holds for every copy of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndedWhy {
    /// It waited too long.
    Expired,
    /// The account of the contact is closed.
    AccountSealed,
    /// The contact is no longer a contact.
    ContactGone,
    /// The message is gone from the history of this device.
    HistoryGone,
}

/// What became of the copies of a message that did not all go one way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rest {
    /// A copy still waits to go out.
    Waiting,
    /// A copy waits until the person compares the number of the contact,
    /// whose keys changed.
    Paused,
    /// Nobody answered for a copy a node took.
    NoAnswer,
    /// A copy may never arrive.
    Lost,
}

/// Where an own message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// It has not gone out; the app still tries.
    Waiting,
    /// It waits until the person compares the number of the contact, whose keys
    /// changed. A node may have a copy, so nothing says that it was not sent.
    Paused,
    /// A node took it for every device of the contact.
    Sent,
    /// It went out in part.
    Partly(Rest),
    /// A node took it and nobody ever answered for it: it may have arrived. The
    /// contact has not accepted the own account, so nothing says that it is lost.
    NoAnswer,
    /// The app gave it up and nobody confirmed it. A node can have had a copy, so
    /// it may have arrived, and it may be lost.
    Unconfirmed(Option<EndedWhy>),
    /// It will not go out, and no node ever had a copy of it.
    NotDelivered,
    /// Nothing is known of it. It never looks like [`Delivery::Sent`].
    NotKnown,
}

impl Delivery {
    /// `true` while a copy of the message waits to go out.
    #[must_use]
    pub const fn waits(self) -> bool {
        matches!(self, Self::Waiting | Self::Partly(Rest::Waiting)) || self.is_paused()
    }

    /// `true` while a copy of the message waits for a comparison of the number.
    #[must_use]
    pub const fn is_paused(self) -> bool {
        matches!(self, Self::Paused | Self::Partly(Rest::Paused))
    }
}

/// A delivery state as the runtime gave it out.
///
/// The answer of a call and an event come by two ways, so an older state can
/// arrive last: of two states of one message the one with the higher number
/// holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Told {
    /// The state.
    pub state: Delivery,
    /// Its number: it grows from 1 with every state the runtime gives out and
    /// never starts again while the app runs.
    pub number: u64,
    /// Whether the state may still change by itself.
    pub open: bool,
}

impl Told {
    /// What is told of a message that could not be read: nothing. Its number is
    /// lower than any other, so it replaces no state.
    pub(crate) const NOT_READ: Self = Self {
        state: Delivery::NotKnown,
        number: 0,
        open: true,
    };

    /// The one of `self` and `other` that was given out last.
    #[must_use]
    pub const fn newest(self, other: Self) -> Self {
        if other.number > self.number {
            other
        } else {
            self
        }
    }
}
