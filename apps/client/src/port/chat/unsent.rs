// SPDX-License-Identifier: AGPL-3.0-only
//! The messages that were not sent: a text is in the encrypted profile from the
//! press of Send on, before anything waits for a node, and it leaves that place
//! in the step that writes its message to the history. So a text that is still
//! there was given to no node, and one that is gone is a message of the history
//! or was deleted. Nothing sends one but a press of the person.

use super::{MessageText, PortFuture, RowKey, SendFault, SendOutcome};

/// One message that was not sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsentText {
    /// Its key: the one its message has in the history once it is sent.
    pub row: RowKey,
    /// The text.
    pub text: MessageText,
}

/// The messages of one conversation that were not sent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnsentTexts {
    /// The ones that can be read, in the order the person sent them.
    pub texts: Vec<UnsentText>,
    /// How many more there are that this device cannot read.
    pub unreadable: usize,
}

/// A text that is in the profile, and the send of it, which has begun.
pub struct StoredText {
    /// Its key.
    pub row: RowKey,
    /// What the send comes to. The send goes on when nobody waits for it.
    pub sent: PortFuture<Result<SendOutcome, SendFault>>,
}

/// Why a text was not written to the profile. Nothing was sent and nothing
/// changed: a text it was to replace is still there, but for
/// [`StoreFault::NotThere`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreFault {
    /// Too many messages wait on this device.
    Full,
    /// This device could not write it.
    NotWritten,
    /// The text it was to replace is a message of the history already.
    NotThere,
    /// For a reason that a send has too.
    Refused(SendFault),
}

impl StoreFault {
    /// Whether it says that the text is not in the profile. The account library
    /// can have stored a text whose answer was lost.
    #[must_use]
    pub const fn nothing_was_stored(self) -> bool {
        match self {
            Self::Full | Self::NotWritten | Self::NotThere => true,
            Self::Refused(fault) => fault.nothing_went_out(),
        }
    }
}

/// Why a message that was not sent was not deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteUnsentFault {
    /// It is not among the messages that were not sent any more.
    NotThere,
    /// It is still there.
    Failed,
}
