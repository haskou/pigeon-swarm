// SPDX-License-Identifier: AGPL-3.0-only
//! A full history: a send the account library refused for want of room, and
//! the way out the person is given.
//!
//! A bound of the history never deletes anything to make room, so the refused
//! text is not lost: it is in the profile, it goes back into the composer of its
//! chat and stays there until it is sent, in the place of the one in the
//! profile, and the composer shows a notice with the two ways to free space
//! (delete the history of a chat, or choose how many messages each chat keeps).
//! A refused text that does not go back into the box stays as a failed row with
//! its own "Try again", as every other refusal does:
//!
//! - while another send of the chat still runs;
//! - while the box holds a text, put back or typed: neither is wiped;
//! - after "Try again" under a stored message: that message still shows the
//!   text, and a copy in the box could be sent beside it.
//!
//! The notice goes when a send of its chat is taken, when a deletion or a new
//! retention made room, or when the person sends again. The page of the message
//! requests shows the same notice after an accept that found no room.

use std::collections::BTreeMap;

use super::pending::{Composer, ComposerPhase};
use super::{MessageKey, SendTicket, Shell};
use crate::port::chat::{AccountKey, SendFault};

/// What was full, and so which notice and which first button the person gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    /// The history of this chat reached its bound: deleting it makes room.
    Chat,
    /// The history of all chats reached its bound: deleting some chat makes
    /// room, and the library cannot say which.
    Device,
    /// The same, when accepting a request was refused.
    Accept,
}

impl Full {
    /// What a refused send was full of; `None` for a refusal that is not about
    /// room.
    #[must_use]
    pub const fn of(fault: SendFault) -> Option<Self> {
        match fault {
            SendFault::ConversationFull => Some(Self::Chat),
            SendFault::HistoryFull => Some(Self::Device),
            SendFault::Paused
            | SendFault::KeysChanged
            | SendFault::NoInbox
            | SendFault::NotAccepted
            | SendFault::NotAContact
            | SendFault::NoDevice
            | SendFault::StoreFailed
            | SendFault::RecordsDidNotCheck
            | SendFault::OwnAccount
            | SendFault::OutboxFull
            | SendFault::TooManyUnconfirmed
            | SendFault::Unreachable
            | SendFault::Refused
            | SendFault::DeviceRemoved
            | SendFault::NotSent
            | SendFault::NotSaved
            | SendFault::NotThere
            | SendFault::TooLong
            | SendFault::Empty
            | SendFault::Busy
            | SendFault::Closed
            | SendFault::Unclassified => None,
        }
    }

    /// Whether the first button deletes the history of the open chat; else it
    /// opens the list of chats.
    #[must_use]
    pub const fn deletes_this_chat(self) -> bool {
        match self {
            Self::Chat => true,
            Self::Device | Self::Accept => false,
        }
    }
}

impl Shell {
    /// This shell after the send of `ticket` to `to` was refused with `fault`
    /// and its pending row was marked failed: a refusal for want of room puts
    /// the text back in the composer of `to`, with the notice, and drops the
    /// row; the composer keeps the key its text has in the profile. Anything
    /// else, or a text that does not go back, leaves the failed row as it is, and
    /// no notice: its words say that the text is in the box.
    pub(super) fn keeping_the_text(
        mut self,
        to: AccountKey,
        ticket: SendTicket,
        fault: SendFault,
    ) -> Self {
        let Some(full) = Full::of(fault) else {
            return self;
        };
        let composer = self.composer(to);
        let another_runs = self
            .pending
            .get(&to)
            .is_some_and(|rows| rows.iter().any(|row| row.failed.is_none()));
        if another_runs || composer.refill.is_some() || self.field_is_filled(to) {
            return self;
        }
        let Some(rows) = self.pending.get_mut(&to) else {
            return self;
        };
        let Some(place) = rows
            .iter()
            .position(|row| row.ticket == ticket && row.unsent().is_some())
        else {
            return self;
        };
        let row = rows.remove(place);
        let unsent = row.unsent();
        if rows.is_empty() {
            self.pending.remove(&to);
        }
        if let Some(chat) = self.chat_mut() {
            chat.cuts.keep(|one| one != MessageKey::Pending(ticket));
        }
        self.composers.insert(
            to,
            Composer {
                phase: ComposerPhase::Full(full),
                form: composer.form.wrapping_add(1),
                refill: Some(row.text),
                unsent,
            },
        );
        self
    }

    /// This shell with the notice of a full history gone from the composer of
    /// `only`, or from every composer and from the message requests when `only`
    /// is `None`. The text a refused send put back stays in its box.
    pub(super) fn with_room_made(mut self, only: Option<AccountKey>) -> Self {
        if only.is_none() {
            self.change_pane(|pane| pane.full = false);
        }
        let relieved: BTreeMap<AccountKey, Composer> = self
            .composers
            .iter()
            .filter(|(account, composer)| {
                only.is_none_or(|only| only == **account)
                    && matches!(composer.phase, ComposerPhase::Full(_))
            })
            .map(|(account, composer)| {
                (
                    *account,
                    Composer {
                        phase: ComposerPhase::Ready,
                        ..composer.clone()
                    },
                )
            })
            .collect();
        self.composers.extend(relieved);
        self
    }
}
