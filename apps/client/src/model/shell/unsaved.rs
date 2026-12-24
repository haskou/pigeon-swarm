// SPDX-License-Identifier: AGPL-3.0-only
//! A received message that was not stored because the history is full: which
//! chat says so, and until when.
//!
//! - Only the two bounds of the history count, and only when the account library
//!   names one. After any other failed write the line under the message stands
//!   alone.
//! - The notice belongs to the chat of the sender, whatever chat is open. It
//!   goes when room was made for the next message, not when the next one is
//!   stored: the message it is about is still not saved. A refused send takes
//!   its place, because the words of that one are about the text in the box.
//! - The row of the chat says it when the chat was not open, until it is
//!   opened, also after the notice went.
//!
//! None of it holds a part of a message, and all of it goes with the lock.

use std::collections::BTreeMap;

use super::full::Full;
use super::pending::ComposerPhase;
use super::{Gate, Shell, conversation::Conversation};
use crate::port::chat::{AccountKey, NotSavedWhy};

/// What one chat says of its messages that were not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OfChat {
    /// The notice over the composer: what was full the last time.
    notice: Option<Full>,
    /// Its row says it: a message came while the chat was not open.
    on_row: bool,
}

/// The chats with a received message that found no room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsaved {
    /// What each of them says.
    chats: BTreeMap<AccountKey, OfChat>,
}

impl Unsaved {
    /// Every message was stored.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            chats: BTreeMap::new(),
        }
    }

    /// Whether the row of the chat with `account` says that a message was not
    /// stored.
    #[must_use]
    pub fn on_row(&self, account: AccountKey) -> bool {
        self.chats.get(&account).is_some_and(|said| said.on_row)
    }

    /// The chat with `with` is opened: its row says nothing more.
    pub(super) fn opened(&mut self, with: AccountKey) {
        if let Some(said) = self.chats.get_mut(&with) {
            said.on_row = false;
        }
    }

    /// The history of the chat with `with` was deleted, and its messages of this
    /// session with it. That makes room in the whole history too, and none in
    /// another chat that is full by itself.
    pub(super) fn deleted(&mut self, with: AccountKey) {
        self.chats.remove(&with);
        for said in self.chats.values_mut() {
            said.notice = said.notice.filter(|full| full.deletes_this_chat());
        }
    }

    /// A retention that deletes messages was set: the notices go, as those of a
    /// refused send do.
    pub(super) fn fewer_kept(&mut self) {
        for said in self.chats.values_mut() {
            said.notice = None;
        }
    }
}

/// Which history was full; `None` for a cause that is not about room.
const fn full_of(why: NotSavedWhy) -> Option<Full> {
    match why {
        NotSavedWhy::ChatFull => Some(Full::Chat),
        NotSavedWhy::HistoryFull => Some(Full::Device),
        NotSavedWhy::Other => None,
    }
}

impl Shell {
    /// This shell after a message of `from` was not stored, because of `why`.
    pub(super) fn with_unsaved(mut self, from: AccountKey, why: NotSavedWhy) -> Self {
        let Some(full) = full_of(why) else {
            return self;
        };
        let open = self.chat().is_some_and(|chat| chat.with == from);
        let said = self.unsaved.chats.entry(from).or_insert(OfChat {
            notice: None,
            on_row: false,
        });
        said.notice = Some(full);
        said.on_row |= !open;
        self
    }

    /// The notice that the conversation `chat` shows of a received message that
    /// found no room, while its composer shows no refusal of its own. A chat
    /// that takes no message draws no refusal.
    #[must_use]
    pub fn unsaved_notice(&self, chat: &Conversation) -> Option<Full> {
        let said = self.unsaved.chats.get(&chat.with)?;
        let row = self.row(chat.with);
        if row.is_some_and(|row| chat.gate(row) != Gate::Open) {
            return said.notice;
        }
        match self.composer(chat.with).phase {
            ComposerPhase::Ready | ComposerPhase::Storing(_) => said.notice,
            ComposerPhase::NotStored(_) | ComposerPhase::TooLong(_) | ComposerPhase::Full(_) => {
                None
            }
        }
    }
}
