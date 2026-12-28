// SPDX-License-Identifier: AGPL-3.0-only
//! Which chats were shown: the mark that ends the new messages of a chat, and
//! the number a row draws.
//!
//! - The account library counts the new messages of a chat, and nothing here
//!   counts any. A chat is marked up to the newest stored message that is
//!   drawn, once the page says that the end mark drawn with it is in view.
//! - One mark runs at a time. Of each chat only the newest place waits.
//! - The mark is written to the profile of this device. Nobody is told.
//! - From the moment a mark waits until the chats are read after it, the number
//!   read before it is old, so none is drawn for that chat.
//! - A message the library does not know any more makes the newest page be read
//!   again, once for each message.

use std::collections::{BTreeMap, BTreeSet};

use super::{Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{AccountKey, RowKey, ShownFault};

/// The marks that run, wait, or have no number read after them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marks {
    /// The mark that runs.
    running: Option<(AccountKey, RowKey)>,
    /// The newest message to mark of each chat that waits.
    waiting: BTreeMap<AccountKey, RowKey>,
    /// The chats that were marked since the list of chats was read.
    settling: BTreeSet<AccountKey>,
}

impl Marks {
    /// No mark.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            running: None,
            waiting: BTreeMap::new(),
            settling: BTreeSet::new(),
        }
    }

    /// Whether the number read of the chat with `with` is older than its mark.
    fn covers(&self, with: AccountKey) -> bool {
        self.running.is_some_and(|(of, _)| of == with)
            || self.waiting.contains_key(&with)
            || self.settling.contains(&with)
    }

    /// The chat with `with` was shown up to `row`: marked once no other mark
    /// runs.
    pub(super) fn due(&mut self, with: AccountKey, row: RowKey) {
        if self.running != Some((with, row)) {
            self.waiting.insert(with, row);
        }
    }

    /// The chats were read after every mark that ended.
    pub(super) fn settled(&mut self) {
        self.settling.clear();
    }

    /// The history of `with` is gone: nothing of it is marked any more.
    pub(super) fn forget(&mut self, with: AccountKey) {
        self.waiting.remove(&with);
        self.settling.remove(&with);
    }
}

impl Default for Marks {
    fn default() -> Self {
        Self::new()
    }
}

impl Shell {
    /// The number of new messages to draw for the chat with `with`, as the
    /// account library counted them; 0 draws nothing. There is none while the
    /// chats cannot be read, nor while the chat is being marked.
    #[must_use]
    pub fn unread(&self, with: AccountKey) -> u64 {
        self.unread_of(with, self.chats.unread(with))
    }

    /// The same for a chat whose number `read` is at hand.
    pub(super) fn unread_of(&self, with: AccountKey, read: u64) -> u64 {
        if self.chats.fault.is_some() || self.marks.covers(with) {
            0
        } else {
            read
        }
    }

    /// The mark that waits, when none runs: this shell with it running, and its
    /// call.
    pub(super) fn due_mark(&self) -> Option<(Self, ShellEffect)> {
        if self.marks.running.is_some() || self.marks.waiting.is_empty() {
            return None;
        }
        let mut next = self.clone();
        let (with, row) = next.marks.waiting.pop_first()?;
        next.marks.running = Some((with, row));
        Some((next, ShellEffect::MarkShown { with, row }))
    }
}

/// The answer of the mark of the chat with `with` up to `row`. After one that
/// worked, the chats are read again when their number can be another.
pub(super) fn answered(
    shell: &Shell,
    with: AccountKey,
    row: RowKey,
    answer: Result<(), ShownFault>,
) -> Step {
    if shell.marks.running != Some((with, row)) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.marks.running = None;
    match answer {
        Ok(()) => {
            if let Some(chat) = next.chat_mut().filter(|chat| chat.with == with) {
                chat.news.marked = Some(row);
            }
            if next.chats.loading || next.chats.unread(with) > 0 {
                next.marks.settling.insert(with);
                next = next.chats_due();
            }
        }
        Err(ShownFault::UnknownMessage) => {
            let newer_waits = next.marks.waiting.contains_key(&with);
            let chat = next
                .chat_mut()
                .filter(|chat| chat.with == with && !newer_waits && chat.news.unknown != Some(row));
            if let Some(chat) = chat {
                chat.news.unknown = Some(row);
                let effect = next.ask_page(None);
                return Ok((next, effect));
            }
        }
        Err(ShownFault::Unclassified) => {}
    }
    Ok((next, ShellEffect::None))
}
