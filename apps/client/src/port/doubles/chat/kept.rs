// SPDX-License-Identifier: AGPL-3.0-only
//! The chats a double with a bound keeps: the messages of each one, and the
//! refusal of a send to a chat that is full.
//!
//! The real bound cannot be made small outside the account library, so a test
//! of a full chat runs on this one.

use std::cell::RefCell;
use std::collections::BTreeMap;

use super::{line, row, sent_at, slice};
use crate::port::chat::{
    AccountKey, Direction, HistorySlice, Line, MessageText, NotSavedWhy, RowKey, SendFault,
    SendOutcome,
};
use crate::port::space::{Fullness, Space};

/// Chats that hold at most `bound` messages each.
pub(super) struct KeptChats {
    /// The most messages a chat holds.
    bound: usize,
    /// The messages of each chat, oldest first.
    chats: RefCell<BTreeMap<AccountKey, Vec<String>>>,
}

impl KeptChats {
    /// Chats of at most `bound` messages, where the one with `account` already
    /// holds `held`.
    pub(super) fn with(bound: usize, account: AccountKey, held: usize) -> Self {
        let chats = BTreeMap::from([(
            account,
            (0..held).map(|number| format!("old {number}")).collect(),
        )]);
        Self {
            bound,
            chats: RefCell::new(chats),
        }
    }

    /// The messages of `account` as a page.
    pub(super) fn page(&self, account: AccountKey) -> HistorySlice {
        let chats = self.chats.borrow();
        let lines: Vec<Line> = chats
            .get(&account)
            .map(|texts| {
                texts
                    .iter()
                    .enumerate()
                    .map(|(place, text)| {
                        line(u64::try_from(place).unwrap_or(0), Direction::Sent, text, 0)
                    })
                    .collect()
            })
            .unwrap_or_default();
        slice(lines)
    }

    /// How many messages `account` holds.
    pub(super) fn held(&self, account: AccountKey) -> usize {
        self.chats.borrow().get(&account).map_or(0, Vec::len)
    }

    /// The key of the next message to `account`.
    pub(super) fn next_row(&self, account: AccountKey) -> RowKey {
        row(u64::try_from(self.held(account)).unwrap_or(0))
    }

    /// Keeps `text` as the newest message to `account`, or refuses it when the
    /// chat is full.
    pub(super) fn send(
        &self,
        account: AccountKey,
        text: &MessageText,
    ) -> Result<SendOutcome, SendFault> {
        let place = self.held(account);
        if place >= self.bound {
            return Err(SendFault::ConversationFull);
        }
        self.chats
            .borrow_mut()
            .entry(account)
            .or_default()
            .push(text.as_text().to_owned());
        let place = u64::try_from(place).unwrap_or(0);
        let mut outcome = sent_at(place, text.as_text());
        outcome.slice = self.page(account);
        Ok(outcome)
    }

    /// Keeps `text`, just received from `account`, or says that the chat is full.
    pub(super) fn receive(&self, account: AccountKey, text: &str) -> Result<(), NotSavedWhy> {
        if self.held(account) >= self.bound {
            return Err(NotSavedWhy::ChatFull);
        }
        let mut chats = self.chats.borrow_mut();
        chats.entry(account).or_default().push(text.to_owned());
        Ok(())
    }

    /// Drops every message of `account`.
    pub(super) fn forget(&self, account: AccountKey) {
        self.chats.borrow_mut().remove(&account);
    }

    /// How full the fullest chat is.
    pub(super) fn space(&self) -> Space {
        let held = self
            .chats
            .borrow()
            .values()
            .map(Vec::len)
            .max()
            .unwrap_or(0);
        Space {
            fullness: Fullness::of(
                u64::try_from(held).unwrap_or(u64::MAX),
                u64::try_from(self.bound).unwrap_or(u64::MAX),
            ),
            keep: None,
        }
    }
}
