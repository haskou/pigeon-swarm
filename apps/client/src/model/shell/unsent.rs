// SPDX-License-Identifier: AGPL-3.0-only
//! The messages that were not sent: what the profile holds of them, and the two
//! presses on one.
//!
//! - The text of an own message is in the profile until its message is stored
//!   ([`crate::port::chat::UnsentText`]). One that is there was given to no node,
//!   so the chat says that it was not sent. Nothing sends it but a press.
//! - A message is drawn once. While this window shows it as a pending row, or
//!   holds its text in the composer, or shows its stored message, the text read
//!   from the profile is not drawn beside it.
//! - A send whose end is not known, or whose text was not there any more, says
//!   nothing by itself: the profile is read again, the messages that were not sent
//!   first and then the history, and what is there is drawn.

use std::collections::BTreeSet;

use super::conversation::{Conversation, Ends};
use super::pending::{ComposerPhase, Outgoing, Pending, TextOf, writable};
use super::{MessageKey, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{
    AccountKey, DeleteUnsentFault, MessageText, RowKey, SendFault, UnsentText,
};

/// What "Delete message" came to under a message that is still there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsentDeletion {
    /// It runs.
    Runs,
    /// It failed: nothing was deleted.
    Failed,
}

/// The messages of an open chat that were not sent, as the view draws them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeftUnsent<'a> {
    /// The ones that no row of this window shows, in the order of the presses.
    pub texts: Vec<&'a UnsentText>,
    /// The ones, of any row, whose deletion failed.
    pub not_deleted: BTreeSet<RowKey>,
}

impl Conversation {
    /// The messages that were not sent and that have no stored message here.
    pub(in crate::model) fn left_unsent(&self) -> impl Iterator<Item = &UnsentText> {
        self.unsent
            .texts
            .iter()
            .filter(|unsent| self.line(unsent.row).is_none())
    }

    /// The text of `row`, a message that was not sent, as the profile holds it.
    pub(in crate::model) fn unsent_text(&self, row: RowKey) -> Option<&MessageText> {
        self.left_unsent()
            .find(|unsent| unsent.row == row)
            .map(|unsent| &unsent.text)
    }
}

impl Shell {
    /// The messages of `chat` that were not sent.
    #[must_use]
    pub fn left_unsent<'a>(&self, chat: &'a Conversation) -> LeftUnsent<'a> {
        let in_the_box = self.composer(chat.with).unsent;
        let rows = self.pending_of(chat.with);
        let texts = chat
            .left_unsent()
            .filter(|unsent| {
                in_the_box != Some(unsent.row)
                    && !rows.iter().any(|row| row.unsent() == Some(unsent.row))
            })
            .collect();
        let failed = |(_, state): &(&RowKey, &UnsentDeletion)| **state == UnsentDeletion::Failed;
        LeftUnsent {
            texts,
            not_deleted: self
                .not_deleted
                .iter()
                .filter(failed)
                .map(|(row, _)| *row)
                .collect(),
        }
    }

    /// The contacts with a message that was not sent, as the side column says it:
    /// not one whose only such message this window is sending now.
    pub(super) fn with_unsent(&self) -> BTreeSet<AccountKey> {
        let refused = self
            .pending
            .iter()
            .filter(|(_, rows)| rows.iter().any(Pending::was_not_sent));
        let in_a_box = self
            .composers
            .iter()
            .filter(|(_, composer)| composer.unsent.is_some());
        self.chats
            .unsent
            .iter()
            .map(|row| row.account)
            .filter(|account| !self.sends_a_text(*account))
            .chain(refused.map(|(account, _)| *account))
            .chain(in_a_box.map(|(account, _)| *account))
            .collect()
    }

    /// Whether a text to `with` is being stored or sent.
    fn sends_a_text(&self, with: AccountKey) -> bool {
        matches!(self.composer(with).phase, ComposerPhase::Storing(_))
            || self
                .pending_of(with)
                .iter()
                .any(|row| row.runs() && row.unsent().is_some())
    }

    /// Whether the deletion of the message `row` runs.
    pub(super) fn deletes(&self, row: RowKey) -> bool {
        self.not_deleted.get(&row) == Some(&UnsentDeletion::Runs)
    }

    /// This shell while the newest page of the chat with `with` is read again,
    /// with the messages that were not sent: one of them can have been
    /// sent. A chat that is not open is read when it opens.
    pub(super) fn reading_again(mut self, with: AccountKey) -> (Self, ShellEffect) {
        let Some(chat) = self.chat_mut().filter(|chat| chat.with == with) else {
            return (self, ShellEffect::None);
        };
        chat.loading_newest = true;
        chat.ends = Ends::AfterThePage;
        (self, ShellEffect::LoadPage { with, older: None })
    }

    /// This shell once the profile said which messages to `with` were not sent,
    /// `rows`. A pending row whose send ended in a way that does not say whether
    /// it went out is one of them and can be sent again, or it goes: its message
    /// is in the history, or was deleted. A page can be older than the end of the
    /// send, so every later one decides again ([`Pending::doubt`]).
    pub(super) fn with_ends_known(mut self, with: AccountKey, rows: &[UnsentText]) -> Self {
        let Some(pending) = self.pending.get_mut(&with) else {
            return self;
        };
        pending.retain_mut(|one| {
            let Some(row) = one.unsent().filter(|_| one.doubt) else {
                return true;
            };
            one.failed = Some(SendFault::Unclassified);
            rows.iter().any(|unsent| unsent.row == row)
        });
        if pending.is_empty() {
            self.pending.remove(&with);
        }
        self
    }

    /// Lets go of the message `row` to `with`, which is not among the ones that
    /// were not sent any more.
    pub(super) fn forget_unsent(&mut self, with: AccountKey, row: RowKey) {
        self.not_deleted.remove(&row);
        if let Some(pending) = self.pending.get_mut(&with) {
            pending.retain(|one| one.unsent() != Some(row));
            if pending.is_empty() {
                self.pending.remove(&with);
            }
        }
        if let Some(chat) = self.chat_mut().filter(|chat| chat.with == with) {
            chat.unsent.texts.retain(|unsent| unsent.row != row);
        }
        // The list says it no more, when no other one is known: it is read again.
        if !self.knows_an_unsent(with) {
            self.chats.unsent.retain(|row| row.account != with);
        }
    }

    /// Whether this window holds a message to `with` that was not sent.
    fn knows_an_unsent(&self, with: AccountKey) -> bool {
        let shown = self
            .chat()
            .is_some_and(|chat| chat.with == with && chat.left_unsent().next().is_some());
        let mut rows = self.pending_of(with).iter();
        shown || self.composer(with).unsent.is_some() || rows.any(|row| row.unsent().is_some())
    }
}

/// "Try again" under the message `row` of an earlier run that was not sent: the
/// send of its text, pending last.
pub(super) fn retry(shell: &Shell, row: RowKey) -> Step {
    let (chat, _) = writable(shell)?;
    let to = chat.with;
    if shell.sends_unplaced(to) || shell.deletes(row) {
        return Err(Refusal::Busy);
    }
    let text = shell
        .left_unsent(chat)
        .texts
        .into_iter()
        .find(|unsent| unsent.row == row)
        .map(|unsent| unsent.text.clone())
        .ok_or(Refusal::Unexpected)?;
    let mut next = shell.clone();
    next.not_deleted.remove(&row);
    let ticket = next.send_pending(to, text, TextOf::Unsent(row));
    if let Some(chat) = next.chat_mut() {
        chat.cuts
            .carry(MessageKey::Unsent(row), MessageKey::Pending(ticket));
    }
    let what = Outgoing::Unsent(row);
    Ok((next, ShellEffect::Send { to, what, ticket }))
}

/// "Delete message" under the message `row` that was not sent: its text goes.
/// Nobody else has it, so nothing is asked first. Refused for one whose send runs.
pub(super) fn delete(shell: &Shell, row: RowKey) -> Step {
    shell.no_dialog()?;
    let chat = shell.chat().ok_or(Refusal::Unexpected)?;
    let with = chat.with;
    if shell.deletes(row) {
        return Err(Refusal::Busy);
    }
    let refused = shell
        .pending_of(with)
        .iter()
        .any(|one| !one.runs() && one.unsent() == Some(row));
    let left = shell.left_unsent(chat).texts;
    if !refused && !left.iter().any(|unsent| unsent.row == row) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.not_deleted.insert(row, UnsentDeletion::Runs);
    Ok((next, ShellEffect::DeleteUnsent { with, row }))
}

/// The answer of the deletion of the message `row` to `with`. One that was not
/// there any more can have been sent: the chat is read again.
pub(super) fn deleted(
    shell: &Shell,
    with: AccountKey,
    row: RowKey,
    answer: Result<(), DeleteUnsentFault>,
) -> Step {
    if !shell.deletes(row) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    match answer {
        Ok(()) => {
            next.forget_unsent(with, row);
            Ok((next.chats_due(), ShellEffect::None))
        }
        Err(DeleteUnsentFault::NotThere) => {
            next.forget_unsent(with, row);
            Ok(next.chats_due().reading_again(with))
        }
        Err(DeleteUnsentFault::Failed) => {
            next.not_deleted.insert(row, UnsentDeletion::Failed);
            Ok((next, ShellEffect::None))
        }
    }
}
