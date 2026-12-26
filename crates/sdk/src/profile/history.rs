// SPDX-License-Identifier: AGPL-3.0-only
//! The local chat history of the profile: the two writes, the paged read and
//! the delete, over the history rows of the store (ADR 0028 section 2.10).
//!
//! A received text is written in a transaction of its own and never fails the call it follows:
//! the message is still handed out when its history row was not written, with a
//! [`HistoryWriteError`] beside it, so a caller never loses a received text. The id of the text
//! is added to the seen message ids in that same transaction (`sessions/owed_acks.rs`), so an
//! acknowledgement is owed only for a text whose row committed; a text whose row failed adds no
//! id, is acknowledged by nobody, and the sender's second copy is stored once there is room. An
//! id found present ends the write with no row. A sent text is written in the transaction of the
//! first copy of its send ([`Profile::write_sent_row`]): when the write fails, no copy of the
//! send exists and the send ends with the error. The history is bounded in charged bytes: a send
//! checks the room before it resolves, fetches or seals ([`Profile::check_history_room`]) and
//! again in that transaction; a received text that does not fit is handed out and not stored.
//! The error carries no text, account or index. The time of a row is the wall clock of the
//! profile in milliseconds and is for display only; a clock before 1970 reads 0 and never fails
//! the write.
//! The optional retention that deletes the oldest rows of a conversation is in `retention.rs`.

mod conversations;
mod retention;
mod rows;
mod settings;
mod usage;

use pigeon_core::history::settings::HistorySettings;
use pigeon_core::history::{
    charge::{Room, Scope},
    row_id::RowId,
};
use pigeon_core::send::fetched_lists::ConfirmedSender;
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_store::{
    database::Transaction,
    error::{HistoryError, StoreError},
    history::{self, Cursor, MessagePlace, Page, StoredMessage},
    message_requests,
};

pub(crate) use self::retention::{HistoryPrune, RetentionSchedule};
pub use self::usage::HistoryUsage;

use super::{
    Profile, SentRow, SpentListFetch,
    sessions::owed_acks::{IdState, ShownId},
    wall_clock::unix_millis,
};
use crate::{error::SdkError, identifiers::AccountId as SdkAccountId};

/// Why a message that was sent or received has no row in the local chat history. On a send,
/// nothing was sent or kept; on a receive, the text was handed out once and not stored. No
/// variant carries text, account, index or a size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HistoryWriteError {
    /// The rows of the conversation are not in the shape the store keeps them
    /// in: a stray row sits where the next message goes, so this one and the
    /// later ones are refused until the conversation is deleted (a row missing
    /// below the counter does not stop a write: the next message goes on at the
    /// counter). A counter that is not in the shape the store writes is
    /// cleared only by removing the profile; a total that is not is rebuilt
    /// by the next deletion of a conversation.
    #[error("the chat history of the conversation is damaged")]
    Damaged,
    /// The history could not be written now: the store failed. A later message
    /// may be written.
    #[error("the chat history could not be written")]
    Unavailable,
    /// The row would pass the size bound of this conversation; nothing is deleted to make room.
    /// Deleting the conversation makes room; so does the retention rule, but only when the
    /// conversation holds more rows than its count (a count above the rows a full conversation
    /// can hold never does).
    #[error("the chat history of the conversation is full")]
    ConversationFull,
    /// The row would pass the size bound of the whole history; nothing is deleted to make room.
    /// Deleting any conversation makes room.
    #[error("the chat history is full")]
    ProfileFull,
}

impl From<Scope> for HistoryWriteError {
    fn from(scope: Scope) -> Self {
        match scope {
            Scope::Conversation => Self::ConversationFull,
            Scope::Profile => Self::ProfileFull,
        }
    }
}

impl From<StoreError> for HistoryWriteError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::History(HistoryError::HistoryFull(scope)) => Self::from(scope),
            StoreError::History(
                HistoryError::HistoryDamaged
                | HistoryError::HistoryMalformed
                | HistoryError::HistoryCounterOverflow,
            ) => Self::Damaged,
            _ => Self::Unavailable,
        }
    }
}

/// What the write of a received text came to.
pub(in crate::profile) struct Recorded {
    /// Why the history row was not written, `None` when it was (or the text is a duplicate).
    pub(in crate::profile) history: Option<HistoryWriteError>,
    /// How the id of the text stands.
    pub(in crate::profile) id: IdState,
}

impl Profile {
    /// Writes the text of a message that `sender` sent, confirmed in this open,
    /// to the conversation with its account, and adds `id` to the seen message ids in the same
    /// transaction. An id found present writes no row: the text is a duplicate. A transaction
    /// that fails writes neither, and the id is not added: nothing is acknowledged for the text,
    /// so the sender's second copy is stored once there is room.
    pub(in crate::profile) fn record_received_text(
        &self,
        sender: &ConfirmedSender<SpentListFetch>,
        text: &[u8],
        id: Option<&ShownId<'_>>,
    ) -> Recorded {
        let time_ms = self.history_time_ms();
        let settings = self.history_settings();
        let named = id.zip(self.first_seen_now());
        #[cfg(test)]
        fault_hook::run_before_write();
        let stored = self.transact_with::<_, StoreError>(|transaction| {
            #[cfg(test)]
            fault_hook::fail_when_armed()?;
            if let Some((entry, first_seen)) = named
                && let Some(seen) = Self::add_shown_id_in(transaction, entry, first_seen)?
            {
                return Ok(Some(seen));
            }
            history::record_received(
                transaction,
                &settings,
                sender,
                time_ms,
                RowId::fresh(),
                text,
            )?;
            Ok(None)
        });
        match (stored, id) {
            (Ok(Some(seen)), _) => Recorded {
                history: None,
                id: IdState::Present(seen),
            },
            (Ok(None), None) => Recorded {
                history: None,
                id: IdState::Unnamed,
            },
            (Ok(None), Some(_)) => Recorded {
                history: None,
                id: if named.is_some() {
                    IdState::Recorded
                } else {
                    IdState::Unrecorded
                },
            },
            (Err(error), _) => Recorded {
                history: history_outcome(Err(error)),
                id: IdState::Unrecorded,
            },
        }
    }

    /// Writes the text of a message the user sent to `peer`, the account the
    /// send proved, in a transaction of its own. `None` when the row is stored.
    #[cfg(test)]
    pub(crate) fn record_sent_text(
        &self,
        peer: &AccountId,
        text: &[u8],
    ) -> Option<HistoryWriteError> {
        self.record_sent_text_to(peer, text, &history::SentRow::to_one_device())
    }

    /// Writes the text of a message sent to `peer` with the send `sent` describes, in a
    /// transaction of its own: a test builds a send that reaches more devices than it has
    /// copies of. `None` when the row is stored.
    #[cfg(test)]
    pub(crate) fn record_sent_text_to(
        &self,
        peer: &AccountId,
        text: &[u8],
        sent: &history::SentRow,
    ) -> Option<HistoryWriteError> {
        let time_ms = self.history_time_ms();
        let settings = self.history_settings();
        let stored = self.transact_with::<_, StoreError>(|transaction| {
            #[cfg(test)]
            fault_hook::fail_when_armed()?;
            history::record_sent(transaction, &settings, peer, time_ms, text, sent)
        });
        history_outcome(stored.map(drop))
    }

    /// Writes `text` as a message of the first device of the contact `account`, which counts as
    /// confirmed by a fetched list, under the message id `id`: `false` when that id was held
    /// already and no row was written. For a test with no sender to seal the message.
    #[cfg(test)]
    pub(crate) fn receive_text_for_a_test(
        &self,
        account: &AccountId,
        id: pigeon_core::outbox::MessageId,
        text: &[u8],
    ) -> bool {
        let contact = self.contact_crypto(account).unwrap().unwrap();
        self.note_lists_fetched_for_a_test(&contact);
        let device = pigeon_crypto::device::DeviceId::new(1).unwrap();
        let holder = contact.holder_of(device).unwrap();
        let sender = self.lists_fetched.confirm(&holder).unwrap();
        let network = crate::test_network::network(b"public");
        let named = ShownId::new(&holder, id, self.history_time_ms(), Some(&network));
        let recorded = self.record_received_text(&sender, text, Some(&named));
        assert_eq!(recorded.history, None);
        !matches!(recorded.id, IdState::Present(_))
    }

    /// Whether the texts of the message request of the account `claimed` (none when it has no
    /// request) and then a reply of `reply` bytes would fit the bounds of the history now, before
    /// anything is resolved, fetched or sealed. An acceptance with no text and no reply fits a full
    /// history. The transaction that moves the texts and the write of the first copy ask again, so
    /// what passes here can still be refused there.
    ///
    /// # Errors
    /// [`SdkError::HistoryWrite`] with [`HistoryWriteError::ConversationFull`] or
    /// [`HistoryWriteError::ProfileFull`] for texts that do not fit, and with
    /// [`HistoryWriteError::Damaged`] or [`HistoryWriteError::Unavailable`] for a store that
    /// cannot say; [`SdkError::Store`] with `RequestMalformed` for a request whose texts do not
    /// read back.
    pub(crate) fn check_history_room(
        &self,
        claimed: &[u8; ACCOUNT_ID_LEN],
        reply: Option<usize>,
    ) -> Result<(), SdkError> {
        let settings = self.history_settings();
        match message_requests::room(&self.database, &settings, claimed, reply) {
            Ok(Room::Fits) => Ok(()),
            Ok(Room::Full(scope)) => Err(HistoryWriteError::from(scope).into()),
            Err(error @ StoreError::MessageRequest(_)) => Err(error.into()),
            Err(error) => Err(HistoryWriteError::from(error).into()),
        }
    }

    /// One page of the conversation with `account`, newest first.
    ///
    /// # Errors
    /// The errors of [`history::page`].
    pub(crate) fn history_page(
        &self,
        account: &AccountId,
        cursor: Option<Cursor>,
        rows: usize,
    ) -> Result<Page, StoreError> {
        history::page(&self.database, account, cursor, rows)
    }

    /// Marks the conversation with `account` as read up to the message at `place`, in one
    /// transaction. It reads and writes the store alone: no copy, no acknowledgement and no
    /// request follows it.
    ///
    /// # Errors
    /// The errors of [`history::mark_read_in`]; nothing changes then.
    pub(crate) fn mark_history_read(
        &self,
        account: &AccountId,
        place: MessagePlace,
    ) -> Result<(), StoreError> {
        self.transact_with::<_, StoreError>(|transaction| {
            history::mark_read_in(transaction, account, place)
        })
    }

    /// Writes the text of a message the user sent to `account`, in the caller's transaction:
    /// the commit of the first copy of the send, under the id of the row and with the copies of
    /// `send` listed in its pointer. Returns the index of the row, which every copy of the send
    /// carries so a later seal can read the text back. An error rolls the whole transaction back:
    /// no copy exists without its row.
    ///
    /// # Errors
    /// The errors of [`history::record_sent`].
    pub(in crate::profile) fn write_sent_row(
        transaction: &Transaction<'_>,
        settings: &HistorySettings,
        account: &AccountId,
        time_ms: u64,
        text: &[u8],
        send: &history::SentRow,
    ) -> Result<u64, StoreError> {
        #[cfg(test)]
        fault_hook::fail_when_armed()?;
        history::record_sent(transaction, settings, account, time_ms, text, send)
    }

    /// The message the user sent to `account`, row `index`, for a new seal of its text: `None`
    /// when the row is gone or is not a sent message. The text is in a zeroizing buffer.
    ///
    /// # Errors
    /// The errors of [`history::sent_message`].
    pub(crate) fn sent_message(
        &self,
        account: &AccountId,
        index: u64,
    ) -> Result<Option<StoredMessage>, StoreError> {
        #[cfg(test)]
        fault_hook::run_on_sent_read(index);
        history::sent_message(&self.database, account, index)
    }

    /// Removes the whole conversation with `account` in one transaction, every copy of the outbox
    /// that carries one of its texts and every unsent text of the account. The conversation of an
    /// account that is no contact, or has no row, is already empty: the call succeeds, and the
    /// unsent texts of the account go all the same. Nothing else is touched: the contact, its trust
    /// state and the other conversations stay, and so does the retention setting.
    ///
    /// # Errors
    /// [`SdkError::Store`] for the errors of [`history::delete_conversation`]; nothing is
    /// removed then.
    pub fn delete_history(&self, account: &SdkAccountId) -> Result<(), SdkError> {
        Ok(self.delete_history_crypto(account.as_crypto())?)
    }

    /// [`Profile::delete_history`] for the account type of the crypto layer, with the store
    /// error as it is.
    ///
    /// # Errors
    /// The errors of [`history::delete_conversation`]; nothing is removed then.
    pub(crate) fn delete_history_crypto(&self, account: &AccountId) -> Result<(), StoreError> {
        let settings = self.outbox_settings();
        let now = self.stamp_seconds();
        self.transact_with::<_, StoreError>(|transaction| {
            history::delete_conversation(transaction, account, &settings, now)
        })
    }

    /// The row a send of a text is stamped with: the wall clock read once, in milliseconds.
    pub(crate) fn sent_row_now(&self) -> std::sync::Arc<SentRow> {
        SentRow::at(self.history_time_ms())
    }

    /// The row a send of the unsent text `id` is stamped with: the id of the text and the time of
    /// the send, read as for [`Profile::sent_row_now`].
    pub(crate) fn sent_row_of_unsent(&self, id: RowId) -> std::sync::Arc<SentRow> {
        SentRow::of_unsent(id, self.history_time_ms())
    }

    /// The display time of a row: the wall clock in milliseconds since 1970, 0
    /// for a clock before 1970 (the time is never a reason to lose a message).
    fn history_time_ms(&self) -> u64 {
        unix_millis(self.wall_clock.as_ref()).unwrap_or(0)
    }
}

/// What a finished write means for the caller: the typed error, logged without
/// any content.
fn history_outcome(stored: Result<(), StoreError>) -> Option<HistoryWriteError> {
    let error = HistoryWriteError::from(stored.err()?);
    tracing::warn!(%error, "a message has no row in the chat history");
    Some(error)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) mod fault_hook {
    //! The test hooks of a history write and of the read of a sent row: a test arms the failure
    //! the next writes of its thread meet inside their transaction, or sees which rows are read.

    use super::StoreError;
    use crate::hook_slot::{self, Armed, HookSlot};

    type Fault = Box<dyn FnMut() -> Result<(), StoreError>>;
    type RowSeen = Box<dyn FnMut(u64)>;

    thread_local! {
        static BEFORE_ROW: HookSlot<Fault> = const { hook_slot::empty() };
        static BEFORE_WRITE: HookSlot<hook_slot::Hook> = const { hook_slot::empty() };
        static ON_SENT_READ: HookSlot<RowSeen> = const { hook_slot::empty() };
    }

    /// Calls `seen` with the index of each row this test thread reads as a sent message, until
    /// the guard drops.
    pub(crate) fn on_sent_read(seen: impl FnMut(u64) + 'static) -> Armed<RowSeen> {
        hook_slot::arm(&ON_SENT_READ, Box::new(seen))
    }

    /// Runs the hook armed by [`on_sent_read`], on every read.
    pub(super) fn run_on_sent_read(index: u64) {
        hook_slot::run(&ON_SENT_READ, |seen| seen(index));
    }

    /// Makes the next write of a received text of this test thread run `hook` just before its
    /// transaction begins, the gap in which another copy of the same message could be opened.
    pub(crate) fn before_write(hook: impl FnMut() + 'static) -> Armed<hook_slot::Hook> {
        hook_slot::arm(&BEFORE_WRITE, Box::new(hook))
    }

    /// Runs the hook armed by [`before_write`], once.
    pub(super) fn run_before_write() {
        hook_slot::run_once(&BEFORE_WRITE, |mut hook| hook());
    }

    /// Makes every history write of this test thread, and every write of a text of a message
    /// request (after its row and its id), meet `fault` inside its transaction until the guard
    /// drops; an error it returns rolls the write back.
    pub(crate) fn set(fault: impl FnMut() -> Result<(), StoreError> + 'static) -> Armed<Fault> {
        hook_slot::arm(&BEFORE_ROW, Box::new(fault))
    }

    /// The failure the armed hook returns, if one is armed.
    pub(in crate::profile) fn fail_when_armed() -> Result<(), StoreError> {
        hook_slot::run(&BEFORE_ROW, |fault| fault()).unwrap_or(Ok(()))
    }
}
