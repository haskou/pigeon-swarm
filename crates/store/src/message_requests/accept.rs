// SPDX-License-Identifier: AGPL-3.0-only
//! The texts of a message request when its account is accepted (ADR 0021 section 2.7): they go into
//! the chat history, oldest first, each with the time it was opened at, in the transaction that
//! writes the correspondent record. [`room`] is the same question about the bounds of the history,
//! asked without a write before any node is.
//!
//! This is the one writer of the history besides the messages of the user and of a confirmed
//! sender (`history.rs`): it takes the account of the request and only the texts the caller's
//! rule names, the ones of a device that a list served for the acceptance still holds.

use pigeon_core::history::charge::{Room, Usage, sent_row_bytes};
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::message_requests::AccountBytes;
use pigeon_crypto::account::AccountId;

use super::texts::{RequestText, remove_texts_in, texts_in};
use crate::database::{Database, Transaction};
use crate::error::StoreError;
use crate::history;

/// Moves the texts of the request of `account` that `moves` accepts into its conversation, in their
/// order, and removes every text of the request, inside `transaction`. Returns how many were
/// removed without a move. An account with no text changes nothing.
///
/// # Errors
///
/// [`crate::error::MessageRequestError::RequestMalformed`] for a text that does not read back;
/// [`crate::error::HistoryError::HistoryFull`] when the history has no room for one of them, and
/// the other errors of a history write; the error of `moves`; [`StoreError::BackendFault`] and the
/// authentication errors of a row. The caller returns the error, which rolls the transaction back.
pub fn move_texts_in(
    transaction: &Transaction<'_>,
    settings: &HistorySettings,
    account: &AccountId,
    moves: impl Fn(&RequestText) -> Result<bool, StoreError>,
) -> Result<usize, StoreError> {
    let mut dropped = 0;
    for text in texts_in(transaction, account.as_bytes())? {
        if moves(&text)? {
            history::append_request_text_in(transaction, settings, account, &text)?;
        } else {
            dropped += 1;
        }
    }
    remove_texts_in(transaction, account.as_bytes())?;
    Ok(dropped)
}

/// Whether the texts of the request of `account` (the bytes a contact card claims, which the
/// acceptance proves before it writes) and then a reply of `reply` bytes to one device would fit
/// the conversation and the profile now, read-only. An account with no request is asked about the
/// reply alone, and one with neither fits whatever the history holds.
///
/// # Errors
///
/// [`crate::error::MessageRequestError::RequestMalformed`] for a text that does not read back;
/// [`crate::error::HistoryError::HistoryMalformed`] for a counter or total the writer would not
/// write; [`StoreError::BackendFault`] and the authentication errors of a row read.
pub fn room(
    database: &Database,
    settings: &HistorySettings,
    account: &AccountBytes,
    reply: Option<usize>,
) -> Result<Room, StoreError> {
    let texts = texts_in(database, account)?;
    if texts.is_empty() && reply.is_none() {
        return Ok(Room::Fits);
    }
    let rows = texts.len() + usize::from(reply.is_some());
    let bytes = texts
        .iter()
        .map(|text| history::value_len(text.text().len()))
        .chain(reply.map(|text_len| sent_row_bytes(history::value_len(text_len), 1)))
        .fold(0, u64::saturating_add);
    let added = Usage::new(rows as u64, bytes);
    history::room(database, settings, account, added)
}
