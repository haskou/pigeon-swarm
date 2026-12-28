// SPDX-License-Identifier: AGPL-3.0-only
//! The records of the message requests (ADR 0014 section 2.6.2, ADR 0021 section 2.7): a
//! contact written by a first message of an account with no correspondent record. The family is
//! reserved (`RESERVED_PREFIX`): the generic writers and deleters refuse it. Layout and canonical
//! form: `codec.rs` and `names.rs`.
//!
//! An account holds a correspondent record or a head, never both: adding a correspondent removes
//! its head (`correspondents.rs`), refuses while a text of the request is left, and keeps its list
//! of seen base keys, which belongs to the account and not to the request (`seen_base_keys.rs`).
//! The absence rule: a contact with neither a correspondent record nor a head is not counted and
//! gets its head at its next first-message commit, with that commit's clock; no migration. The
//! count of requests is the number of head names, one name range, at most the cap of
//! `pigeon_core::message_requests`.
//!
//! The rules that decide (the room, the victim, the limits) are `pigeon_core::message_requests`;
//! the removal of an evicted request is `evict.rs`, which takes the token of that module. The
//! seen base keys of a request go only with an eviction, the rows its list names; a delete of the
//! contact removes the list and keeps them (`contact_removal.rs`). The setting that refuses the
//! first messages of strangers is a record of the family too, and no head: `setting.rs`. The texts
//! of a request are in `texts.rs`, and their move into the chat history when the user accepts the
//! request in `accept.rs`.

mod accept;
mod codec;
mod evict;
mod listing;
mod names;
mod remove;
mod setting;
mod texts;

use pigeon_core::message_requests::{AccountBytes, HeadRead};

pub use self::accept::{move_texts_in, room};
pub use self::codec::{HEAD_LEN, RequestHead};
pub use self::evict::evict_in;
pub use self::listing::{
    REQUEST_PAGE_ROWS, RequestName, RequestPage, RequestRow, open_accounts_in, page_in,
};
pub use self::remove::{DeleteAllError, DeletedRequests, delete_in, delete_named_in};
#[cfg(any(test, feature = "test-support"))]
pub use self::setting::plant_stranger_setting_for_a_test;
pub use self::setting::{
    receive_refuses_strangers, receive_refuses_strangers_in, refuses_strangers,
    set_refuses_strangers_in,
};
pub use self::texts::{ArrivedText, RequestText, RequestTexts, keep_text_in, texts};
pub(crate) use self::texts::{has_texts_in, remove_texts_in};
use crate::database::{RawRecords, Transaction};
use crate::error::{MessageRequestError, StoreError};

/// The namespace of the family, closed to the generic writers and deleters: a head planted from
/// outside could evict an account or hold a slot of the cap. Only this module writes and removes
/// these names, through `RawRecords`. The comparison is byte-exact.
pub(crate) const RESERVED_PREFIX: &str = "message-request.";

/// The head of the request of `account`, `None` when it has none.
///
/// # Errors
///
/// [`MessageRequestError::RequestMalformed`] for a head that is not canonical;
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn head_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<Option<RequestHead>, StoreError> {
    transaction
        .get(&names::head(account))?
        .map(|stored| RequestHead::decode(&stored))
        .transpose()
}

/// Whether `account` has a request, asked by the name of its head, which is not read: a request
/// with a damaged head is one too.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn has_head_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<bool, StoreError> {
    let name = names::head(account);
    Ok(transaction.names_with_prefix(&name)?.contains(&name))
}

/// Writes the head of the request of `account`: first seen at `first_seen` (unix seconds, the
/// clock of the commit that wrote it, never updated) and with the flag `tombstone_removed`.
///
/// # Errors
///
/// [`MessageRequestError::RequestChanged`] when the account has a head already (nothing is
/// written over it); [`StoreError::BackendFault`].
pub fn write_head_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    head: &RequestHead,
) -> Result<(), StoreError> {
    if RawRecords::put_if_absent(transaction, &names::head(account), &head.encode())? {
        Ok(())
    } else {
        Err(StoreError::MessageRequest(
            MessageRequestError::RequestChanged,
        ))
    }
}

/// How many requests the profile holds: the number of head names, one range of the names.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub fn count_in(transaction: &Transaction<'_>) -> Result<usize, StoreError> {
    Ok(transaction.names_with_prefix(names::HEAD_PREFIX)?.len())
}

/// The heads that read back, for the choice of a victim: a name that is not the one computed from
/// an account, or a head that is not canonical, is left out (and still counted by [`count_in`]).
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn heads_in(transaction: &Transaction<'_>) -> Result<Vec<HeadRead>, StoreError> {
    let mut heads = Vec::new();
    for name in transaction.names_with_prefix(names::HEAD_PREFIX)? {
        let Some(account) = names::parse_head(&name) else {
            continue;
        };
        let Some(stored) = transaction.get(&name)? else {
            continue;
        };
        if let Ok(head) = RequestHead::decode(&stored) {
            heads.push(HeadRead::new(account, head.first_seen(), stored.to_vec()));
        }
    }
    Ok(heads)
}

/// Removes the head of `account` by name, without reading it: a damaged head goes too. The list
/// of seen base keys and the rows it names are not touched here.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub(crate) fn remove_head_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<(), StoreError> {
    RawRecords::delete(transaction, &names::head(account))?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
