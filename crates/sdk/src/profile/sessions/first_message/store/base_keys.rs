// SPDX-License-Identifier: AGPL-3.0-only
//! The per-account list of seen base keys in the transaction of step 6 (ADR 0014 section
//! 2.6.2): every fresh state of a contact's or a sibling's first message is listed under its
//! sender account by the room rule of `pigeon_core::base_key_list`, read, decided and written in
//! that transaction, and a fresh state of an account at its cap is refused for good. A message
//! that continued a held state stores nothing here.

use pigeon_core::base_key_list::{AccountBaseKeyCap, base_key_room};
use pigeon_crypto::{account::AccountId, session::seen_base_key::SeenBaseKey};
use pigeon_store::{
    database::Transaction,
    seen_base_keys::{self, BaseKeyEntry},
};

use super::requests::StepError;

/// The cap of the base-key lists of the profile: the full cap, or the lower one a test sets
/// (never a higher one), to reach the cap with a few first messages.
#[cfg(test)]
pub(in super::super) fn base_key_cap() -> AccountBaseKeyCap {
    super::super::tests::base_key_cap_override().unwrap_or(AccountBaseKeyCap::FULL)
}

/// The cap of the base-key lists of the profile: the full cap.
#[cfg(not(test))]
pub(in super::super) const fn base_key_cap() -> AccountBaseKeyCap {
    AccountBaseKeyCap::FULL
}

/// Lists the base key of the fresh state of a message under `account` and stores its row, in the
/// transaction of step 6: the list and the owner state of the account are read here, the room is
/// decided by core and applied by the store. `SeenBaseKeyStored`: the key is stored already,
/// another handle accepted the message; the transaction rolls back.
///
/// # Errors
///
/// [`ReceiveError::BaseKeysFull`](super::super::ReceiveError::BaseKeysFull) when the account
/// lists as many live base keys as its cap, and the errors of the store.
pub(in super::super) fn list_fresh_state_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    fresh_state: Option<&SeenBaseKey>,
) -> Result<(), StepError> {
    let Some(key) = fresh_state else {
        return Ok(());
    };
    let cap = base_key_cap();
    let read = seen_base_keys::read_list_in(transaction, account.as_bytes(), cap)?;
    let room = base_key_room(cap, read)?;
    seen_base_keys::insert_listed_in(transaction, room, &BaseKeyEntry::of(key))?;
    Ok(())
}
