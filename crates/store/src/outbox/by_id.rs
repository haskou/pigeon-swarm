// SPDX-License-Identifier: AGPL-3.0-only
//! The state of one copy read by its message id alone.
//!
//! A queued row and a finished record both name the session address of the
//! device key that held the id when the copy was sealed. A revocation or a
//! rotation changes that holder, so a reader that must compute the address from
//! the holder of today finds nothing. The id is 16 random bytes that the seal
//! draws once per copy, so it names the copy by itself: this read scans the
//! names of both families and never computes an address.

use pigeon_core::outbox::{MessageId, state::DeliveryState};

use super::ending::read_terminal_value;
use super::names::{QUEUED_PREFIX, TERMINAL_PREFIX, queued_identity, terminal_identity};
use crate::database::{Database, RawRecords};
use crate::error::StoreError;

/// Where copy `id` is in its life: queued while a canonical queued row has its
/// id, else the state of the canonical finished record that has it, else
/// `None` (never queued, or the finished record was pruned). It is public data
/// only: no key, address or blob leaves this function.
///
/// # Errors
/// [`OutboxError::RecordMalformed`](crate::error::OutboxError::RecordMalformed)
/// for a finished record of that id that is not canonical;
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn state_of_copy(
    database: &Database,
    id: &MessageId,
) -> Result<Option<DeliveryState>, StoreError> {
    let queued = RawRecords::names_with_prefix(database, QUEUED_PREFIX)?
        .iter()
        .any(|name| queued_identity(name).is_some_and(|identity| identity.id == *id));
    if queued {
        return Ok(Some(DeliveryState::Queued));
    }
    for name in RawRecords::names_with_prefix(database, TERMINAL_PREFIX)? {
        if terminal_identity(&name).as_ref() == Some(id) {
            return Ok(read_terminal_value(database, &name, id)?.map(|record| record.state()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
