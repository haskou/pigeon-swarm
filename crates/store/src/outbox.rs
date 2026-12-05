// SPDX-License-Identifier: AGPL-3.0-only
//! The durable outbox of sealed copies (ADR 0021 section 2.6.2):
//! each copy a seal produced is stored with its session row, so a crash
//! between the commit and the node loses nothing, and a copy no node accepted
//! is sent again after a restart. Delivery is at least once.
//!
//! Two record families under the reserved prefix `outbox.`, so a count never
//! reads a value: a queued copy
//! `outbox.q.v1.<session address>.<sequence>.<message id>` with its blob
//! (`copy`) and a finished record `outbox.t.v1.…` with no blob (`terminal`);
//! the names are in `names`, the queued names of one address in
//! `address_rows`. A copy leaves the queue once,
//! as one terminal state, by the table of `pigeon_core::outbox::state`, which
//! this module enforces; nothing writes a queued row from a finished one.
//! `queue` holds the caps and the reads of the drain, `ending` the finish,
//! the range drops of a revocation or a seal and the pruning, `by_id` the state
//! of a copy read by its message id alone. The generic
//! writers of the database refuse the prefix; only this module writes it.

use crate::error::{OutboxError, StoreError};

mod address_rows;
mod by_id;
mod copy;
mod ending;
mod names;
mod queue;
mod room;
mod terminal;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

pub use by_id::state_of_copy;
pub use copy::{QueuedCopy, Route};
pub use ending::{
    delivery_state, drop_address_in, drop_key_in, drop_queued_for_account, expire_account_in,
    finish_in, prune_terminal_in, terminal_record,
};
pub use queue::{
    HeadOfLine, QueuedAccounts, check_room, enqueue_in, head_of_line, queued_accounts,
};
pub use terminal::TerminalRecord;

/// Refuses a record name in the namespace of the outbox.
///
/// A generic writer that could store `outbox.q.v1.…` could queue chosen bytes
/// for a contact's device. The public writers of `Database` and `Transaction`
/// call this first; the crate-private `RawRecords` does not, and only this
/// module writes these names. The comparison is byte-exact.
///
/// # Errors
///
/// [`OutboxError::ReservedRecordName`].
pub(crate) fn refuse_reserved_name(name: &str) -> Result<(), StoreError> {
    if name.starts_with(names::RESERVED_PREFIX) {
        Err(OutboxError::ReservedRecordName.into())
    } else {
        Ok(())
    }
}
