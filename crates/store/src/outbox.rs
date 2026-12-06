// SPDX-License-Identifier: AGPL-3.0-only
//! The durable outbox of sealed copies (ADR 0021 section 2.6.2):
//! each copy a seal produced is stored with its session row, so a crash
//! between the commit and the node loses nothing, and a copy no node accepted
//! is sent again after a restart. Delivery is at least once.
//!
//! Three record families under the reserved prefix `outbox.`, so a count never
//! reads a value: a queued copy
//! `outbox.q.v1.<session address>.<sequence>.<message id>` with its blob
//! (`copy`), a message copy a node took that awaits its acknowledgement
//! `outbox.s.v1.<session address>.<message id>` (`awaiting`) and a finished
//! record `outbox.t.v1.…` (`terminal`), the last two with no blob; the names
//! are in `names`, the queued names of one address in `address_rows`. A copy
//! moves by the table of `pigeon_core::outbox::state`, which this module
//! enforces; nothing writes a queued row from another one. `queue` holds the
//! caps and the reads of the drain, `ending` the moves, the acknowledgement,
//! the range drops of a revocation or a seal and the pruning, `contact_gone` the
//! end of every copy of a deleted contact, `by_id` the
//! state of a copy read by its message id alone. The generic writers of the
//! database refuse the prefix; only this module writes it.

mod address_rows;
mod awaiting;
mod by_id;
mod contact_gone;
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

pub use awaiting::AwaitingRecord;
pub use by_id::state_of_copy;
pub use contact_gone::drop_for_deleted_contact_in;
pub use copy::{QueuedCopy, Route};
pub use ending::{
    acknowledge_in, awaiting_record, delivery_state, drop_address_in, drop_key_in,
    drop_queued_for_account, expire_account_in, finish_in, prune_terminal_in, terminal_record,
};
pub use queue::{
    HeadOfLine, QueuedAccounts, check_room, enqueue_acknowledgement_in, enqueue_in, head_of_line,
    queued_accounts,
};
pub use terminal::TerminalRecord;

pub(crate) use names::RESERVED_PREFIX;
