// SPDX-License-Identifier: AGPL-3.0-only
//! The durable outbox of sealed copies (ADR 0021 section 2.6.2):
//! each copy a seal produced is stored with its session row, so a crash
//! between the commit and the node loses nothing, and a copy no node accepted
//! is sent again after a restart. Delivery is at least once.
//!
//! Five record families under the reserved prefix `outbox.`, so a count never
//! reads a value. Four hold what a send left: a queued copy
//! `outbox.q.v1.<session address>.<sequence>.<kind>.<message id>` with its blob
//! (`copy`), a text that cannot be sealed yet
//! `outbox.p.v1.<session address>.<sequence>.<message id>` with no blob and no text
//! (`pending`, written and read by `keep`), a message copy a node took that awaits its
//! acknowledgement
//! `outbox.s.v1.<session address>.<message id>` (`awaiting`, read for the
//! re-seal pass and made due early by `awaiting_rows`, and read for the history
//! retention by `history_hold`) and a finished record `outbox.t.v1.…`
//! (`terminal`), the last two with no blob. The fifth is no copy: a text the person sent that no
//! send took yet, `outbox.u.v1.<account>.<sequence>.<row id>` (`unsent`), which has no state and
//! no age limit. The names are in `names`, the
//! queued and pending names of one address in `address_rows`. A copy moves by the table of
//! `pigeon_core::outbox::state`, which this module enforces; nothing writes a
//! queued row from another one but `continuation`, which seals an awaiting copy
//! again once and puts a copy on its next route, and `enqueue_in` with its kept
//! admission, which seals a pending text. `account_left` reads what an account still holds, for
//! the report of a send; `queue` holds the caps and the
//! reads of the drain, `held` what the store holds for a copy, `ending` the
//! moves and the acknowledgement, `state_key` the session state a text copy was
//! sealed on, `drops` the range drops of a revocation, a seal, a deleted history and the age limit, `contact_gone` the end of every
//! copy of a deleted contact, `pruning` the finished records, `by_id` the state
//! of a copy read by its message id alone. The generic writers of the database
//! refuse the prefix; only this module writes it.

mod account_left;
mod address_rows;
mod awaiting;
mod awaiting_rows;
mod by_id;
mod contact_gone;
mod continuation;
mod copy;
mod drops;
mod ending;
mod held;
mod history_hold;
mod keep;
mod names;
mod pending;
mod pruning;
mod queue;
#[cfg(test)]
mod read_cost_tests;
mod room;
mod state_key;
mod terminal;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
mod unsent;

pub use account_left::{AccountLeft, AddressCopies, AwaitingCopyRow, left_of_account};
pub use awaiting::AwaitingRecord;
pub use awaiting_rows::{AwaitingOfAddress, awaiting_of_address, holds_due_awaiting, make_due_in};
pub(crate) use by_id::copy_states;
pub use by_id::{state_of_copy, states_of_copies};
pub use contact_gone::drop_for_deleted_contact_in;
pub use continuation::{reroute_in, reseal_in};
pub use copy::{QueuedCopy, Route};
pub use drops::{
    ExpiredCopies, drop_address_in, drop_every_copy_in, drop_history_gone_in, drop_keys_in,
    drop_outside_in, drop_queued_for_account, expire_account_in,
};
pub use ending::{acknowledge_in, finish_in};
pub use held::{awaiting_record, delivery_state, terminal_record};
pub use history_hold::PruneRun;
pub use keep::{PendingOfAddress, keep_pending_in, pending_of_address};
pub use pending::PendingCopy;
pub use pruning::prune_terminal_in;
pub use queue::{
    HeadOfLine, QueuedAccounts, ToSendKinds, accounts_to_send, check_room, check_room_but,
    enqueue_in, head_of_line, queued_accounts,
};
pub use state_key::{SealedBlob, StateBaseKey};
pub use terminal::TerminalRecord;
pub use unsent::{
    NewUnsentText, UnsentAccounts, UnsentOfAccount, UnsentText, accounts_with_unsent,
    delete_unsent_in, end_unsent_in, store_unsent_in, unsent_of_account, unsent_of_claim,
};

pub(crate) use drops::end_copies_of_network_in;
pub(crate) use history_hold::history_hold_in;
pub(crate) use names::RESERVED_PREFIX;
pub(crate) use unsent::delete_unsent_of_network_in;
