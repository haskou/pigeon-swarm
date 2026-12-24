// SPDX-License-Identifier: AGPL-3.0-only
//! The outbox of sealed copies through the public API of the store, on a real
//! `SQLCipher` profile: the queue and its head of line, the copies awaiting
//! their acknowledgement, the caps and their
//! rollback, the share of the total cap an acknowledgement copy may take, the forward-only states, the range drops of a revocation and of a
//! seal, the age limit of an account's copies, the pruning of finished records, the state
//! of a copy by its id, the reserved names and the unsent texts, which are no copies.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod acknowledgement_share;
mod awaiting;
mod awaiting_drops;
mod call_cost;
mod caps;
mod drops;
mod expiry;
mod forward_only;
mod history_gone;
mod pending;
mod pruning;
mod queue;
mod reseal;
mod reserved_names;
mod state_of_copy;
pub(crate) mod support;
mod to_send_kinds;
mod unsent;
