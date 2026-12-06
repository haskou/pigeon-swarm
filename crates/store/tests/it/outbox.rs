// SPDX-License-Identifier: AGPL-3.0-only
//! The outbox of sealed copies through the public API of the store, on a real
//! `SQLCipher` profile: the queue and its head of line, the caps and their
//! rollback, the forward-only states, the range drops of a revocation and of a
//! seal, the age limit of an account's copies, the pruning of finished records, the state
//! of a copy by its id and the reserved names.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod caps;
mod drops;
mod expiry;
mod forward_only;
mod pruning;
mod queue;
mod reserved_names;
mod state_of_copy;
mod support;
