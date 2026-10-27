// SPDX-License-Identifier: AGPL-3.0-only
//! The `DeviceList` store (ADR 0014 sections 2.4, 2.5, 2.9 and 2.10, card
//! PS-309): which lists a node takes, what it learns from the ones it refuses,
//! and the state it keeps.
//!
//! **The node's view of an account's devices is the join, not the latest
//! list.** The store keeps, per account, the bytes of the highest accepted
//! list (served unchanged), the signing-domain format of that list (the
//! ratchet of ADR 0012 AG6) and the [`DeviceListJoin`](pigeon_crypto::identity_records::device_join::DeviceListJoin) of every list it
//! accepted, with the tombstones it learned from stale lists and from lists
//! refused as `CONFLICT`. The floor of ADR 0014 section 2.9 is the join's
//! version. The decision is made outside the locks, on the row as read; the
//! row is read again and rewritten in one `BEGIN IMMEDIATE` transaction
//! ([`SqliteDeviceListStore`]), and decided again if it changed, so two writers
//! cannot both apply a tombstone and cannot slip an equal or lower version in
//! between (section 2.5 step 6).
//!
//! The order of checks, cheap before expensive (steps 2 to 4 are decided on the
//! row as read, and decided again on the row the transaction of step 5 re-reads
//! if another write changed it):
//!
//! 1. size, canonical decode, structure ([`SqliteDeviceListStore::publish`]),
//!    then the account's keys from the stored `IdentityDoc`
//!    ([`AccountKeyLookup`]; [`PublishOutcome::UnknownAccount`] when absent);
//! 2. the format ratchet ([`PublishOutcome::FormatRefused`]);
//! 3. a byte-identical retry of the stored list is answered as applied;
//! 4. above the floor: `DeviceListJoin::accept`; at or below it:
//!    `DeviceListJoin::learn_from_stale`, which verifies no signature when
//!    the list brings no new tombstone;
//! 5. the same transaction stores the row, and runs the purge of every key that stopped being
//!    the active holder of its id ([`DevicePurge`]).
//!
//! A join that cannot be read back is an error and every write of that account
//! is refused ([`RecordStoreError::CorruptJoin`](crate::records::RecordStoreError::CorruptJoin)); it is never rebuilt from the
//! latest list.

mod decision;
mod format;
mod ports;
mod publication;
mod sqlite;
mod stand_in;

#[cfg(test)]
mod conflict_tests;
#[cfg(test)]
mod corruption_tests;
#[cfg(test)]
mod floor_tests;
#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod stale_tests;
#[cfg(test)]
mod test_support;

pub use format::RecordFormat;
pub use ports::{AccountKeyLookup, DeviceListStore, DevicePurge, PublishOutcome, PurgeScope};
pub use sqlite::SqliteDeviceListStore;
pub(in crate::records) use sqlite::{active_device_in, create_table, delete_row};
pub(in crate::records) use stand_in::StandInListRecord;
