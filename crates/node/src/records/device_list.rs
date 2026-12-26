// SPDX-License-Identifier: AGPL-3.0-only
//! The `DeviceList` store (ADR 0014 sections 2.4, 2.5, 2.9 and 2.10): which
//! lists a node takes, what it learns from the ones it refuses, and the state
//! it keeps.
//!
//! **The node's view of an account's devices is the join, not the latest
//! list.** Per account the store keeps the bytes of the highest accepted list
//! (served unchanged), its signing-domain format and the `DeviceListJoin` of
//! `pigeon-crypto` with the tombstones learned from stale and `CONFLICT` lists.
//! The decision is made outside the locks and again inside one `BEGIN
//! IMMEDIATE` transaction ([`SqliteDeviceListStore`]), which also purges the
//! keys that stopped being active ([`DevicePurge`]). The checks, cheap before
//! expensive: size and structure, the account's keys ([`AccountKeyLookup`]),
//! the format ratchet, a byte-identical retry, then `DeviceListJoin::accept`
//! above the floor or `learn_from_stale` at or below it. A join that cannot be
//! read back refuses every write of that account.

mod decision;
mod ports;
mod publication;
mod sqlite;
mod stand_in;

#[cfg(test)]
pub(in crate::records) mod checkpoint_lists;
#[cfg(test)]
mod compaction_tests;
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

pub(in crate::records) use decision::{Header as ListHeader, StoredList, peek as peek_list};
pub use ports::{AccountKeyLookup, DeviceListStore, DevicePurge, PublishOutcome, PurgeScope};
pub(in crate::records) use publication::{DeviceListPublication, Pending as PendingList};
pub use sqlite::SqliteDeviceListStore;
pub(in crate::records) use sqlite::{
    active_device_in, active_devices_in, create_table, delete_row, read_row,
};
pub(in crate::records) use stand_in::StandInListRecord;
