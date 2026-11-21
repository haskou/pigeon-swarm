// SPDX-License-Identifier: AGPL-3.0-only
//! The record stores of the directory protocol (ADR 0014, card PS-309): what a
//! node keeps of the public identity records and how it decides which write to
//! take.
//!
//! This holds the `DeviceList` store ([`device_list`], PS-309), the
//! `IdentityDoc` store ([`identity_doc`], PS-352) and the `Profile` store
//! ([`profile`], PS-352). The device bundle and one-time prekey store
//! ([`bundle`] and [`prekeys`], PS-351) joins them; all share one database file
//! and, through [`device_list::DevicePurge`] ([`bundle::BundlePurge`]), the
//! transaction in which a revoked key's bundle and pool are removed. The
//! `IdentityDoc` store is the [`device_list::AccountKeyLookup`] of the others,
//! and removing an account goes through it, in one transaction for every record
//! of the account.
//!
//! **Opening and writing (PS-370).** Every store opens the file through one
//! helper (`database`), which creates every table and guard trigger in one
//! fixed order and gives each store a write connection and a read connection.
//! The stores that keep a floor decide on a received record outside the locks
//! and store it in one transaction that re-checks what was asked before the
//! lock (`write_path`): the keys of the account, and for bundles and batches the
//! active holder of the device id. So a signature check never holds a store's
//! mutex or the database write lock, and an account that is removed (or created
//! again) between the lookup and the lock cannot get a record stored under keys
//! that are no longer its own.

pub mod bundle;
mod connection_lock;
mod database;
mod delete_guard;
mod device_floors;
pub mod device_list;
mod error;
#[cfg(test)]
mod fixtures;
pub mod identity_doc;
pub mod prekeys;
mod probe;
pub mod profile;
mod refusal;
pub mod verification_gate;
mod versioned;
mod write_path;

#[cfg(test)]
mod bundle_race_tests;
#[cfg(test)]
mod database_tests;
#[cfg(test)]
mod debug_tests;
#[cfg(test)]
mod delete_guard_tests;
#[cfg(test)]
mod delete_lock_tests;
#[cfg(test)]
pub(crate) mod gate_tests;
#[cfg(test)]
mod opening_tests;
#[cfg(test)]
mod overtaken_tests;
#[cfg(test)]
mod race_tests;
#[cfg(test)]
mod starvation_tests;
#[cfg(test)]
mod unknown_account_tests;

pub use error::RecordStoreError;
pub use refusal::Refusal;
pub use versioned::RecordPublishOutcome;
