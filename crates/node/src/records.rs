// SPDX-License-Identifier: AGPL-3.0-only
//! The record stores of the directory protocol (ADR 0014): what a node keeps of the
//! public identity records and how it decides which write to take. It holds the
//! `DeviceList`, `IdentityDoc`, `Profile` and bundle and prekey stores ([`device_list`],
//! [`identity_doc`], [`profile`], [`bundle`], [`prekeys`]); all share one database
//! file and, through [`device_list::DevicePurge`] ([`bundle::BundlePurge`]), the
//! transaction that removes a revoked key's bundle and pool. The `IdentityDoc` store
//! is the [`device_list::AccountKeyLookup`] of the others. The `DeviceList`, `IdentityDoc`
//! and `Profile` stores keep each record's signing-domain format under one ratchet
//! ([`RecordFormat`]).
//!
//! **Opening and writing.** Every store opens the file through one helper
//! (`database`), which creates every table and guard trigger in one fixed order.
//! The stores that keep a floor decide outside the locks and store in one transaction
//! that re-checks what was asked before the lock (`write_path`), so a signature check
//! never holds a mutex or the write lock, and an account removed or created again
//! meanwhile cannot get a record stored under keys that are no longer its own.

pub mod bundle;
mod connection_lock;
mod database;
mod delete_guard;
mod device_floors;
pub mod device_list;
mod error;
#[cfg(test)]
mod fixtures;
mod format;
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
pub use format::RecordFormat;
pub use refusal::Refusal;
pub use versioned::RecordPublishOutcome;
