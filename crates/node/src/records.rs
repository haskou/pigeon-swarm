// SPDX-License-Identifier: AGPL-3.0-only
//! The record stores of the directory protocol (ADR 0014). The `DeviceList`,
//! `IdentityDoc`, `Profile`, bundle and prekey stores ([`device_list`],
//! [`identity_doc`], [`profile`], [`bundle`], [`prekeys`]) share one database
//! file and the transaction that removes a revoked key's bundle and pool
//! ([`device_list::DevicePurge`], [`bundle::BundlePurge`]). The first three
//! keep each record's signing-domain format under one ratchet
//! ([`RecordFormat`]). The handle store ([`handle_entry`], ADR 0030) holds the
//! username records of every account under two index kinds in the same file;
//! it keeps no floor of an `IdentityDoc`, and its accounts count as identities.
//!
//! **Opening and writing.** Every store opens the file through one helper
//! (`database`), which creates every table and guard trigger in one fixed
//! order. The stores that keep a floor decide outside the locks and store in
//! one transaction that re-checks what was asked before the lock
//! (`write_path`), so a signature check never holds a mutex or the write lock,
//! and an account removed or created again meanwhile cannot get a record stored
//! under keys that are no longer its own.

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
pub mod handle_entry;
pub mod identity_doc;
mod member_changes;
mod member_register;
pub(crate) mod members;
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

pub(crate) use database::{empty_tables, make_database};
pub use error::RecordStoreError;
pub use format::RecordFormat;
pub use member_register::{Member, MemberError, MemberRegister};
pub use members::{MemberLimits, MembersError};
pub use refusal::Refusal;
pub use versioned::RecordPublishOutcome;
