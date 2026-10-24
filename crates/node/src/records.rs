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
//! transaction in which a revoked key's bundle and pool are removed. The `IdentityDoc` store is the
//! [`device_list::AccountKeyLookup`] of the others, and removing an account
//! goes through it, in one transaction for every record of the account.

pub mod bundle;
pub mod device_list;
mod error;
#[cfg(test)]
mod fixtures;
pub mod identity_doc;
pub mod prekeys;
pub mod profile;
mod refusal;
mod versioned;

pub use error::RecordStoreError;
pub use refusal::Refusal;
pub use versioned::RecordPublishOutcome;
