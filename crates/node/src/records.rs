// SPDX-License-Identifier: AGPL-3.0-only
//! The record stores of the directory protocol (ADR 0014, card PS-309): what a
//! node keeps of the public identity records and how it decides which write to
//! take.
//!
//! Today this holds the `DeviceList` store ([`device_list`]). The `IdentityDoc`
//! and `Profile` stores (PS-352) and the device bundle and one-time prekey
//! store (PS-351) join it; they share the database file and, through
//! [`device_list::DevicePurge`], the transaction in which a revoked key's
//! bundle and pool are removed.

pub mod device_list;
mod error;

pub use error::RecordStoreError;
