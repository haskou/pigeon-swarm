// SPDX-License-Identifier: AGPL-3.0-only
//! Device identifiers (spec §3.2).
//!
//! [`DeviceId`] lives in `pigeon-crypto-base`, below the key adapter that
//! converts it to libsignal's own id (`keys::ids`); it keeps its public path
//! here. A refused number is `CryptoError::InvalidDeviceId` after `?` (the
//! `From` of `crate::error`).
// Module-wide because clippy refuses lint attributes on a `use` item
// (`useless_attribute`); `tests/it/public_inventory.rs` fails on any `pub use`
// that `public_items.txt` does not list.
#![expect(
    clippy::pub_use,
    reason = "ADR 0004 section 3: `DeviceId` lives in pigeon-crypto-base and keeps its \
              public path here; `public_items.txt` lists the re-export"
)]

pub use pigeon_crypto_base::device::DeviceId;
