// SPDX-License-Identifier: AGPL-3.0-only
//! The capability handles of [`Profile`](super::Profile): owned values that
//! hold a secret and expose only the operations that use it (ADR 0028 section
//! 2.5.2).
//!
//! A handle sits beside the domain modules of the profile, never above them, so
//! no domain module can read its private field. [`Vault`] holds the root key
//! and [`DeviceSigner`] the device key state; no method of any handle returns
//! or lends the root key, and none lends the device state (holder H1 of ADR
//! 0028 section 2.5.5).

mod device_signer;
mod network_entry;
mod vault;

pub use self::device_signer::{AccessSigner, IntroSigner};
pub(crate) use self::device_signer::{BatchOrder, DeviceSigner, PermittedSigner};
pub use self::network_entry::NetworkEntry;
pub(in crate::profile) use self::vault::Vault;
