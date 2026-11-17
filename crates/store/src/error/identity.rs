// SPDX-License-Identifier: AGPL-3.0-only
//! The device state and the account binding of a profile.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The device state and the account binding of a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IdentityError {
    /// The device-state record is malformed (length, or a registration id
    /// outside its range). Nothing is regenerated over it: the device keeps
    /// its identity until the user decides (spec §3.2).
    #[error("the device state record is malformed")]
    DeviceStateMalformed,
    /// The device-state record was written by a concurrent creator and was
    /// gone again when it was read back. Nothing was created over it; the
    /// caller may retry.
    #[error("the device state record disappeared while it was created")]
    DeviceStateVanished,
    /// The device already has a state with another device authentication key
    /// or another registration id than the one offered to be stored (PS-719,
    /// PS-734). A stored state is never replaced: the device keeps its
    /// identity and nothing was written. Neither key nor id is in the error.
    #[error("the device already has another device state")]
    DeviceStateMismatch,
    /// The profile is bound to another account than the seed derives (PS-411).
    /// Neither id is in the error.
    #[error("the profile belongs to another account")]
    AccountMismatch,
    /// The account record of the profile is not 32 bytes. Nothing is
    /// rewritten over it: the profile keeps its binding until the user decides.
    #[error("the account record of the profile is malformed")]
    AccountRecordMalformed,
}
