// SPDX-License-Identifier: AGPL-3.0-only
//! Why the node refuses a bundle or a prekey batch, as the wire answers it
//! (ADR 0014 section 2.2, `ErrorCode`).

use pigeon_crypto::error::DirectoryError;

/// A protocol refusal of a bundle or a batch. It is not an error of the node:
/// the publisher is told, and nothing was changed. It carries no key, no
/// signature and no identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `UNKNOWN_ACCOUNT`: the account has no stored `IdentityDoc`.
    UnknownAccount,
    /// `DEVICE_NOT_ACTIVE`: the writer is not the active holder of the device
    /// id in the node's join of the account (a revoked key, a standby key, a
    /// key not in the list, an id without a holder, an account without a list).
    DeviceNotActive,
    /// `INVALID`: size, structure, key form, account or signature failed.
    Invalid(DirectoryError),
}

impl Refusal {
    /// The refusal for a failed check of `pigeon-crypto`: the one error that
    /// has its own wire code is [`Refusal::DeviceNotActive`]; the rest are
    /// `INVALID`.
    #[must_use]
    pub const fn of(error: DirectoryError) -> Self {
        match error {
            DirectoryError::DeviceNotActive => Self::DeviceNotActive,
            other => Self::Invalid(other),
        }
    }
}
