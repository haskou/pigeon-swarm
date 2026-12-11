// SPDX-License-Identifier: AGPL-3.0-only
//! The error of the items of this crate.
//!
//! `pigeon-crypto` re-exports it as `pigeon_crypto::error::BaseError` and turns
//! it into its own `CryptoError` with one function that lists every variant
//! (behind its `From` and `device::from_number`), so a caller of that crate
//! meets the same variant and no variant is folded into a coarser one. No
//! variant carries key bytes or a libsignal value (ADR 0001 section 2.7 rules 1
//! and 7).

use thiserror::Error;

/// Everything the items of this crate can fail with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BaseError {
    /// A device id outside `1..=127`.
    #[error("device id must be in 1..=127")]
    InvalidDeviceId,
}
