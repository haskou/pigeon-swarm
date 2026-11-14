// SPDX-License-Identifier: AGPL-3.0-only
//! The production adapters of the intro ports (PS-515): the real collaborators
//! the node runs with, one per port of [`super::ports`].
//!
//! - [`CryptoIntroQueueKeys`]: the queue key of `pigeon-crypto`.
//! - [`CryptoIntroReadVerifier`]: the intro read proof of `pigeon-crypto`.
//! - [`CryptoLinkingConfirmVerifier`]: the confirm of a temporary intro queue,
//!   a device key signature checked by `pigeon-crypto`.
//! - [`CryptoIntroConfirmVerifier`]: the confirm of a device's own intro
//!   queue, a device key signature checked by `pigeon-crypto`.
//! - [`StoredIntroDevices`]: the custodian lookup over the directory records.

mod confirm_verifier;
mod custodian;
mod intro_confirm_verifier;
mod queue_keys;
mod read_verifier;

pub use confirm_verifier::CryptoLinkingConfirmVerifier;
pub use custodian::StoredIntroDevices;
pub use intro_confirm_verifier::CryptoIntroConfirmVerifier;
pub use queue_keys::CryptoIntroQueueKeys;
pub use read_verifier::CryptoIntroReadVerifier;
