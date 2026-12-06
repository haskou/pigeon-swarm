// SPDX-License-Identifier: AGPL-3.0-only
//! The temporary bundle of device linking (ADR 0025): the secret
//! [`temporary::TemporaryIdentity`], the signed [`bundle::LinkingBundle`], the
//! witness [`verified::VerifiedLinkingBundle`] (only after every check passed),
//! the close proof and the [`target::VerifiedLinkingTarget`] a provisioning
//! starts from.
//!
//! One type, one signer (section 2.1): only `TemporaryIdentity` signs
//! `pigeon.linking-bundle.v1`, the account identity never does, and no
//! `TemporaryIdentity` comes from a seed. The verifier runs in the order of
//! section 2.6.1, nothing hashed before the canonical form: `parse` (exactly 1
//! 881 bytes), `check_keys`, then the three signatures. A
//! `VerifiedLinkingBundle` is built only in `verified.rs`. Custom construction,
//! flagged for security review (section 6). Steps and proofs: ADR 0025 section
//! 2.8.8, `identity_records/linking_bundle.rs`.

pub mod bundle;
pub mod close_proof;
pub mod confirm_proof;
pub mod error;
pub mod fingerprint;
pub mod target;
pub mod temporary;
pub mod temporary_device_key;
pub mod temporary_id;
pub mod verified;

#[cfg(test)]
mod close_tests;
#[cfg(test)]
mod confirm_tests;
#[cfg(test)]
mod debug_tests;
#[cfg(test)]
mod keys_tests;
#[cfg(test)]
mod signature_tests;
#[cfg(test)]
mod structure_tests;
#[cfg(test)]
mod target_tests;
#[cfg(test)]
mod tests;
