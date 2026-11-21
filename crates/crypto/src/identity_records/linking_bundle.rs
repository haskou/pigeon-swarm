// SPDX-License-Identifier: AGPL-3.0-only
//! The temporary bundle of device linking (ADR 0025, card PS-594): the secret
//! [`temporary::TemporaryIdentity`] of one invitation, the signed [`bundle::LinkingBundle`] it
//! publishes, the witness [`verified::VerifiedLinkingBundle`] that a node and an existing
//! device get only after every check passed, the close proof, and the
//! [`target::VerifiedLinkingTarget`] a provisioning session starts from.
//!
//! **One type, one signer** (ADR 0025 §2.1). [`temporary::TemporaryIdentity`] is the only
//! type that can sign the domain `pigeon.linking-bundle.v1`. The account
//! identity (`Seed::identity()`, `IdentityPrivateKey`) has no function that
//! signs it, so an existing device can never sign a linking bundle under the
//! account key, which would name the real `AccountId`. A `TemporaryIdentity` is
//! never built from a seed.
//!
//! **The verifier, in the order of ADR 0025 §2.6.1** (the cheap checks first,
//! nothing hashed before the canonical-form check):
//!
//! 1. [`bundle::LinkingBundle::parse`]: exactly 1 881 bytes (before any field is read),
//!    version `0x01`, the type bytes `0x05` of the three curve keys and `0x0A`
//!    of the Kyber key, the registration id in `1..=0x3FFC` (steps 2 and 3);
//! 2. [`bundle::LinkingBundle::check_keys`]: the three curve keys in canonical form
//!    (ADR 0001 §2.9), then the account id `SHA-256("pigeon.account-id.v1" ||
//!    identity key)` derived from the checked key, never received (steps 7 and
//!    8). The result, [`verified::CanonicalLinkingBundle`], gives the node the account id
//!    for its lookups and caps **before** any signature is verified (steps 9 to
//!    11) and is not a witness of anything;
//! 3. [`verified::CanonicalLinkingBundle::verify`]: the three `XEdDSA` signatures under
//!    the identity key, each with a canonical scalar (`s < L`): the bundle
//!    signature over `pigeon.linking-bundle.v1 || account_id || bundle[0..1817]`
//!    rebuilt from the parsed fields, then the signed prekey, then the Kyber
//!    prekey (step 12).
//!
//! [`verified::VerifiedLinkingBundle::verify`] runs the three steps for a caller that has
//! nothing to do in between (the existing device, after
//! [`verified::VerifiedLinkingBundle::verify_for_code`] compares the code's fingerprint
//! and account). A `VerifiedLinkingBundle` is built only inside `verified.rs`.
//!
//! **The proofs of the temporary queue.** The temporary device key signs the
//! read proof (`crate::intro_read_proof`), the close proof
//! ([`close_proof::LinkingCloseProof`], §2.6.5) and the confirm
//! ([`confirm_proof::LinkingConfirmProof`], §2.6.8, over the bytes
//! `pigeon-proto` builds), each only through a method of
//! [`temporary::TemporaryIdentity`].
//!
//! **Custom construction** (flagged for security review, ADR 0025 §6): the
//! bundle layout and signature scope, the fingerprint, the close proof and the
//! confirm proof.
//! Primitives: libsignal `XEdDSA`, SHA-256 and libsignal's prekey generation;
//! nothing is hand-rolled.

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
