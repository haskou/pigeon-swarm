// SPDX-License-Identifier: AGPL-3.0-only
//! Signing the own profile (ADR 0011 section 2.6.4, "Signed bytes"; ADR 0014 section 2.9).
//!
//! Every check that needs no signature runs first: each thumbnail against the received-picture
//! check, then the record rules inside the signer (caps, text rule, critical extensions). The
//! version is the held one plus one, so a version is never signed twice (both signatures are
//! randomized: a second signature over one version is a fork to every receiver that keeps the
//! first). The unknown capabilities and extensions of the held profile are carried into the new
//! one.

use pigeon_crypto::identity_records::{
    RecordSigner,
    profile::{ProfileContent, VerifiedProfile},
};

use super::{ProfileRecordError, pictures::check_own_pictures};
use crate::{account::Account, registration::FIRST_VERSION};

/// A signed profile: the exact bytes and the version they carry. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedProfile {
    bytes: Vec<u8>,
    version: u64,
}

impl SignedProfile {
    /// The signed record, ready to keep and to send. Resending means these bytes, never a new
    /// signature.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The version of the record.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }
}

/// The length and the version only: the record carries the name and the bio.
impl std::fmt::Debug for SignedProfile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SignedProfile")
            .field("version", &self.version)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Signs `content` as the next version of the profile of `account`. `held` is the profile this
/// one replaces, `None` for the first (version [`FIRST_VERSION`]).
///
/// # Errors
/// [`ProfileRecordError::Picture`] for a thumbnail the picture check refuses, before any key is
/// derived; [`ProfileRecordError::Record`] for a profile the record rules refuse (`WrongAccount`
/// for a `held` of another account, `VersionExhausted`, an `Encoding` refusal);
/// [`ProfileRecordError::Core`] and [`ProfileRecordError::Crypto`] when a key cannot be made.
pub fn sign_own_profile(
    account: &Account,
    held: Option<&VerifiedProfile>,
    content: ProfileContent,
) -> Result<SignedProfile, ProfileRecordError> {
    check_own_pictures(&content)?;
    let version = match held {
        Some(held) => held
            .version()
            .checked_add(1)
            .ok_or(pigeon_crypto::error::RecordError::VersionExhausted)?,
        None => FIRST_VERSION,
    };
    let identity = account.identity()?;
    let identity_pq = account.identity_pq()?;
    let signer = RecordSigner::new(&identity, &identity_pq)?;
    let bytes = signer.profile(version, content, held)?;
    Ok(SignedProfile { bytes, version })
}
