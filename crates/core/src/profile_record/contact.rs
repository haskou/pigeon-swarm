// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the profile of a contact: the one function that turns bytes a node served into a
//! verified profile (ADR 0011 section 2.6.4; ADR 0014 section 2.9).
//!
//! The order is fixed, and every refusal before the last step costs no signature:
//! 1. the bytes identical to the held ones change nothing ([`ContactProfileVerdict::Unchanged`]);
//! 2. size, canonical decode, format, caps and text rule (`pigeon-proto`);
//! 3. the account of the record equals the account of the keys;
//! 4. the version is above the held one (equal with other bytes is refused);
//! 5. both signatures over the rebuilt bytes, `XEdDSA` first.
//!
//! The keys are the caller's: those the contact record pins, never a key from the profile or a
//! served document.

use pigeon_crypto::{
    error::RecordError,
    identity_records::{AccountKeys, profile::VerifiedProfile},
};

use super::ProfileRecordError;

/// The profile bytes the caller holds for a contact and the version it verified in them.
#[derive(Clone, Copy)]
pub struct HeldProfileBytes<'bytes> {
    /// The version the held bytes carry.
    pub version: u64,
    /// The held record, byte for byte.
    pub bytes: &'bytes [u8],
}

/// The version and the length only: the record carries the name and the bio of the contact.
impl std::fmt::Debug for HeldProfileBytes<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HeldProfileBytes")
            .field("version", &self.version)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// What a served profile means for the one the caller holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactProfileVerdict {
    /// The very bytes the caller holds: nothing to store, no signature run.
    Unchanged,
    /// A verified profile above the held version: the caller stores it.
    Newer(Box<VerifiedProfile>),
}

/// Judges the profile bytes `received` of the contact whose keys are `contact` against `held`.
///
/// # Errors
/// [`ProfileRecordError::Record`] with the first check that fails: an `Encoding` refusal,
/// [`RecordError::WrongAccount`] for a record of another account (no signature run),
/// [`RecordError::NotNewer`] for a version at or below the held one with other bytes, and
/// [`RecordError::InvalidSignature`].
pub fn read_contact_profile(
    received: &[u8],
    contact: &AccountKeys,
    held: Option<HeldProfileBytes<'_>>,
) -> Result<ContactProfileVerdict, ProfileRecordError> {
    if held.is_some_and(|held| held.bytes == received) {
        return Ok(ContactProfileVerdict::Unchanged);
    }
    let verified = VerifiedProfile::verify(received, contact, held.map(|held| held.version))
        .map_err(|error: RecordError| ProfileRecordError::Record(error))?;
    Ok(ContactProfileVerdict::Newer(Box::new(verified)))
}

/// Verifies profile bytes the caller held again, with no floor: the form in which a held profile
/// is shown. Every check of [`read_contact_profile`] but the version runs.
///
/// # Errors
/// [`ProfileRecordError::Record`] with the first check that fails.
pub fn verify_held_profile(
    held: &[u8],
    contact: &AccountKeys,
) -> Result<VerifiedProfile, ProfileRecordError> {
    VerifiedProfile::verify(held, contact, None).map_err(ProfileRecordError::Record)
}
