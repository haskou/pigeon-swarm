// SPDX-License-Identifier: AGPL-3.0-only
//! The version floor of a served `IdentityDoc` against the one a caller holds
//! ([`verify_identity_doc`]; ADR 0014 section 2.9), and the verdict of a waiting device on
//! the answers of one rotation ([`judge`]; ADR 0025 section 9.10).
//!
//! An `IdentityDoc` must be newer than the held one, except the same record again: older is
//! refused ([`RecordError::NotNewer`]); equal and byte-identical is verified again in full;
//! equal version with other bytes is refused ([`FloorError::Equivocation`] when both signatures
//! verify, else the signature error). A contact's `DeviceList` goes to the stale step instead
//! (merge list, point 6.1), and the linking wait reads every answer through [`judge`], which only
//! calls the decision of `pigeon-crypto` that rule R3 also uses (`decide_listing`; its order of
//! checks is its module documentation). ADR 0011 section 2.6.7.

// Every match on a state or verdict enum lists its arms, so a new variant fails
// to compile here and is decided on.
#![deny(clippy::wildcard_enum_match_arm)]

use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_pq::IdentityPqPublicKey,
    identity_records::{
        AccountKeys,
        device_list::{VerifiedDeviceList, listing::decide_listing},
        fetched::FetchedAnswers,
        identity_doc::VerifiedIdentityDoc,
    },
};

/// Why a served record is refused against the held one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FloorError {
    /// The verifier of the record refused it (an older version, a signature,
    /// another account, the PQ pin).
    #[error(transparent)]
    Record(#[from] RecordError),
    /// The served record is at the held version with other bytes, and its
    /// signatures verify: two records signed for one version (ADR 0014
    /// section 2.9).
    #[error("another record signed for the version already held")]
    Equivocation,
}

/// The `IdentityDoc` a stored contact holds: its version and the signed bytes
/// it was accepted from. The bytes are public data.
#[derive(Debug, Clone, Copy)]
pub struct HeldIdentityDoc<'held> {
    version: u64,
    bytes: &'held [u8],
}

impl<'held> HeldIdentityDoc<'held> {
    /// The record accepted at `version` from `bytes`.
    #[must_use]
    pub const fn new(version: u64, bytes: &'held [u8]) -> Self {
        Self { version, bytes }
    }
}

/// The `DeviceList` a stored contact holds: the verified list, with every
/// revocation learned so far, and the signed bytes of the last record it was
/// accepted from. The bytes are public data.
#[derive(Debug, Clone, Copy)]
pub struct HeldDeviceList<'held> {
    list: &'held VerifiedDeviceList,
    bytes: &'held [u8],
}

impl<'held> HeldDeviceList<'held> {
    /// The verified `list`, last accepted from `bytes`.
    #[must_use]
    pub const fn new(list: &'held VerifiedDeviceList, bytes: &'held [u8]) -> Self {
        Self { list, bytes }
    }
}

/// Verifies a served `IdentityDoc` against the one held, if any.
///
/// # Errors
/// [`FloorError::Record`] with the first check of the verifier that fails
/// (an older version included); [`FloorError::Equivocation`] for another
/// document signed for the held version.
pub fn verify_identity_doc(
    bytes: &[u8],
    account_id: &AccountId,
    pinned_pq: Option<&IdentityPqPublicKey>,
    held: Option<HeldIdentityDoc<'_>>,
) -> Result<VerifiedIdentityDoc, FloorError> {
    let verify =
        |known_version| VerifiedIdentityDoc::verify(bytes, account_id, pinned_pq, known_version);
    let Some(held) = held else {
        return Ok(verify(None)?);
    };
    match verify(Some(held.version)) {
        Err(RecordError::NotNewer { received, known }) if received == known => {
            let signed_again = verify(None)?;
            same_bytes_or_equivocation(bytes, held.bytes)?;
            Ok(signed_again)
        }
        other => Ok(other?),
    }
}

/// A record at the held version must be the held record: the one place of the
/// same-bytes rule.
fn same_bytes_or_equivocation(served: &[u8], held: &[u8]) -> Result<(), FloorError> {
    if served == held {
        Ok(())
    } else {
        Err(FloorError::Equivocation)
    }
}

/// What the answers of one rotation mean for the waiting device.
pub use pigeon_crypto::identity_records::device_list::listing::ListingVerdict as Verdict;

/// Judges `answers`, every answer of one rotation, against the held list: the
/// one decision `pigeon-crypto` makes ([`decide_listing`]), with answers that
/// cannot be made into one set counted as no news. No list at or below `floor`
/// links the device or ends the wait.
#[must_use]
pub fn judge(
    answers: &FetchedAnswers,
    keys: &AccountKeys,
    held: HeldDeviceList<'_>,
    floor: u64,
    device_key: &DeviceAuthPublicKey,
) -> Verdict {
    decide_listing(answers, keys, held.list, held.bytes, floor, device_key)
        .unwrap_or(Verdict::NoNews)
}
