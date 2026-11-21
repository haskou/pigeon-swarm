// SPDX-License-Identifier: AGPL-3.0-only
//! The version floor of a served record against the one a caller holds, and
//! the verdict of a waiting device on a served `DeviceList`: the rule of ADR
//! 0014 section 2.9 for an `IdentityDoc` ([`verify_identity_doc`]) and for a
//! `DeviceList` ([`verify_device_list`]; spec section 3.1; ADR 0011 section
//! 2.6), and the pure judgement of ADR 0025 section 2.8.5 ([`judge`]).
//!
//! **Who may call it.** The contact rules do not call [`verify_device_list`]:
//! every received `DeviceList` of a contact goes to the stale step first,
//! because this floor refuses a list below the held version before that step
//! has taught its revocations (merge list, point 6.1). The function stays for
//! the one caller that holds a list outside a contact, the linking flow of the
//! new device. [`verify_identity_doc`] is the one function for the
//! `IdentityDoc` rules, used by the contact rules and by the resolution of a
//! peer (without a held record).
//!
//! A node that serves an old signed `DeviceList` from before a revocation
//! would bring a revoked device back: the signatures of the old record are
//! good. So a served record must be **newer** than the held one. The one
//! exception is the same record again, which a refetch with no change
//! returns, and the rule is the one ADR 0014 section 2.9 gives the node:
//!
//! - older: refused ([`RecordError::NotNewer`]);
//! - equal version and byte-identical: accepted; it is verified again in full
//!   (account, both signatures, the PQ pin) and a `DeviceList` keeps the held
//!   list, with the revocations it learned from older and forked lists;
//! - equal version, other bytes: refused. When both signatures verify it is
//!   two records signed for one version, [`FloorError::Equivocation`]; when
//!   they do not, the signature error, because an unsigned record proves
//!   nothing about the account.
//!
//! The equivocation is the answer of [`verify_device_list`] for a fork. A
//! contact does not get it from here: its fork goes to the stale step, which
//! stores what the fork teaches and reports the equivocation only when it
//! taught something, after both signatures (ADR 0011 section 2.6, merge list,
//! point 6.1).
//!
//! [`judge`] is pure: it pays the floor above once and reads the verified
//! list. Its checks run in a fixed order, and the verdict names the first that
//! settles it:
//!
//! 1. the list verifies under the account's keys and passes the floor, else
//!    [`Verdict::NoNews`];
//! 2. the list is above the version the waiting device already saw, else
//!    [`Verdict::NoNews`];
//! 3. the status of the device's key in the list: active
//!    ([`Verdict::Linked`]), revoked ([`Verdict::Revoked`]), standby or not
//!    listed ([`Verdict::Newer`]).
//!
//! The record kind of an equivocation is not named here (`core` knows no
//! directory kinds): the caller that maps [`FloorError`] to its own error
//! knows which function it called.

// Every match on a state or verdict enum lists its arms, so a new variant fails
// to compile here and is decided on (code-style.md, "Shape of a rule verdict").
#![deny(clippy::wildcard_enum_match_arm)]

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_pq::IdentityPqPublicKey,
    identity_records::{
        AccountKeys,
        device_list::{DeviceStatus, VerifiedDeviceList},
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

/// Verifies a served `DeviceList` against the one held, if any.
///
/// # Errors
/// [`FloorError::Record`] with the first check of the verifier that fails
/// (an older version included); [`FloorError::Equivocation`] for another list
/// signed for the held version.
pub fn verify_device_list(
    bytes: &[u8],
    keys: &AccountKeys,
    held: Option<HeldDeviceList<'_>>,
) -> Result<VerifiedDeviceList, FloorError> {
    let Some(held) = held else {
        return Ok(VerifiedDeviceList::verify(bytes, keys, None)?);
    };
    match VerifiedDeviceList::verify(bytes, keys, Some(held.list)) {
        Err(RecordError::NotNewer { received, known }) if received == known => {
            VerifiedDeviceList::verify(bytes, keys, None)?;
            same_bytes_or_equivocation(bytes, held.bytes)?;
            Ok(held.list.clone())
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

/// What a served `DeviceList` means for the waiting device.
pub enum Verdict {
    /// Nothing usable or nothing new: keep waiting.
    NoNews,
    /// A verified newer list that settles nothing for this device (it lists
    /// the key as standby, or not at all): it becomes the held list.
    Newer(Box<VerifiedDeviceList>),
    /// A verified newer list that lists the device's key as the active holder
    /// of `device_id`.
    Linked {
        /// The id the account listed the device's key under.
        device_id: DeviceId,
        /// The verified list.
        list: Box<VerifiedDeviceList>,
    },
    /// A verified newer list that lists the key as revoked.
    Revoked,
}

/// Judges `bytes`, the list a node served, against the held list.
#[must_use]
pub fn judge(
    bytes: &[u8],
    keys: &AccountKeys,
    held: HeldDeviceList<'_>,
    held_version: u64,
    device_key: &DeviceAuthPublicKey,
) -> Verdict {
    let Ok(list) = verify_device_list(bytes, keys, Some(held)) else {
        return Verdict::NoNews;
    };
    if list.version() <= held_version {
        return Verdict::NoNews;
    }
    match list.devices().status(device_key) {
        Some(DeviceStatus::Active(device_id)) => Verdict::Linked {
            device_id,
            list: Box::new(list),
        },
        Some(DeviceStatus::Revoked(_)) => Verdict::Revoked,
        Some(DeviceStatus::Standby(_)) | None => Verdict::Newer(Box::new(list)),
    }
}
