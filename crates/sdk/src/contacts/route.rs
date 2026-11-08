// SPDX-License-Identifier: AGPL-3.0-only
//! The one function every received `DeviceList` goes through before anything
//! else is decided about it: [`route_list`] (ADR 0011 section 2.6, merge list,
//! points 6.1 and 6.2).
//!
//! A version above the held one goes to `VerifiedDeviceList::verify`, which
//! joins it (point 4). A version equal to or below it (lower, an identical
//! copy, an equal-version fork) goes to the stale step,
//! `VerifiedDeviceList::learn_from_stale`: no signature is verified when
//! nothing is new, and nothing but a tombstone is taken (no listed key, no
//! addition, no id, no version). The contact keeps its newest list and its
//! bytes; what the stale step teaches is stored with the rest of the contact's
//! revoked set (`StoredContact::to_record`), so it survives a restart without
//! keeping the list that taught it (PS-464).
//!
//! The function decides nothing about what a caller does with a list that
//! teaches nothing: that depends on where the list came from
//! ([`super::accept::Source`]). It only says what the list was.

use pigeon_crypto::{
    error::RecordError,
    identity_records::{
        AccountKeys,
        device_list::{StaleListOutcome, VerifiedDeviceList},
    },
};

use super::StoredContact;
use crate::error::SdkError;

/// A device list a contact holds after an acceptance: the list itself and the
/// bytes it is stored with.
pub(super) struct AcceptedList {
    /// The list, with every revocation the contact holds joined in.
    pub(super) list: VerifiedDeviceList,
    /// The signed bytes of the newest list the contact holds.
    pub(super) bytes: Vec<u8>,
}

/// What a received list was, against the contact that holds `held`.
pub(super) enum Routed {
    /// A first sight, or a list newer than the held one: verified (both
    /// signatures) and joined to it.
    Joined(AcceptedList),
    /// A list at or below the held version that revokes something the contact
    /// had not learned, both signatures verified: the held list with only those
    /// tombstones, under the held bytes. `fork` is set when the list was signed
    /// for the held version itself, another list for it (ADR 0011 section 2.6,
    /// merge list, point 6.1).
    Learned {
        /// The held list with the new tombstones, under the held bytes.
        accepted: AcceptedList,
        /// Whether the list is a fork of the held version.
        fork: bool,
    },
    /// A list that teaches nothing, with no signature verified. `kept` is the
    /// held list, which stands in.
    NothingNew {
        /// The held list, unchanged.
        kept: AcceptedList,
        /// `None` for the held bytes again; otherwise the version the list
        /// carries and the one the contact holds: `received == known` is another
        /// list signed for the held version, which proves nothing about the
        /// account while its signatures are unchecked.
        stale: Option<(u64, u64)>,
    },
}

impl AcceptedList {
    /// The list `held` holds, as it is.
    fn of(held: &StoredContact) -> Self {
        Self {
            list: held.device_list.clone(),
            bytes: held.device_list_bytes.clone(),
        }
    }
}

/// Routes the received list `bytes`, checked under `keys`, for the contact
/// `held` (`None`: a first sight, which is verified in full).
///
/// # Errors
///
/// [`SdkError::PeerRecord`] when the bytes are not a canonical `DeviceList` of
/// the account, or when a list that teaches (or joins) fails a signature.
pub(super) fn route_list(
    held: Option<&StoredContact>,
    keys: &AccountKeys,
    bytes: &[u8],
) -> Result<Routed, SdkError> {
    let Some(held) = held else {
        return Ok(Routed::Joined(AcceptedList {
            list: VerifiedDeviceList::verify(bytes, keys, None)?,
            bytes: bytes.to_vec(),
        }));
    };
    if bytes == held.device_list_bytes {
        return Ok(Routed::NothingNew {
            kept: AcceptedList::of(held),
            stale: None,
        });
    }
    match VerifiedDeviceList::learn_from_stale(bytes, keys, &held.device_list)? {
        StaleListOutcome::NotStale => Ok(Routed::Joined(AcceptedList {
            list: VerifiedDeviceList::verify(bytes, keys, Some(&held.device_list))?,
            bytes: bytes.to_vec(),
        })),
        StaleListOutcome::Learned(list) => {
            let (received, known) = versions_of_a_stale_list(held, keys, bytes)?;
            Ok(Routed::Learned {
                accepted: AcceptedList {
                    list,
                    bytes: held.device_list_bytes.clone(),
                },
                fork: received == known,
            })
        }
        StaleListOutcome::NothingNew => Ok(Routed::NothingNew {
            kept: AcceptedList::of(held),
            stale: Some(versions_of_a_stale_list(held, keys, bytes)?),
        }),
    }
}

/// The version of the stale list `bytes` and the held one. `verify` answers
/// `NotNewer` for a version at or below the held one before it checks any
/// signature, so this reads the two numbers at no cost.
fn versions_of_a_stale_list(
    held: &StoredContact,
    keys: &AccountKeys,
    bytes: &[u8],
) -> Result<(u64, u64), SdkError> {
    match VerifiedDeviceList::verify(bytes, keys, Some(&held.device_list)) {
        Err(RecordError::NotNewer { received, known }) => Ok((received, known)),
        Err(other) => Err(other.into()),
        Ok(_) => Err(RecordError::Internal.into()),
    }
}
