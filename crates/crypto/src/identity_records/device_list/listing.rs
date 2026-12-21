// SPDX-License-Identifier: AGPL-3.0-only
//! What the waiting new device decides from every answer of one rotation
//! (ADR 0025 sections 9.7 and 9.10): the same reading of the answers as rule R3
//! (`absorb`), asked for another question: does the newest list link this
//! device's key, revoke it, or settle nothing.
//!
//! The order of the checks, the first that settles it names the verdict:
//!
//! 1. the accounts agree, before any signature;
//! 2. the answers that decode and verify are joined onto the held list
//!    (`absorb`); the newest version they reach must be above `floor`, else
//!    [`ListingVerdict::NoNews`];
//! 3. the joined list revokes the key: [`ListingVerdict::Revoked`], whatever
//!    else the nodes served (a tombstone never goes away);
//! 4. two verified lists of one version at or above the held list's differ (a
//!    fork), the rotation ended early, or no answer is newer than the held
//!    list: [`ListingVerdict::NoNews`];
//! 5. the newest answer, verified on its own against the held list, lists the
//!    key as the active holder and so does the joined list:
//!    [`ListingVerdict::Linked`] with that answer's signed bytes; any other
//!    newest answer is [`ListingVerdict::Newer`].
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use super::answers::absorb;
use super::{DeviceStatus, VerifiedDeviceList};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;
use crate::identity_records::{
    AccountKeys,
    fetched::{AskedNodes, FetchedAnswers},
};

/// What the answers of one rotation mean for the waiting device.
pub enum ListingVerdict {
    /// Nothing usable or nothing new: keep waiting.
    NoNews,
    /// The newest verified list settles nothing for this device (it lists the
    /// key as standby, or not at all): it becomes the held list.
    Newer {
        /// The verified list.
        list: Box<VerifiedDeviceList>,
        /// The signed bytes of `list`, as the node served them.
        bytes: Vec<u8>,
    },
    /// The newest verified list lists the device's key as the active holder.
    Linked {
        /// The id the account listed the device's key under.
        device_id: DeviceId,
        /// The verified list.
        list: Box<VerifiedDeviceList>,
        /// The signed bytes of `list`, as the node served them.
        bytes: Vec<u8>,
    },
    /// The lists the nodes served revoke the key.
    Revoked,
}

/// Decides from `answers`, every answer of one rotation, for the device whose
/// permanent key is `device_key`. `held` is the list the device holds and
/// `held_bytes` its signed bytes; no list at or below `floor` links the device
/// or ends the wait.
///
/// # Errors
///
/// [`RecordError::WrongAccount`] when the account of `answers`, `keys` and
/// `held` is not one; the error of the first answer asked when every answer
/// failed to decode or verify.
pub fn decide_listing(
    answers: &FetchedAnswers,
    keys: &AccountKeys,
    held: &VerifiedDeviceList,
    held_bytes: &[u8],
    floor: u64,
    device_key: &DeviceAuthPublicKey,
) -> Result<ListingVerdict, RecordError> {
    if keys.account_id() != answers.account_id() || held.account_id() != answers.account_id() {
        return Err(RecordError::WrongAccount);
    }
    let lists: Vec<&[u8]> = answers.lists().iter().map(Vec::as_slice).collect();
    let absorbed = absorb(&lists, keys, held, held_bytes)?;
    if absorbed.joined.version() <= floor {
        return Ok(ListingVerdict::NoNews);
    }
    if matches!(
        absorbed.joined.devices().status(device_key),
        Some(DeviceStatus::Revoked(_))
    ) {
        return Ok(ListingVerdict::Revoked);
    }
    let complete = answers.asked() == AskedNodes::Every;
    let Some(newest) = absorbed.newest.filter(|_| complete && !absorbed.fork) else {
        return Ok(ListingVerdict::NoNews);
    };
    let bytes = lists[newest];
    let Ok(list) = VerifiedDeviceList::verify(bytes, keys, Some(held)) else {
        return Ok(ListingVerdict::NoNews);
    };
    let joined_holder = absorbed.joined.devices().status(device_key);
    if let (Some(DeviceStatus::Active(device_id)), Some(DeviceStatus::Active(joined_id))) =
        (list.devices().status(device_key), joined_holder)
        && device_id == joined_id
    {
        return Ok(ListingVerdict::Linked {
            device_id,
            list: Box::new(list),
            bytes: bytes.to_vec(),
        });
    }
    Ok(ListingVerdict::Newer {
        list: Box::new(list),
        bytes: bytes.to_vec(),
    })
}
