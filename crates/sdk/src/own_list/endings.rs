// SPDX-License-Identifier: AGPL-3.0-only
//! The endings that belong to one operation (card PS-816, H7): they are not
//! flattened into the shared rounds because their rules differ on purpose.

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, DeviceStatus},
};

use super::{OwnListError, OwnListOutcome, OwnListSubject, fetch::fetch_served, operation::Work};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    port::DirectoryNode,
    profile::{Profile, own_records::ListBase},
};

/// A linking request went out and no answer came: fetch the list and read the
/// result from it (ADR 0025 A9). The key listed under an id means the node
/// took the list; anything else, a fetch that fails included, drops the grants.
pub(super) async fn learn_result<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    subject: &OwnListSubject<'_>,
    new_key: &DeviceAuthPublicKey,
) -> Result<OwnListOutcome, OwnListError> {
    let served = fetch_served(directory, profile, subject)
        .await
        .map_err(|_| OwnListError::OutcomeUnknown)?;
    match served.devices().status(new_key) {
        Some(DeviceStatus::Active(device_id)) => Ok(OwnListOutcome::Published {
            version: served.version(),
            device_id: Some(device_id),
        }),
        _ => Err(OwnListError::OutcomeUnknown),
    }
}

/// What the served list must show for a lost answer to count as taken.
enum Wanted<'a> {
    /// A revocation: the key is revoked.
    Revoked(DeviceAuthPublicKey),
    /// A reconcile: the list holds every entry and tombstone of `joined`, the
    /// devices of the list this call signed.
    Holds(&'a DeviceSet),
}

/// A request of a revocation or of a reconcile went out and no answer came:
/// reads the result from one fetch of the served list, and signs and sends
/// nothing (spec section 3.2, "A revocation that no node confirmed").
///
/// The list is taken when the served one shows what the call wanted. It is
/// `Published` only when the node serves the very bytes this call kept
/// (`published`), as [`read_back`] decides; a sibling's list that shows the same
/// is `Settled` at its own version. `None` when this operation has no such
/// read, when the fetch fails, or when the served list does not show it: the
/// caller then keeps its own error and the list stays kept.
pub(super) async fn learn_kept_result<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    subject: &OwnListSubject<'_>,
    work: &Work<'_>,
    base: &ListBase,
    published: &[u8],
) -> Option<OwnListOutcome> {
    let wanted = match work {
        Work::Revoke(witness) => {
            let own_key = profile.device().auth_key().public_key().ok()?;
            Wanted::Revoked(*witness.key(&own_key))
        }
        Work::Reconcile => Wanted::Holds(base.devices()),
        Work::Linking { .. } | Work::Listing { .. } | Work::Finish | Work::GiveUp => return None,
    };
    let served = fetch_served(directory, profile, subject).await.ok()?;
    let shows = match wanted {
        Wanted::Revoked(key) => matches!(
            served.devices().status(&key),
            Some(DeviceStatus::Revoked(_))
        ),
        Wanted::Holds(joined) => served
            .devices()
            .merge(joined)
            .is_ok_and(|merged| merged == *served.devices()),
    };
    let version = served.version();
    if !shows {
        return None;
    }
    Some(if served.bytes() == published {
        OwnListOutcome::Published {
            version,
            device_id: None,
        }
    } else {
        OwnListOutcome::Settled { version }
    })
}

/// The node must serve the bytes it was given. When it does, the recovery's
/// listing is confirmed: the profile clears its unconfirmed mark on the served
/// list (ADR 0025 2.8.4, point 1).
///
/// Limitation: the check compares the whole record, so a sibling device that
/// publishes a newer `DeviceList` between this device's publication and this
/// read makes the node serve other bytes, and the recovery reports
/// `SdkError::NotServedBack` although the node did take the list. The profile
/// stays with its mark and the finishing decides it on the list the node
/// serves then; the window is one round trip.
pub(super) async fn read_back<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    subject: &OwnListSubject<'_>,
    published: &[u8],
) -> Result<(), OwnListError> {
    // A node that serves bytes that do not verify did not serve the list back.
    let served: VerifiedOwnList = match fetch_served(directory, profile, subject).await {
        Err(OwnListError::ServedInvalid(_)) => return Err(SdkError::NotServedBack.into()),
        other => other?,
    };
    if served.bytes() != published {
        return Err(SdkError::NotServedBack.into());
    }
    profile.confirm_listing(subject.account_id, subject.keys, &served)?;
    Ok(())
}
