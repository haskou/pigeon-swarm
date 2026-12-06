// SPDX-License-Identifier: AGPL-3.0-only
//! The endings that belong to one operation: they are not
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

/// Whether a verified list that `directory` serves shows `key` revoked, by a
/// tombstone or by its floor with the `added_at` that the kept list, the served
/// list and the observed set give the key (the observed set holds the own key
/// after this device signed a list that dropped it): the one rule is
/// [`ListBase::revoked_in`]. Signs and sends nothing.
///
/// # Errors
/// The errors of [`fetch_served`] and of the base of the list.
pub(crate) async fn served_shows_revoked<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    subject: &OwnListSubject<'_>,
    key: &DeviceAuthPublicKey,
) -> Result<bool, OwnListError> {
    let served = fetch_served(directory, profile, subject).await?;
    let base = profile.next_list_base(subject.account_id, &[&served], None)?;
    Ok(base.revoked_in(served.devices(), key))
}

/// What the served list must show for a lost answer to count as taken.
enum Wanted<'a> {
    /// A revocation: the key is revoked, and the list holds every device and
    /// tombstone of the base, the offered keys of the call among them.
    Revoked(DeviceAuthPublicKey),
    /// A reconcile: the list holds every entry and tombstone of `joined`, the
    /// devices of the list this call signed.
    Holds(&'a DeviceSet),
}

/// A request of a revocation or of a reconcile went out and no answer came:
/// reads the result from one fetch of the served list, and signs and sends
/// nothing (spec section 3.2, "A revocation that no node confirmed").
///
/// The list is taken when the served one shows what the call wanted at or
/// above the version it signed. It is `Published` only when the node serves
/// the very bytes this call kept (`published`, as [`read_back`] decides), else
/// `Settled` at the served version. `None` when this operation has no such
/// read, the fetch fails or the served list does not show it: the caller keeps
/// its own error and the list stays kept.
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
            let own_key = profile.signer().public_key().ok()?;
            Wanted::Revoked(*witness.key(&own_key))
        }
        Work::Reconcile => Wanted::Holds(base.devices()),
        Work::Linking { .. } | Work::Listing { .. } | Work::Finish | Work::GiveUp => return None,
    };
    let served = fetch_served(directory, profile, subject).await.ok()?;
    let holds = |joined: &DeviceSet| {
        served
            .devices()
            .merge(joined)
            .is_ok_and(|merged| merged == *served.devices())
    };
    let shows = match wanted {
        // The base holds the tombstones of the keys this call revoked beside
        // the target, among them those of an earlier round.
        Wanted::Revoked(key) => base.revoked_in(served.devices(), &key) && holds(base.devices()),
        Wanted::Holds(joined) => holds(joined),
    };
    let version = served.version();
    // The call signed one above the floor: a served list below that is not the
    // call's list, whatever devices it shows (ADR 0025 section 10).
    if !shows || version <= base.version_floor() {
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
