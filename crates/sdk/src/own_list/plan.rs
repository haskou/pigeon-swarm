// SPDX-License-Identifier: AGPL-3.0-only
//! What an operation does in a round, once the base of the list is known: it
//! settles without signing, or it signs one change. The decisions of the
//! recovery's rounds follow ADR 0025 2.8.4, point 2, in its order.

use pigeon_core::error::CoreError;
use pigeon_core::own_list::OwnListChange;
use pigeon_core::own_list::VerifiedOwnList;
use pigeon_core::own_list::standing::{OwnKeyStanding, Standing, refuse_signing, standing_of};
use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::device_list::{DeviceSet, DeviceStatus},
};

use super::{OwnListError, operation::Work};
use crate::{error::SdkError, profile::Profile};

/// How the signed list is kept before it leaves.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum KeepKind {
    /// Linking: the offered key is recorded with the list.
    Offering,
    /// The recovery's listing: the first keep carries the unconfirmed mark,
    /// decided by no record being held.
    Listing,
    /// A join signed again (reconcile and the recovery's rounds).
    Joined,
    /// A revocation the user confirmed: kept with the witness of its gate and
    /// the revoked key as the intended change (ADR 0027 section 2.3).
    Revocation,
}

/// What a round does.
pub(super) enum Plan {
    /// Sign this change and keep it as `keep`.
    Sign(OwnListChange, KeepKind),
    /// Nothing is signed: the node serves what the operation wants.
    Settled { version: u64 },
    /// The served list shows the key listed alone under its id: the listing
    /// is confirmed.
    Confirm,
    /// A verified served list shows the key revoked.
    KeyRevoked,
}

/// The plan of `work` over the effective devices of the base and the list the
/// round was built from. `listed` is the key and the id of the list this run
/// signed and kept for a linking or a recovery's listing, if any: the first
/// round lists the key strictly, every later one lists it again as it is.
pub(super) fn plan(
    work: &Work<'_>,
    devices: &DeviceSet,
    served: &VerifiedOwnList,
    profile: &Profile,
    listed: Option<(DeviceAuthPublicKey, DeviceId)>,
) -> Result<Plan, OwnListError> {
    match work {
        Work::Linking { offered, .. } => {
            let key = offered.key().to_crypto();
            refuse_observed_key(listed, &key, served, profile)?;
            Ok(Plan::Sign(
                listing_change(listed, OwnListChange::ListLinked(key)),
                KeepKind::Offering,
            ))
        }
        Work::Listing { device_key } => {
            let key = device_key.public_key().map_err(SdkError::from)?;
            refuse_observed_key(listed, &key, served, profile)?;
            Ok(Plan::Sign(
                listing_change(listed, OwnListChange::ListRecovering(key)),
                KeepKind::Listing,
            ))
        }
        Work::Revoke(witness) => {
            let own = own_key(profile)?;
            let key = *witness.key(&own);
            let change = if witness.removes_this_device() {
                OwnListChange::RemoveThisDevice(key)
            } else {
                OwnListChange::RevokeChosen(key)
            };
            revocation(change, &key, devices, served, profile)
        }
        Work::Reconcile => {
            if devices == served.devices() {
                Ok(Plan::Settled {
                    version: served.version(),
                })
            } else {
                Ok(Plan::Sign(OwnListChange::Rejoin, KeepKind::Joined))
            }
        }
        Work::Finish => decide(false, devices, served, profile),
        Work::GiveUp => decide(true, devices, served, profile),
    }
}

/// The change of a round that lists a key: `first` while this run kept no
/// list of it, the key listed again as it is afterwards.
const fn listing_change(
    listed: Option<(DeviceAuthPublicKey, DeviceId)>,
    first: OwnListChange,
) -> OwnListChange {
    match listed {
        Some((key, device_id)) => OwnListChange::ListedAgain { key, device_id },
        None => first,
    }
}

/// Refuses the first listing of `key` when the own observed set holds it,
/// listed or revoked (spec §3.10.4 point 1): a key is listed once, ever, and
/// the observed set holds keys that the join does not (a stale or forked list
/// that taught a revocation), which the signer cannot see. A key this run
/// listed and kept (`listed`) is listed again as it is: its keep observed it.
fn refuse_observed_key(
    listed: Option<(DeviceAuthPublicKey, DeviceId)>,
    key: &DeviceAuthPublicKey,
    served: &VerifiedOwnList,
    profile: &Profile,
) -> Result<(), OwnListError> {
    if listed.is_some() {
        return Ok(());
    }
    let observed = profile.observed_device_set(served.list().account_id())?;
    if observed.status(key).is_some() {
        return Err(OwnListError::Signing(CoreError::Record(
            RecordError::DeviceKeyKnown,
        )));
    }
    Ok(())
}

fn own_key(profile: &Profile) -> Result<DeviceAuthPublicKey, OwnListError> {
    Ok(profile
        .device()
        .auth_key()
        .public_key()
        .map_err(SdkError::from)?)
}

/// A revocation is signed unless the served list shows the key revoked
/// already. What a standby or removed device may revoke, whatever list shows
/// it, is the one rule of [`refuse_signing`] (ADR 0011 section 2.6, merge list,
/// point 4, ADR 0027 section 2.4).
fn revocation(
    change: OwnListChange,
    target: &DeviceAuthPublicKey,
    devices: &DeviceSet,
    served: &VerifiedOwnList,
    profile: &Profile,
) -> Result<Plan, OwnListError> {
    let own_key = own_key(profile)?;
    refuse_signing(
        OwnKeyStanding::of(devices.status(&own_key)),
        *target == own_key,
    )
    .map_err(SdkError::from)?;
    if matches!(
        served.devices().status(target),
        Some(DeviceStatus::Revoked(_))
    ) {
        return Ok(Plan::Settled {
            version: served.version(),
        });
    }
    Ok(Plan::Sign(change, KeepKind::Revocation))
}

/// The decision of ADR 0025 2.8.4, point 2, in its order, on `join` (the kept
/// list joined to the served one) and `served`. Giving up is cases 2 and 3 for
/// every key that is listed: it always signs the join with the key revoked.
fn decide(
    give_up: bool,
    join: &DeviceSet,
    served: &VerifiedOwnList,
    profile: &Profile,
) -> Result<Plan, OwnListError> {
    let own_key = own_key(profile)?;
    let device_id: DeviceId = profile.crypto_device_id();
    let served_standing = standing_of(served.devices(), device_id, &own_key);
    if served_standing == Standing::Revoked {
        return Ok(Plan::KeyRevoked);
    }
    let publish = |change| Ok(Plan::Sign(change, KeepKind::Joined));
    match standing_of(join, device_id, &own_key) {
        // The kept list always lists the key: a join without it is corruption.
        Standing::Absent => Err(SdkError::OwnRecordInvalid(RecordError::UnknownDevice).into()),
        Standing::Shared => publish(OwnListChange::RevokeOwn(own_key)),
        Standing::Alone if give_up => publish(OwnListChange::RevokeOwn(own_key)),
        Standing::Alone if served_standing == Standing::Alone => Ok(Plan::Confirm),
        Standing::Revoked | Standing::Alone => publish(OwnListChange::Rejoin),
    }
}
