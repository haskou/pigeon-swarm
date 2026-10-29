// SPDX-License-Identifier: AGPL-3.0-only
//! Listing the new device: `DeviceList` v+1, published first (ADR 0014 section
//! 2.4, "Linking order"), with the answers a node gives when other devices
//! published meanwhile (`STALE`, ADR 0014 section 2.9).

use pigeon_core::{account::Account, error::CoreError, recovery::recovery_device_list};
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthKey,
    error::RecordError,
    identity_records::{
        AccountKeys,
        device_list::{DeviceSet, VerifiedDeviceList},
    },
};
use pigeon_net::directory::{ErrorCode, RecordKind};

use super::{
    error::{Failure, RecoveryError},
    fetch::{device_list_error, fetch_if_held},
};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    peer::verify_device_list,
    port::DirectoryNode,
    profile::Profile,
};

/// How many versions of the `DeviceList` are signed before the recovery gives
/// up on a node that keeps serving a newer list. Each `STALE` means another
/// device published in between; three in a row is a node or an account that
/// changes faster than a person recovers (own value, no spec section sets it).
pub const MAX_LISTING_ATTEMPTS: usize = 3;

/// What the recovery knows of the account's `DeviceList` while it publishes.
pub(super) struct Listing {
    /// Every device named by the lists fetched so far, joined.
    pub(super) devices: DeviceSet,
    /// The highest version known to exist: that of a verified list (the one
    /// fetched first, or the one a node served after `STALE`). A version only
    /// reported by `STALE` is never part of it.
    pub(super) version_floor: u64,
}

/// Everything the publication of the list needs, borrowed from the recovery.
pub(super) struct ListingContext<'recovery> {
    pub(super) account: &'recovery Account,
    pub(super) account_id: &'recovery AccountId,
    pub(super) keys: &'recovery AccountKeys,
    pub(super) device_key: &'recovery DeviceAuthKey,
    pub(super) profile: &'recovery Profile,
    pub(super) identity_doc_bytes: &'recovery [u8],
}

/// Signs `DeviceList` v+1 with the new device, stores the exact bytes in the
/// profile **before** they leave (PS-478: a record is signed once per
/// version), and publishes them; the result is the version the node took. On
/// `STALE` it reads the list the node serves, joins it to what it knew, and
/// signs again above the version of that verified list.
///
/// The error says whether the node may hold the list ([`Failure`]): a protocol
/// rejection of the node (`STALE`, `CONFLICT`, `INVALID` and the other codes
/// of [`is_protocol_rejection`]) means it does not; a request that failed on
/// the wire, a refusal that is not a protocol rejection (`INTERNAL`) and a
/// list the node took but does not serve back may have been stored.
///
/// # Errors
/// [`RecoveryError::DeviceIdTaken`] when the list the node serves holds an
/// active key under the id this device chose;
/// [`RecoveryError::DeviceListConflict`] when the node answers `CONFLICT`;
/// [`RecoveryError::VersionFloorNotReached`] after
/// [`MAX_LISTING_ATTEMPTS`] answers of `STALE`;
/// [`RecoveryError::StaleNotConfirmed`] when the list the node serves does not
/// show the newer version `STALE` reported;
/// [`SdkError::NotServedBack`] when the node serves other bytes than it was
/// given; [`RecoveryError::DeviceList`] for a served list that does not
/// verify; [`RecoveryError::Sdk`] for the profile and the transport.
pub(super) async fn publish_listing<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
    mut listing: Listing,
) -> Result<u64, Failure> {
    for _ in 0..MAX_LISTING_ATTEMPTS {
        let (bytes, version) = sign(context, &listing).map_err(Failure::NotStored)?;
        context
            .profile
            .keep_published_records(context.account_id, context.identity_doc_bytes, &bytes)
            .map_err(|error| Failure::NotStored(error.into()))?;
        match directory
            .publish_record(RecordKind::DeviceList, bytes.clone())
            .await
        {
            Ok(_) => {
                read_back(directory, context.account_id, &bytes)
                    .await
                    .map_err(Failure::MaybeStored)?;
                return Ok(version);
            }
            Err(TransportError::DirectoryRefused {
                code: ErrorCode::Stale,
                current,
            }) => learn_floor(directory, context, &mut listing, current)
                .await
                .map_err(Failure::NotStored)?,
            Err(TransportError::DirectoryRefused {
                code: ErrorCode::Conflict,
                ..
            }) => return Err(Failure::NotStored(RecoveryError::DeviceListConflict)),
            Err(error @ TransportError::DirectoryRefused { code, .. })
                if is_protocol_rejection(code) =>
            {
                return Err(Failure::NotStored(error.into()));
            }
            // A wire failure, and a refusal that is not a protocol rejection
            // (`Internal`, an unknown code): the node may have stored the list
            // before it failed, and a ghost entry whose key is lost must not
            // be left behind (PS-693 criterion 4a).
            Err(error) => return Err(Failure::MaybeStored(error.into())),
        }
    }
    Err(Failure::NotStored(RecoveryError::VersionFloorNotReached))
}

/// Whether a directory refusal says the node checked the request and stored
/// nothing. `Internal` and `Unspecified` (which also stands for a code an older
/// reader does not know) say only that the node failed, possibly after storing
/// the list. The match is exhaustive on purpose: a new code must be classified
/// here before it compiles.
const fn is_protocol_rejection(code: ErrorCode) -> bool {
    match code {
        ErrorCode::Invalid
        | ErrorCode::Stale
        | ErrorCode::Conflict
        | ErrorCode::UnknownAccount
        | ErrorCode::DeviceNotActive
        | ErrorCode::NotFound
        | ErrorCode::QuotaExceeded
        | ErrorCode::RegistrationClosed
        | ErrorCode::NetworkNotListed => true,
        ErrorCode::Unspecified | ErrorCode::Internal => false,
    }
}

/// Signs the list for the state known so far.
fn sign(context: &ListingContext<'_>, listing: &Listing) -> Result<(Vec<u8>, u64), RecoveryError> {
    recovery_device_list(
        context.account,
        context.device_key,
        &listing.devices,
        listing.version_floor,
    )
    .map_err(|error| match error {
        CoreError::Record(RecordError::DeviceIdTaken(_)) => RecoveryError::DeviceIdTaken,
        other => SdkError::from(other).into(),
    })
}

/// After `STALE`: read the list the node serves, verify it, and raise the floor
/// to **its** version, joining its devices so a device or a revocation another
/// device published is in the next list.
///
/// The `current` of the refusal is not signed, so a node (or anything that can
/// answer for it) could report `u64::MAX - 1` and make this device sign, keep
/// and publish a list at `u64::MAX`, which has no successor and locks the
/// account out of every later version (ADR 0011 section 2.6). It is only a
/// hint, believed no further than a verified list shows: the recovery ends with
/// [`RecoveryError::StaleNotConfirmed`] when the node serves no list, when the
/// report names a version above the served list, or when the served list is no
/// newer than the floor already known (an honest `STALE` means the node holds
/// a version at least the one just sent).
async fn learn_floor<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
    listing: &mut Listing,
    reported: Option<u64>,
) -> Result<(), RecoveryError> {
    let served = fetch_if_held(
        directory,
        RecordKind::DeviceList,
        *context.account_id.as_bytes(),
    )
    .await?
    .ok_or(RecoveryError::StaleNotConfirmed)?;
    let list: VerifiedDeviceList =
        verify_device_list(&served, context.keys, None).map_err(device_list_error)?;
    let beyond_served = reported.is_some_and(|current| current > list.version());
    if beyond_served || list.version() <= listing.version_floor {
        return Err(RecoveryError::StaleNotConfirmed);
    }
    listing.devices = joined(&listing.devices, &list)?;
    listing.version_floor = list.version();
    Ok(())
}

/// Joins the devices a served list names into the ones known: no revocation of
/// either side is lost.
fn joined(listed: &DeviceSet, served: &VerifiedDeviceList) -> Result<DeviceSet, RecoveryError> {
    listed
        .merge(served.devices())
        .map_err(RecoveryError::DeviceList)
}

/// The node must serve the bytes it was given.
///
/// Limitation: the check compares the whole record, so a sibling device that
/// publishes a newer `DeviceList` between this device's publication and this
/// read makes the node serve other bytes, and the recovery reports
/// `SdkError::NotServedBack` although the node did take the list. The profile
/// stays (the list names its device id) and
/// [`RecoveryCandidate::resume`](super::RecoveryCandidate::resume) repairs it
/// when the list the node serves still names the device; the window is one
/// round trip.
async fn read_back<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    account_id: &AccountId,
    published: &[u8],
) -> Result<(), RecoveryError> {
    let served = directory
        .fetch_record(RecordKind::DeviceList, *account_id.as_bytes())
        .await?;
    if served == published {
        Ok(())
    } else {
        Err(SdkError::NotServedBack.into())
    }
}
