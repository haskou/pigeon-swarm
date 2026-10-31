// SPDX-License-Identifier: AGPL-3.0-only
//! Listing the new device: `DeviceList` v+1, published first (ADR 0014 section
//! 2.4, "Linking order"), with the answers a node gives when other devices
//! published meanwhile (`STALE`, ADR 0014 section 2.9) and `CONFLICT` (ADR 0014
//! section 2.4, merged by the rounds of the finishing).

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
    error::RecoveryError,
    fetch::{device_list_error, fetch_if_held},
    finish::{Intent, Settled, settle},
};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    port::DirectoryNode,
    profile::{Profile, own_records::MAX_LISTING_ATTEMPTS, own_records::ServedOwnList},
};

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
/// **The first keep carries the unconfirmed mark** (ADR 0025 2.8.4, the
/// recovery paragraph, point 1): from that write on a request with a list of
/// this device may have left, so every later failure keeps the profile, and the
/// mark is cleared only by the read-back of a verified list that a node serves
/// ([`read_back`]). Nothing here looks at *which* error ended a request: a
/// refusal, a lost answer and a list not served back all leave the profile with
/// the mark, to be finished or given up.
///
/// # Errors
/// [`RecoveryError::DeviceIdTaken`] when the list the node serves holds an
/// active key under the id this device chose, or when the merge after a
/// `CONFLICT` shows the key revoked ([`merge_after_conflict`]);
/// [`RecoveryError::DeviceListConflict`] when the node answers `CONFLICT` and
/// then again, and serves no newer list that explains it (a `CONFLICT` is
/// merged, not reported);
/// [`RecoveryError::VersionFloorNotReached`] when [`MAX_LISTING_ATTEMPTS`]
/// lists were signed in all, `STALE` and `CONFLICT` rounds counted together;
/// [`RecoveryError::StaleNotConfirmed`] when the list the node serves does not
/// show the newer version `STALE` reported;
/// [`SdkError::NotServedBack`] when the node serves other bytes than it was
/// given; [`RecoveryError::DeviceList`] for a served list that does not
/// verify; [`RecoveryError::Sdk`] for the profile and the transport.
pub(super) async fn publish_listing<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
    mut listing: Listing,
) -> Result<u64, RecoveryError> {
    // A removed device publishes nothing (ADR 0027 section 2.4).
    context.profile.refuse_sending_when_removed()?;
    for round in 0..MAX_LISTING_ATTEMPTS {
        let (bytes, version) = sign(context, &listing)?;
        keep(context, &bytes, round == 0)?;
        match directory
            .publish_record(RecordKind::DeviceList, bytes.clone())
            .await
        {
            Ok(_) => {
                read_back(directory, context, &bytes).await?;
                return Ok(version);
            }
            Err(TransportError::DirectoryRefused {
                code: ErrorCode::Stale,
                current,
            }) => learn_floor(directory, context, &mut listing, current).await?,
            Err(TransportError::DirectoryRefused {
                code: ErrorCode::Conflict,
                ..
            }) => return merge_after_conflict(directory, context, round + 1).await,
            Err(error) => return Err(error.into()),
        }
    }
    Err(RecoveryError::VersionFloorNotReached)
}

/// After `CONFLICT`: the node holds a revocation that the list just kept would
/// bring back, so the list is not taken (ADR 0014 section 2.4: "the publisher
/// fetches, merges and publishes v+1"). The merge is made by the rounds of the
/// finishing ([`settle`] with [`Intent::Finish`], ADR 0025 2.8.4 point 2),
/// which follow the reconcile rules of `DeviceIdentity` (card PS-593): fetch
/// and verify the list the node serves, join it to the list this device kept
/// (every tombstone stays), and decide before anything is signed:
///
/// - the served list revokes this key: nothing is signed, the key is gone;
/// - another key that is not revoked carries this device's id: the join is
///   signed with this key revoked (a round never lists the key beside another
///   key under its id, 2.8.4), and the recovery ends;
/// - otherwise the join, one version above both lists, is published, and the
///   listing is confirmed on a verified served list that shows this key alone
///   under its id ([`Profile::listing_confirmable`]).
///
/// A `STALE` or a further `CONFLICT` to the merge is believed only as far as a
/// newer verified served list shows. **The publication budget is shared**:
/// `published` lists of this device left already (the rounds of
/// [`publish_listing`] before the `CONFLICT`), and all of them together stay
/// within [`MAX_LISTING_ATTEMPTS`] (ADR 0025 LV15); the merge never restarts
/// the count.
///
/// Returns the version of the verified served list that confirmed the listing.
///
/// # Errors
/// [`RecoveryError::DeviceIdTaken`] when the merge shows the key revoked,
/// whether the served list already did or the merge revoked it because another
/// active key holds its id: the profile stays, marked unconfirmed, and the
/// next start removes it ([`RecoveryCandidate::finish`](super::RecoveryCandidate::finish),
/// case 1);
/// [`RecoveryError::DeviceListConflict`] when the node answers `CONFLICT`
/// again and serves no newer list that explains it (the revocation it holds is
/// in a list this device has not received);
/// [`RecoveryError::StaleNotConfirmed`] as in [`publish_listing`];
/// [`RecoveryError::VersionFloorNotReached`] when the budget is spent and the
/// join still has to be published; [`RecoveryError::DeviceListMissing`] and
/// [`RecoveryError::DeviceList`] for a served list that is missing or does not
/// verify under the account's keys (it is fetched and verified before anything
/// is signed above it); [`RecoveryError::Sdk`] for the profile and the
/// transport.
async fn merge_after_conflict<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
    published: usize,
) -> Result<u64, RecoveryError> {
    match settle(directory, context, Intent::Finish, published).await? {
        Settled::Confirmed { list_version } => Ok(list_version),
        Settled::KeyRevoked => Err(RecoveryError::DeviceIdTaken),
    }
}

/// Keeps the signed bytes in the profile before they leave: the first keep of
/// a recovery stores them with the unconfirmed mark, the later ones carry it.
fn keep(context: &ListingContext<'_>, bytes: &[u8], first: bool) -> Result<(), RecoveryError> {
    let kept = if first {
        context.profile.keep_first_unconfirmed_records(
            context.account_id,
            context.identity_doc_bytes,
            bytes,
        )
    } else {
        context.profile.keep_published_records(
            context.account_id,
            context.identity_doc_bytes,
            bytes,
        )
    };
    kept.map_err(RecoveryError::from)
}

/// Signs the list for the state known so far.
fn sign(context: &ListingContext<'_>, listing: &Listing) -> Result<(Vec<u8>, u64), RecoveryError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-401): the recovery from the typed seed lists the recovering device; the seed is its proof (flow F08)"
    )]
    let signed = recovery_device_list(
        context.account,
        context.device_key,
        &listing.devices,
        listing.version_floor,
    );
    signed.map_err(|error| match error {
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
    let served = served_after_stale(
        directory,
        context.account_id,
        context.keys,
        listing.version_floor,
        reported,
    )
    .await?;
    listing.devices = joined(&listing.devices, served.list())?;
    listing.version_floor = served.list().version();
    Ok(())
}

/// The verified list a node serves after it answered `STALE`, believed only as
/// far as it shows (see [`learn_floor`]): it must be newer than `floor` and
/// not older than the version the refusal `reported`. It comes with its bytes:
/// a served list that later confirms the listing is observed from them.
///
/// # Errors
/// [`RecoveryError::StaleNotConfirmed`] as described;
/// [`RecoveryError::DeviceList`] for a list that does not verify;
/// [`RecoveryError::Sdk`] for the transport.
pub(super) async fn served_after_stale<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    account_id: &AccountId,
    keys: &AccountKeys,
    floor: u64,
    reported: Option<u64>,
) -> Result<ServedOwnList, RecoveryError> {
    let bytes = fetch_if_held(directory, RecordKind::DeviceList, *account_id.as_bytes())
        .await?
        .ok_or(RecoveryError::StaleNotConfirmed)?;
    let served = ServedOwnList::verify(bytes, keys).map_err(device_list_error)?;
    let version = served.list().version();
    let beyond_served = reported.is_some_and(|current| current > version);
    if beyond_served || version <= floor {
        return Err(RecoveryError::StaleNotConfirmed);
    }
    Ok(served)
}

/// Joins the devices a served list names into the ones known: no revocation of
/// either side is lost.
fn joined(listed: &DeviceSet, served: &VerifiedDeviceList) -> Result<DeviceSet, RecoveryError> {
    listed
        .merge(served.devices())
        .map_err(RecoveryError::DeviceList)
}

/// The node must serve the bytes it was given. When it does, the listing is
/// confirmed: the served list is verified again and the profile clears its
/// unconfirmed mark on it (ADR 0025 2.8.4, point 1).
///
/// Limitation: the check compares the whole record, so a sibling device that
/// publishes a newer `DeviceList` between this device's publication and this
/// read makes the node serve other bytes, and the recovery reports
/// `SdkError::NotServedBack` although the node did take the list. The profile
/// stays with its mark and
/// [`RecoveryCandidate::finish`](super::RecoveryCandidate::finish) decides it
/// on the list the node serves then; the window is one round trip.
async fn read_back<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
    published: &[u8],
) -> Result<(), RecoveryError> {
    let served = directory
        .fetch_record(RecordKind::DeviceList, *context.account_id.as_bytes())
        .await?;
    if served != published {
        return Err(SdkError::NotServedBack.into());
    }
    let served = ServedOwnList::verify(served, context.keys).map_err(device_list_error)?;
    context
        .profile
        .confirm_listing(context.account_id, context.keys, &served)
        .map_err(RecoveryError::from)
}
