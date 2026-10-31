// SPDX-License-Identifier: AGPL-3.0-only
//! Publishing `DeviceList` v+1 inside the LV10 window (rule A9 of ADR 0025
//! section 2.8.4; ADR 0014 section 2.4, "Linking order", and section 2.9).
//!
//! Three rules shape the loop:
//!
//! - **No request starts at or after the deadline.** The remaining time is read
//!   from the monotonic clock before every publish request and bounds that
//!   request.
//! - **No request is retried after the deadline, and none after an unknown
//!   outcome.** A `STALE` or a `CONFLICT` is a refusal that asks for a merge
//!   (ADR 0014 section 2.4 and follow-up F6), so a new request above the
//!   version of the verified list the node serves, over the join of that list
//!   and the devices already known, is the only repeat, and only while time
//!   is left. A request whose
//!   answer is missing is never sent again: the list is fetched to learn what
//!   the node holds.
//! - **The record is kept before it leaves** (PS-478), so one version is never
//!   signed twice. The key the list offers is recorded in the same transaction
//!   (`Profile::keep_offered_records`), so it is on disk before the first
//!   request is handed to the transport.
//! - **A failure after that is not told apart by its error.** Whether the
//!   next own list must revoke the offered key is decided by the record of the
//!   key, which is the fact "a request may have left the device" and survives a
//!   kill at any point; no variant of [`StepFourError`] adds the key or
//!   removes it (ADR 0025 A9, "Scope" and "The record of K"). The next list is
//!   built from `Profile::next_list_base`, above `max(kept, held, fetched)`
//!   with every offered key revoked.

use std::time::Duration;

use pigeon_core::{account::Account, error::CoreError, linked_list::linked_device_list};
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{
        AccountKeys,
        device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
    },
    local_protection::MonotonicClock,
};
use pigeon_net::directory::{ErrorCode, RecordKind};

use super::{OfferedListing, error::StepFourError};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    linking::pending::Deadline,
    peer::verify_device_list,
    port::DirectoryNode,
    profile::{Profile, own_records::MAX_LISTING_ATTEMPTS},
};

/// What the existing device knows of the account's `DeviceList` while it
/// publishes.
pub(super) struct Known {
    /// Every device named by the lists seen so far, joined.
    pub(super) devices: DeviceSet,
    /// The highest version known to exist.
    pub(super) version_floor: u64,
    /// The keys of earlier linkings that did not settle, revoked in
    /// `devices` (the failure rule): the list's signer records their
    /// tombstones, with the listing of the new key, as the intended change.
    pub(super) offered_revoked: Vec<DeviceAuthPublicKey>,
}

impl Known {
    /// The list just fetched, joined to the one this device already held and
    /// to the one it kept, with every key whose linking did not settle revoked
    /// (ADR 0025 A9, failure rule), so a node that serves an older list cannot
    /// hide a revocation or lower the floor, and a list kept by an earlier
    /// failed linking is neither discarded nor signed again at its version.
    pub(super) fn of(
        profile: &Profile,
        account_id: &AccountId,
        fetched: &VerifiedDeviceList,
        held: &VerifiedDeviceList,
    ) -> Result<Self, SdkError> {
        let base = profile.next_list_base(account_id, &[fetched, held])?;
        Ok(Self {
            devices: base.devices,
            version_floor: base.version_floor,
            offered_revoked: base.offered_revoked,
        })
    }
}

/// What the publication needs, borrowed from the caller.
pub(super) struct PublishContext<'step> {
    pub(super) account: &'step Account,
    pub(super) account_id: &'step AccountId,
    pub(super) keys: &'step AccountKeys,
    pub(super) profile: &'step Profile,
    pub(super) identity_doc_bytes: &'step [u8],
    pub(super) clock: &'step dyn MonotonicClock,
    pub(super) deadline: Deadline,
}

/// The list the node holds that lists the new key.
pub(super) struct Listed {
    /// Its version.
    pub(super) version: u64,
    /// The id the key is listed under.
    pub(super) device_id: DeviceId,
}

/// Signs `DeviceList` v+1 listing the key of `offered` and publishes it, as the module
/// documentation orders.
///
/// # Errors
/// [`StepFourError::DeadlineOver`] when no request may start;
/// [`StepFourError::DeviceListConflict`], [`StepFourError::Refused`] and
/// [`StepFourError::VersionFloorNotReached`] for the node's refusals;
/// [`StepFourError::OutcomeUnknown`] after a request without an answer when the
/// fetched list does not list the key; [`StepFourError::Sdk`] for signing and
/// the profile.
pub(super) async fn publish_listing<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &PublishContext<'_>,
    offered: &OfferedListing,
    mut known: Known,
) -> Result<Listed, StepFourError> {
    // A removed device signs and publishes nothing (ADR 0027 section 2.4).
    context.profile.refuse_sending_when_removed()?;
    let new_key = offered.key();
    for _ in 0..MAX_LISTING_ATTEMPTS {
        let remaining = remaining_time(context)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (PS-401): step four of a linking, reachable only through the pending linking that the password-confirmed send started and bound to this account"
        )]
        let signed = linked_device_list(
            context.account,
            new_key,
            &known.devices,
            known.version_floor,
            &known.offered_revoked,
        );
        let linked = signed?;
        context.profile.keep_offered_records(
            context.account_id,
            context.identity_doc_bytes,
            &linked.signed,
            offered,
        )?;
        let listed = Listed {
            version: linked.version,
            device_id: linked.device_id,
        };
        let sent = tokio::time::timeout(
            remaining,
            directory.publish_record(RecordKind::DeviceList, linked.signed.into_bytes()),
        )
        .await;
        match sent {
            Ok(Ok(_)) => return Ok(listed),
            Ok(Err(TransportError::DirectoryRefused {
                code: ErrorCode::Stale,
                current,
            })) => learn_floor(directory, context, &mut known, current).await?,
            Ok(Err(TransportError::DirectoryRefused {
                code: ErrorCode::Conflict,
                ..
            })) => learn_after_conflict(directory, context, &mut known).await?,
            Ok(Err(error @ TransportError::DirectoryRefused { .. })) => {
                return Err(StepFourError::Refused(error));
            }
            Ok(Err(_)) | Err(_) => return learn_result(directory, context, new_key).await,
        }
    }
    Err(StepFourError::VersionFloorNotReached)
}

/// The time left before the LV10 deadline; an error when none is, so no request
/// starts.
fn remaining_time(context: &PublishContext<'_>) -> Result<Duration, StepFourError> {
    context
        .deadline
        .remaining_at(context.clock.now())
        .ok_or(StepFourError::DeadlineOver)
}

/// After `STALE`: read the list the node serves, verify it, and raise the floor
/// to **its** version, joining its devices so a device or a revocation another
/// device published is in the next list.
///
/// The `current` of the refusal is not signed, so a node (or anything that can
/// answer for it) could report `u64::MAX - 1` and make this device sign, keep
/// and publish a list at a version that locks the account out of every later
/// version. It is only a hint, and it is believed no further than a verified
/// list shows: the linking ends when it names a version above the served list
/// or when the served list is no newer than the floor already known (an honest
/// `STALE` means the node holds a version at least the one just sent).
async fn learn_floor<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &PublishContext<'_>,
    known: &mut Known,
    reported: Option<u64>,
) -> Result<(), StepFourError> {
    let served = fetch_list(directory, context.profile, context.account_id, context.keys).await?;
    let beyond_served = reported.is_some_and(|current| current > served.version());
    if beyond_served || served.version() <= known.version_floor {
        return Err(StepFourError::StaleNotConfirmed);
    }
    known.devices = known
        .devices
        .merge(served.devices())
        .map_err(SdkError::from)?;
    known.version_floor = served.version();
    Ok(())
}

/// After `CONFLICT`: the node holds a revocation of a key the list just sent
/// listed, and a `CONFLICT` carries no `current` (ADR 0014 section 2.4,
/// "Revocations carried by a list refused as `CONFLICT`"). The publisher
/// fetches, merges and publishes the next version (follow-up F6): the list the
/// node serves now, joined to the devices known so far, becomes the base of the
/// next list, which lists the new key again above it.
///
/// The merge is the one of `learn_floor`, with the same proof asked of the
/// node: a served list newer than the floor already known. A node that answers
/// `CONFLICT` and serves nothing newer holds a revocation this device has not
/// received, and signing the same join again cannot satisfy it, so the linking
/// ends with [`StepFourError::DeviceListConflict`] and nothing more is signed
/// (the rule of `DeviceIdentity::reconcile_device_list`, which ends with
/// `ConflictNotResolved`; it is not called here because it signs a list that
/// revokes the offered key, and this list must keep listing it).
async fn learn_after_conflict<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &PublishContext<'_>,
    known: &mut Known,
) -> Result<(), StepFourError> {
    match learn_floor(directory, context, known, None).await {
        Err(StepFourError::StaleNotConfirmed) => Err(StepFourError::DeviceListConflict),
        other => other,
    }
}

/// A publish request went out and no answer came: fetch the list and read the
/// result from it (A9). The key listed under an id means the node took the
/// list; anything else, a fetch that fails included, drops the grants.
async fn learn_result<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &PublishContext<'_>,
    new_key: &DeviceAuthPublicKey,
) -> Result<Listed, StepFourError> {
    let served = fetch_list(directory, context.profile, context.account_id, context.keys)
        .await
        .map_err(|_| StepFourError::OutcomeUnknown)?;
    match served.devices().status(new_key) {
        Some(DeviceStatus::Active(device_id)) => Ok(Listed {
            version: served.version(),
            device_id,
        }),
        _ => Err(StepFourError::OutcomeUnknown),
    }
}

/// Fetches the account's `DeviceList` as the node serves it now, observes it
/// (ADR 0027 section 2.2: the bytes, before the list is verified or joined)
/// and verifies it.
///
/// # Errors
/// [`SdkError::Transport`] when the node refuses or fails;
/// [`SdkError::PeerRecord`] for a list that does not verify;
/// [`SdkError::OwnRecordInvalid`] for a stored observation record that does
/// not decode.
pub(super) async fn fetch_list<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    account_id: &AccountId,
    keys: &AccountKeys,
) -> Result<VerifiedDeviceList, SdkError> {
    let bytes = directory
        .fetch_record(RecordKind::DeviceList, *account_id.as_bytes())
        .await?;
    profile.observe_received_own_list(account_id, keys, &bytes)?;
    verify_device_list(&bytes, keys, None)
}

impl From<CoreError> for StepFourError {
    fn from(error: CoreError) -> Self {
        Self::Sdk(error.into())
    }
}
