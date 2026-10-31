// SPDX-License-Identifier: AGPL-3.0-only
//! The rounds of the finishing and the giving up (ADR 0025 section 2.8.4, the
//! recovery paragraph, point 2): read the list a node serves, decide in the
//! order of the ADR, sign the join and publish it with the `STALE` rounds of
//! LV15, read again, until a verified served list settles the key.

use pigeon_core::{account::Account, joined_list::sign_join};
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::{
        device_list::{DeviceSet, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
};
use pigeon_net::directory::{ErrorCode, RecordKind};

use super::super::{
    candidate::RecoveryCandidate,
    error::RecoveryError,
    fetch::{device_list_error, fetch_if_held},
    listing::{ListingContext, served_after_stale},
};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    identity::Refusal,
    port::{DirectoryConnector, DirectoryNode},
    profile::{
        Profile,
        own_records::{MAX_LISTING_ATTEMPTS, ServedOwnList, Standing, standing_of},
    },
};

/// What the rounds of the decision ended with.
pub(in crate::recovery) enum Settled {
    /// A verified served list shows the key listed alone under its id; the
    /// mark is cleared. Carries the version of that list.
    Confirmed { list_version: u64 },
    /// A verified served list shows the key revoked.
    KeyRevoked,
}

/// Whether the rounds end in a listed device or a revoked key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::recovery) enum Intent {
    Finish,
    GiveUp,
}

/// What to do after reading the lists (ADR 0025 2.8.4, point 2).
enum Decision {
    /// Case 1: the verified served list revokes the key.
    KeyRevoked,
    /// Case 4: the verified served list lists the key alone under its id.
    Confirm,
    /// Cases 2, 3 and 5, and the giving up: sign and publish these devices.
    Publish(DeviceSet),
}

/// What the rounds need of the candidate once its seed became the account of
/// the profile's device (the seed moves into the account; it is not copied).
pub(super) struct Unfinished {
    pub(super) account: Account,
    pub(super) account_id: AccountId,
    pub(super) node_address: String,
    pub(super) identity_doc: VerifiedIdentityDoc,
    pub(super) identity_doc_bytes: Vec<u8>,
}

impl Unfinished {
    pub(super) fn of(candidate: RecoveryCandidate, profile: &Profile) -> Self {
        let RecoveryCandidate {
            seed,
            account_id,
            node_address,
            identity_doc,
            identity_doc_bytes,
            list: _,
        } = candidate;
        Self {
            account: Account::for_device(
                seed,
                profile.device_id(),
                profile.device().registration_id(),
            ),
            account_id,
            node_address,
            identity_doc,
            identity_doc_bytes,
        }
    }

    /// A connection to the node the account was found on.
    pub(super) async fn connect<C: DirectoryConnector>(
        &self,
        connector: &C,
    ) -> Result<DirectoryClient<C::Node>, RecoveryError> {
        let node = connector.connect_directory(&self.node_address).await?;
        Ok(DirectoryClient::new(node))
    }

    pub(super) fn context<'a>(&'a self, profile: &'a Profile) -> ListingContext<'a> {
        ListingContext {
            account: &self.account,
            account_id: &self.account_id,
            keys: self.identity_doc.keys(),
            device_key: profile.device().auth_key(),
            profile,
            identity_doc_bytes: &self.identity_doc_bytes,
        }
    }
}

/// The rounds of ADR 0025 2.8.4 point 2: read the served list, decide, publish,
/// read again, until a verified served list settles the key.
///
/// `already_published` is the number of lists of this device that left before
/// the call and count against [`MAX_LISTING_ATTEMPTS`] (LV15): the finishing
/// and the giving up pass `0`; the recovery that meets `CONFLICT` passes the
/// lists it sent already, so one publication of the own list signs at most
/// [`MAX_LISTING_ATTEMPTS`] versions in all. With none left, the rounds still
/// settle on what the node serves, but a decision to publish ends with
/// [`RecoveryError::VersionFloorNotReached`] before anything is signed.
///
/// # Errors
/// [`RecoveryError::VersionFloorNotReached`] as described;
/// [`RecoveryError::StaleNotConfirmed`] and [`RecoveryError::DeviceListConflict`]
/// when a refusal is not explained by a newer verified served list;
/// [`RecoveryError::DeviceListMissing`] and [`RecoveryError::DeviceList`] for
/// the served list; [`RecoveryError::Sdk`] for the profile and the transport.
pub(in crate::recovery) async fn settle<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
    intent: Intent,
    already_published: usize,
) -> Result<Settled, RecoveryError> {
    let profile = context.profile;
    // A removed device publishes nothing (ADR 0027 section 2.4).
    profile.refuse_sending_when_removed()?;
    let own_key = context.device_key.public_key().map_err(SdkError::from)?;
    let device_id = profile.device_id();
    let mut served = fetch_served(directory, context).await?;
    let mut publishes = already_published;
    loop {
        let base = profile.next_list_base(context.account_id, &[served.list()])?;
        match decide(intent, &base.devices, served.list(), device_id, &own_key)? {
            Decision::KeyRevoked => return Ok(Settled::KeyRevoked),
            Decision::Confirm => {
                profile.confirm_listing(context.account_id, context.keys, &served)?;
                return Ok(Settled::Confirmed {
                    list_version: served.list().version(),
                });
            }
            Decision::Publish(devices) => {
                if publishes >= MAX_LISTING_ATTEMPTS {
                    return Err(RecoveryError::VersionFloorNotReached);
                }
                publishes += 1;
                #[expect(
                    clippy::disallowed_methods,
                    reason = "reviewed site (PS-401): the decided join of the account's own signed lists (kept, fetched, served), signed again by the recovery that finishes or gives up; the seed is its proof"
                )]
                let signed = sign_join(
                    context.account,
                    &devices,
                    base.version_floor,
                    &base.offered_revoked,
                );
                let signed = signed.map_err(SdkError::from_join_signing)?;
                profile.keep_joined_records(
                    context.account_id,
                    context.identity_doc_bytes,
                    &signed,
                )?;
                served = match directory
                    .publish_record(RecordKind::DeviceList, signed.into_bytes())
                    .await
                {
                    Ok(_) => fetch_served(directory, context).await?,
                    Err(TransportError::DirectoryRefused {
                        code: ErrorCode::Stale,
                        current,
                    }) => {
                        served_after_stale(
                            directory,
                            context.account_id,
                            context.keys,
                            base.version_floor,
                            current,
                        )
                        .await?
                    }
                    // The node holds a revocation the join lacks: the rounds
                    // go on, as after `STALE`, on the list it then serves, which
                    // `decide` joins to the kept list. A served list that is no
                    // newer explains nothing and ends the rounds (the same rule
                    // as `DeviceIdentity::reconcile_device_list`, card PS-400).
                    Err(TransportError::DirectoryRefused {
                        code: ErrorCode::Conflict,
                        ..
                    }) => {
                        let fresh = fetch_served(directory, context).await?;
                        Refusal::Conflict.confirmed_by(fresh.list(), served.list())?;
                        fresh
                    }
                    Err(error) => return Err(error.into()),
                };
            }
        }
    }
}

/// The second fact that lets a profile with no kept list be removed (the first
/// is the recovery mark): a verified list that a node serves does not list its
/// key in any state. A listed key is never removed this way.
///
/// # Errors
/// [`RecoveryError::LeftoverIsListed`]; the errors of [`fetch_served`].
pub(super) async fn ensure_leftover_unlisted<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
) -> Result<(), RecoveryError> {
    let own_key = context.device_key.public_key().map_err(SdkError::from)?;
    let served = fetch_served(directory, context).await?;
    match standing_of(
        served.list().devices(),
        context.profile.device_id(),
        &own_key,
    ) {
        Standing::Absent => Ok(()),
        Standing::Revoked | Standing::Shared | Standing::Alone => {
            Err(RecoveryError::LeftoverIsListed)
        }
    }
}

/// The verified list a node serves for the account, with its bytes: the list
/// that confirms the listing is observed from them
/// ([`Profile::confirm_listing`]).
///
/// # Errors
/// [`RecoveryError::DeviceListMissing`] when the node serves none;
/// [`RecoveryError::DeviceList`] for a list that does not verify.
async fn fetch_served<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
) -> Result<ServedOwnList, RecoveryError> {
    let bytes = fetch_if_held(
        directory,
        RecordKind::DeviceList,
        *context.account_id.as_bytes(),
    )
    .await?
    .ok_or(RecoveryError::DeviceListMissing)?;
    ServedOwnList::verify(bytes, context.keys).map_err(device_list_error)
}

/// The decision of ADR 0025 2.8.4, point 2, in its order, on `join` (the kept
/// list joined to the served one) and `served`. Giving up is cases 2 and 3 for
/// every key that is listed: it always signs the join with the key revoked.
fn decide(
    intent: Intent,
    join: &DeviceSet,
    served: &VerifiedDeviceList,
    device_id: DeviceId,
    own_key: &DeviceAuthPublicKey,
) -> Result<Decision, RecoveryError> {
    let served_standing = standing_of(served.devices(), device_id, own_key);
    if served_standing == Standing::Revoked {
        return Ok(Decision::KeyRevoked);
    }
    match standing_of(join, device_id, own_key) {
        // The kept list always lists the key: a join without it is corruption.
        Standing::Absent => Err(SdkError::OwnRecordInvalid(RecordError::UnknownDevice).into()),
        Standing::Revoked => Ok(Decision::Publish(join.clone())),
        Standing::Shared => Ok(Decision::Publish(revoked(join, own_key)?)),
        Standing::Alone => match intent {
            Intent::GiveUp => Ok(Decision::Publish(revoked(join, own_key)?)),
            Intent::Finish if served_standing == Standing::Alone => Ok(Decision::Confirm),
            Intent::Finish => Ok(Decision::Publish(join.clone())),
        },
    }
}

/// `devices` with `key` revoked.
fn revoked(devices: &DeviceSet, key: &DeviceAuthPublicKey) -> Result<DeviceSet, RecoveryError> {
    let mut revoked = devices.clone();
    revoked
        .revoke(key)
        .map_err(|error| SdkError::OwnRecordInvalid(error).into())
        .map(|()| revoked)
}
