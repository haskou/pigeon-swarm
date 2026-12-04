// SPDX-License-Identifier: AGPL-3.0-only
//! The tail of an activation: the new device publishes its bundle and one-time
//! prekeys (ADR 0025 section 2.8.5; ADR 0014 section 2.4, linking order).
//!
//! [`publish_new_device_keys`] takes the [`Linked`] of the wait and the
//! [`Profile`] that [`MemoryDrafter::activate`](super::MemoryDrafter::activate)
//! returned. It is **never** `DeviceIdentity::publish`: that call signs the
//! first `IdentityDoc` and `DeviceList` of an account, and a v1 first record
//! signed by a linked device would fork the account. The order (ADR 0025
//! section 2.15): the profile must be the linked device; the listing is
//! fetched and verified first, and a device revoked after the wait publishes
//! nothing ([`PublishKeysError::DeviceNotListed`]); the profile's
//! permitted signer signs the bundle and the batch over the borrowed seed, and
//! they are kept with the private prekeys before the first request leaves; then they
//! are sent. A stop in the middle is retried with the same signed bytes, by
//! this call or by [`resume_new_device_keys`] after a restart.

pub(super) mod build;
mod resume;

pub(crate) use self::resume::resume_new_device_keys;

use pigeon_core::registration::{FIRST_VERSION, PublicationRoom};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{AccountKeys, device_list::VerifiedDeviceList},
    seed::Seed,
};
use pigeon_proto::directory::ErrorCode;

use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    linking::Linked,
    port::{DirectoryConnector, DirectoryNode},
    profile::{
        Profile, ProfileError,
        pending_publication::{
            DeviceNotListed, ForAnotherNode, PendingPublication, PublicationState, Reached,
            kept_for_this_node, send_publication,
        },
    },
};

/// What the node took of the bundle and the one-time prekeys. Public data.
/// New fields may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublishedKeys {
    /// The account the bundle belongs to.
    pub account_id: [u8; 32],
    /// One-time prekeys now in the pool of the device on that node.
    pub one_time_prekeys_stored: u32,
    /// One-time prekeys of the batch that the node did not add.
    pub one_time_prekeys_rejected: u32,
    /// The version of the `DeviceList` that listed the device when the keys were
    /// sent.
    pub device_list_version: u64,
    /// Whether this call finished a publication an earlier call had started
    /// (the signed bytes of the profile were sent again).
    pub resumed: bool,
}

/// Why the keys were not published. No variant carries a key, the seed or a
/// signed record. New variants may be added.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PublishKeysError {
    /// The profile is not the device the linking listed (another device id or
    /// another device key), or, for `resume_new_device_keys`, it holds no
    /// record of the listing that listed it, so it was not activated by a
    /// linking. Nothing was sent.
    #[error("the profile is not the device the linking listed")]
    NotTheLinkedProfile,
    /// The node holds no `IdentityDoc` of the account of the seed
    /// (`resume_new_device_keys`). Nothing was sent.
    #[error("the node serves no identity document of the account")]
    IdentityNotServed,
    /// The node holds no `DeviceList` of the account. Nothing was sent; try
    /// again or ask another node.
    #[error("the node serves no device list of the account")]
    ListingNotServed,
    /// The node serves an older `DeviceList` than the one that listed this
    /// device. Nothing was sent; try again or ask another node.
    #[error("the node serves an older device list than the one that listed this device")]
    ListingBehind,
    /// The verified `DeviceList` the node serves does not list the key of this
    /// device as the active holder of its id: it was revoked after the wait
    /// ended, or another key holds the id. Nothing was sent and the profile is
    /// unchanged.
    #[error("the device list does not list this device as active")]
    DeviceNotListed,
    /// The profile holds private prekeys and no publication in progress: the
    /// node already took the bundle.
    #[error("the bundle of this device was already published")]
    AlreadyPublished,
    /// A publication in progress was signed for another node. Nothing was signed
    /// or sent; retry with that node, which `node_address` names (the address the
    /// first call connected to) and `node_peer_id` identifies, or with this node
    /// at or after `may_move_after` (Unix seconds, 24 hours after the first
    /// refusal by another node), when the device signs a fresh batch for it (ADR
    /// 0014 section 2.9, exit O1). All public data.
    #[error(
        "the publication in progress was signed for another node, at {node_address}; retry \
         there, or here at or after {may_move_after} (Unix seconds)"
    )]
    PendingForAnotherNode {
        /// The address of the node the publication was signed for.
        node_address: String,
        /// The peer id of that node.
        node_peer_id: Vec<u8>,
        /// From this Unix second on, a call at another node moves the
        /// publication there.
        may_move_after: u64,
    },
    /// The seed is not the account the profile is bound to
    /// (`resume_new_device_keys`). Nothing was sent.
    #[error("the seed is not the account of the profile")]
    SeedNotTheProfileAccount,
    /// The profile could not give or keep the publication.
    #[error(transparent)]
    Profile(#[from] ProfileError),
    /// A record could not be built or verified, or the node failed or refused.
    #[error(transparent)]
    Sdk(#[from] SdkError),
}

impl From<pigeon_store::error::StoreError> for PublishKeysError {
    fn from(error: pigeon_store::error::StoreError) -> Self {
        Self::Sdk(error.into())
    }
}

impl From<DeviceNotListed> for PublishKeysError {
    fn from(_: DeviceNotListed) -> Self {
        Self::DeviceNotListed
    }
}

impl From<ForAnotherNode> for PublishKeysError {
    fn from(refusal: ForAnotherNode) -> Self {
        Self::PendingForAnotherNode {
            node_address: refusal.node_address,
            node_peer_id: refusal.node_peer_id,
            may_move_after: refusal.may_move_after,
        }
    }
}

/// What the verified linking states about the device whose keys are published.
/// Built from a [`Linked`] only (outside the tests of this module).
pub(crate) struct KeyFacts<'a> {
    pub(crate) seed: &'a Seed,
    pub(crate) account_id: &'a AccountId,
    /// The keys of the account's `IdentityDoc`, which verify its `DeviceList`.
    pub(crate) keys: &'a AccountKeys,
    pub(crate) device_id: DeviceId,
    /// The key the verified listing has active at `device_id`.
    pub(crate) device_key: DeviceAuthPublicKey,
    /// The version of the list that listed the device.
    pub(crate) listed_version: u64,
}

impl<'a> KeyFacts<'a> {
    fn of(linked: &'a Linked) -> Result<Self, PublishKeysError> {
        let device = linked
            .device_list_crypto()
            .active_device(linked.device_id().to_crypto())
            .ok_or(PublishKeysError::NotTheLinkedProfile)?;
        let provisioning = linked.provisioning();
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one read of the accepted seed for the keys of the publish"
        )]
        let seed = provisioning.seed();
        Ok(Self {
            seed,
            account_id: provisioning.account_id_crypto(),
            keys: provisioning.identity_doc_crypto().keys(),
            device_id: linked.device_id().to_crypto(),
            device_key: *device.key(),
            listed_version: linked.device_list_crypto().version(),
        })
    }
}

/// Publishes the bundle and `one_time_prekeys` one-time prekeys of the linked
/// device to the node at `node_address` (see the module documentation for the
/// order and for the retry). `one_time_prekeys` is ignored when this call
/// finishes a publication an earlier call started: the batch is the one that
/// call signed.
///
/// # Errors
///
/// [`PublishKeysError`]; with every variant but `Profile` and `Sdk`, and with
/// `Sdk` for a failed connection or listing fetch, nothing was sent.
pub async fn publish_new_device_keys<C: DirectoryConnector>(
    linked: &Linked,
    profile: &Profile,
    connector: &C,
    node_address: &str,
    one_time_prekeys: usize,
    clock: &dyn Clock,
) -> Result<PublishedKeys, PublishKeysError> {
    let facts = KeyFacts::of(linked)?;
    check_profile(&facts, profile)?;
    let node = connector
        .connect_directory(node_address)
        .await
        .map_err(SdkError::from)?;
    publish_through(
        &mut DirectoryClient::new(node),
        node_address,
        &facts,
        profile,
        one_time_prekeys,
        clock,
    )
    .await
}

/// As [`publish_new_device_keys`] over an open connection to the node at
/// `node_address`, so a test can state the facts and make a request fail.
pub(crate) async fn publish_through<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    node_address: &str,
    facts: &KeyFacts<'_>,
    profile: &Profile,
    one_time_prekeys: usize,
    clock: &dyn Clock,
) -> Result<PublishedKeys, PublishKeysError> {
    check_profile(facts, profile)?;
    // A removed device publishes no bundle (ADR 0027 section 2.4): refused
    // before the listing is fetched; `send` refuses again before the bytes
    // leave, for a resumed publication too.
    let _ = profile.refuse_sending_when_removed()?;
    let device_list_version = verify_listing(directory, facts, profile).await?;
    let (pending, resumed) = match profile.publication_state()? {
        PublicationState::Published => return Err(PublishKeysError::AlreadyPublished),
        PublicationState::Interrupted(pending) => {
            let reached = Reached {
                node_address,
                clock,
            };
            let pending = kept_for_this_node::<_, PublishKeysError>(
                directory, profile, facts.keys, *pending, reached,
            )
            .await?;
            (pending, true)
        }
        PublicationState::Fresh => (
            start(
                directory,
                node_address,
                facts,
                profile,
                profile.check_room_for_publication(one_time_prekeys)?,
                clock,
            )?,
            false,
        ),
    };
    let sent =
        send_publication::<_, PublishKeysError>(directory, profile, facts.keys, clock, pending)
            .await?;
    Ok(PublishedKeys {
        account_id: *facts.account_id.as_bytes(),
        one_time_prekeys_stored: sent.receipt.stored,
        one_time_prekeys_rejected: sent.receipt.rejected,
        device_list_version,
        resumed,
    })
}

/// The profile is the device the linking listed.
fn check_profile(facts: &KeyFacts<'_>, profile: &Profile) -> Result<(), PublishKeysError> {
    let key = profile
        .signer()
        .public_key()
        .map_err(|_| PublishKeysError::NotTheLinkedProfile)?;
    if profile.crypto_device_id() == facts.device_id && key == facts.device_key {
        Ok(())
    } else {
        Err(PublishKeysError::NotTheLinkedProfile)
    }
}

/// Step 2: the node's `DeviceList`, verified, still lists the device. Returns
/// its version. The served bytes are observed first (ADR 0027 section 2.2:
/// after the activation the profile has its anchor, and this fetch is one of
/// the paths of an own list).
async fn verify_listing<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    facts: &KeyFacts<'_>,
    profile: &Profile,
) -> Result<u64, PublishKeysError> {
    let served = match directory
        .fetch_device_list(*facts.account_id.as_bytes())
        .await
    {
        Ok(served) => served,
        Err(TransportError::DirectoryRefused {
            code: ErrorCode::NotFound | ErrorCode::UnknownAccount,
            ..
        }) => return Err(PublishKeysError::ListingNotServed),
        Err(error) => return Err(SdkError::from(error).into()),
    };
    let observed = served.observe_crypto(profile, facts.account_id, facts.keys)?;
    let list =
        VerifiedDeviceList::verify(observed.bytes(), facts.keys, None).map_err(SdkError::from)?;
    if list.version() < facts.listed_version {
        return Err(PublishKeysError::ListingBehind);
    }
    match list.active_device(facts.device_id) {
        Some(device) if *device.key() == facts.device_key => Ok(list.version()),
        _ => Err(PublishKeysError::DeviceNotListed),
    }
}

/// Step 3: sign, write the record, keep the private prekeys. `room` is the
/// proof that the batch fits under the cap, made before any id is drawn.
fn start<N: DirectoryNode>(
    directory: &DirectoryClient<N>,
    node_address: &str,
    facts: &KeyFacts<'_>,
    profile: &Profile,
    room: PublicationRoom,
    clock: &dyn Clock,
) -> Result<PendingPublication, PublishKeysError> {
    let built = build::build(
        facts,
        profile,
        &directory.node_peer_id(),
        node_address,
        room,
        FIRST_VERSION,
        clock,
    )?;
    // The record first, the keys second, the request third: see the table of
    // `profile::pending_publication`.
    profile.keep_publication::<PublishKeysError>(&built.pending, &built.private_prekeys)?;
    Ok(built.pending)
}
