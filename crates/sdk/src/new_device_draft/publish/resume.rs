// SPDX-License-Identifier: AGPL-3.0-only
//! The retry after a restart: no [`Linked`](crate::linking::Linked) to call
//! [`publish_new_device_keys`](super::publish_new_device_keys) with, but the
//! profile, its private prekeys and the record of the publication in progress
//! are on disk. The caller opens the profile with the seed and passes it here;
//! what `Linked` stated is read again (ADR 0025 section 2.15):
//! - the account keys come from the node's `IdentityDoc`, verified for the
//!   account the seed derives and pinned to its post-quantum key (ADR 0012
//!   section 2.8, as `begin_recovery`); device id and key are the profile's;
//! - the version floor is the one the activation stored (`linking.listed.v1`):
//!   an older list is refused even if it lists the key
//!   ([`PublishKeysError::ListingBehind`]), and a profile with no such record
//!   is refused ([`PublishKeysError::NotTheLinkedProfile`]).
//!
//! The seed is checked against the profile's account before anything leaves
//! ([`PublishKeysError::SeedNotTheProfileAccount`]).

use pigeon_core::account::seed_account_keys;
use pigeon_crypto::{clock::Clock, seed::Seed};
use pigeon_proto::directory::ErrorCode;

use super::{KeyFacts, PublishKeysError, PublishedKeys, publish_through};
use crate::{
    directory::{DirectoryClient, FetchKind},
    error::{SdkError, TransportError},
    peer::verify_identity_doc,
    port::{DirectoryConnector, NetworkEntry},
    profile::{Profile, ProfileError},
};

/// Publishes the bundle and `one_time_prekeys` one-time prekeys of the device
/// of `profile` after a restart, or finishes the publication a stopped run
/// started (see the module documentation, and
/// [`publish_new_device_keys`](super::publish_new_device_keys) for the order
/// and the retry rules, which are the same).
///
/// # Errors
///
/// [`PublishKeysError`]; `IdentityNotServed` when the node holds no
/// `IdentityDoc` of the account of `seed`. Nothing is sent before the listing
/// is verified.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`ProfileError` is an error enum, not a state: the named variants map and every other one is passed on as it is"
)]
pub(crate) async fn resume_new_device_keys<C: DirectoryConnector>(
    seed: &Seed,
    profile: &Profile,
    connector: &C,
    node_address: &str,
    one_time_prekeys: usize,
    clock: &dyn Clock,
) -> Result<PublishedKeys, PublishKeysError> {
    let own_keys = seed_account_keys(seed).map_err(SdkError::from)?;
    let account_id = *own_keys.account_id();
    profile
        .check_account(&account_id)
        .map_err(|error| match error {
            ProfileError::AccountMismatch => PublishKeysError::SeedNotTheProfileAccount,
            other => PublishKeysError::Profile(other),
        })?;
    let listed_version = profile
        .listing_seen_at_activation()?
        .ok_or(PublishKeysError::NotTheLinkedProfile)?;
    let device_key = profile
        .signer()
        .public_key()
        .map_err(|_| PublishKeysError::NotTheLinkedProfile)?;
    let node = connector
        .connect_directory(NetworkEntry::public(), node_address)
        .await
        .map_err(SdkError::from)?;
    let mut directory = DirectoryClient::new(node);
    let served = match directory
        .fetch_record(FetchKind::IdentityDoc, *account_id.as_bytes())
        .await
    {
        Ok(bytes) => bytes,
        Err(TransportError::DirectoryRefused {
            code: ErrorCode::NotFound | ErrorCode::UnknownAccount,
            ..
        }) => return Err(PublishKeysError::IdentityNotServed),
        Err(error) => return Err(SdkError::from(error).into()),
    };
    let doc = verify_identity_doc(
        &served,
        &account_id,
        Some(own_keys.identity_pq_public_key()),
        None,
    )?;
    let facts = KeyFacts {
        seed,
        account_id: &account_id,
        keys: doc.keys(),
        device_id: profile.crypto_device_id(),
        device_key,
        listed_version,
    };
    publish_through(
        &mut directory,
        node_address,
        &facts,
        profile,
        one_time_prekeys,
        clock,
    )
    .await
}
