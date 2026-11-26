// SPDX-License-Identifier: AGPL-3.0-only
//! Step 3 of the tail: the signed bundle and batch of the linked device, and the
//! private halves that go with them.
//!
//! The same construction as `pigeon_core::recovery::recovery_bundle` and
//! `pigeon_core::registration::one_time_prekey_batch`, over the pieces `Linked`
//! lends (the seed by reference, the profile's device key and registration id)
//! instead of an `Account`, which would need the seed by value.

use pigeon_core::{account::seed_account_keys, error::CoreError};
use pigeon_crypto::{
    clock::Clock,
    device_bundle::sign_device_bundle,
    error::DirectoryError,
    prekey_batch::{PrekeyBatchContent, generate_one_time_prekeys, sign_prekey_batch},
    prekeys::{PrivatePrekeys, generate_static_prekeys_with_registration_id},
};

use super::KeyFacts;
use crate::{
    error::SdkError,
    profile::{Profile, pending_publication::PendingPublication},
};

/// What step 3 keeps and step 4 sends.
pub(in crate::new_device_draft) struct Built {
    /// The signed messages and the node the batch is signed for.
    pub(in crate::new_device_draft) pending: PendingPublication,
    /// The private halves of the bundle's prekeys and of the batch.
    pub(in crate::new_device_draft) private_prekeys: PrivatePrekeys,
}

fn directory_error(error: DirectoryError) -> SdkError {
    SdkError::Core(CoreError::Directory(error))
}

/// Signs the bundle at `version` and a batch of `one_time_prekeys` keys for the
/// node with `node_peer_id`, reached at `node_address` (kept in the record so a
/// retry that picks another node learns where to go), at the same sequence. The ids of the batch are
/// drawn among those the profile has neither held nor published, and recorded
/// before the batch is sent (ADR 0014 section 2.6 rule 4).
pub(in crate::new_device_draft) fn build(
    facts: &KeyFacts<'_>,
    profile: &Profile,
    (node_peer_id, node_address): (&[u8], &str),
    one_time_prekeys: usize,
    version: u64,
    clock: &dyn Clock,
) -> Result<Built, SdkError> {
    let identity = facts.seed.identity()?;
    let device_key = profile.device().auth_key();
    let (public, mut private_prekeys) = generate_static_prekeys_with_registration_id(
        &identity,
        facts.device_id,
        profile.device().registration_id(),
        clock,
    )?;
    // The own keys of the seed pair, never the keys of a served document.
    let own_keys = seed_account_keys(facts.seed)?;
    let bundle =
        sign_device_bundle(device_key, &own_keys, version, &public).map_err(directory_error)?;
    let claims = profile.prekey_id_claims()?;
    let drawn = generate_one_time_prekeys(one_time_prekeys, &|id| claims.is_used(id));
    // A store failure inside the predicate shows up as a failed draw; the
    // failure itself is the better error.
    claims.finish()?;
    let (public_one_time, private_one_time) = drawn.map_err(directory_error)?;
    let batch = sign_prekey_batch(
        device_key,
        node_peer_id,
        PrekeyBatchContent {
            account_id: facts.account_id,
            device_id: facts.device_id,
            sequence: version,
            one_time_prekeys: public_one_time,
        },
    )
    .map_err(directory_error)?;
    private_prekeys.add_one_time_prekeys(private_one_time)?;
    Ok(Built {
        pending: PendingPublication::new(
            node_peer_id.to_vec(),
            node_address.to_owned(),
            bundle,
            batch,
        ),
        private_prekeys,
    })
}
