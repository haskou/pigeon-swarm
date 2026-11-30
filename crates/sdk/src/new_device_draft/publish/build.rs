// SPDX-License-Identifier: AGPL-3.0-only
//! Step 3 of the tail: the signed bundle and batch of the linked device, and the
//! private halves that go with them.
//!
//! The construction is `pigeon_core::recovery::recovery_bundle` and
//! `pigeon_core::registration::one_time_prekey_batch`, over the pieces `Linked`
//! lends (the seed by reference, the profile's device key and registration id).

use pigeon_core::{
    account::{BatchSigner, SigningDevice},
    recovery::recovery_bundle,
    registration::one_time_prekey_batch,
};
use pigeon_crypto::clock::Clock;
use pigeon_crypto::prekeys::PrivatePrekeys;

use super::KeyFacts;
use crate::{
    error::SdkError,
    profile::{
        Profile,
        pending_publication::{PendingPublication, with_claimed_ids},
    },
};

/// What step 3 keeps and step 4 sends.
pub(in crate::new_device_draft) struct Built {
    /// The signed messages and the node the batch is signed for.
    pub(in crate::new_device_draft) pending: PendingPublication,
    /// The private halves of the bundle's prekeys and of the batch.
    pub(in crate::new_device_draft) private_prekeys: PrivatePrekeys,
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
    let device_key = profile.device().auth_key();
    let device = SigningDevice::new(
        facts.seed,
        device_key,
        facts.device_id,
        profile.device().registration_id(),
    )?;
    let mut bundle = recovery_bundle(&device, version, clock)?;
    let signer = BatchSigner::new(facts.account_id, device_key, facts.device_id);
    let batch = with_claimed_ids(profile, |is_used| {
        one_time_prekey_batch(
            &signer,
            &mut bundle.private_prekeys,
            node_peer_id,
            version,
            one_time_prekeys,
            is_used,
        )
    })?;
    Ok(Built {
        pending: PendingPublication::new(
            node_peer_id.to_vec(),
            node_address.to_owned(),
            bundle.device_bundle,
            batch,
        ),
        private_prekeys: bundle.private_prekeys,
    })
}
