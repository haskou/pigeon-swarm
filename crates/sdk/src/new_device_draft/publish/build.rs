// SPDX-License-Identifier: AGPL-3.0-only
//! Step 3 of the tail: the signed bundle and batch of the linked device, and the
//! private halves that go with them.
//!
//! The construction is `PermittedSigner::linked_device_bundle` and
//! `Profile::signed_first_batch`, over the seed `Linked` lends by reference; the
//! device key stays in the permitted signer of the profile.

use pigeon_core::registration::PublicationRoom;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::prekeys::PrivatePrekeys;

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

/// Signs the bundle at `version` and a batch of the keys `room` allows for the
/// node with `node_peer_id`, reached at `node_address` (kept in the record so a
/// retry that picks another node learns where to go), at the same sequence.
/// The ids of the batch are drawn among those the profile has neither held nor
/// published, and recorded before the batch is sent (ADR 0014 section 2.6 rule
/// 4).
pub(in crate::new_device_draft) fn build(
    facts: &KeyFacts<'_>,
    profile: &Profile,
    node_peer_id: &[u8],
    node_address: &str,
    room: PublicationRoom,
    version: u64,
    clock: &dyn Clock,
) -> Result<Built, SdkError> {
    let mut bundle = profile
        .permitted_signer()?
        .linked_device_bundle(facts.seed, version, clock)?;
    let batch = profile.signed_first_batch(
        room,
        profile.permitted_signer()?,
        &mut bundle.private_prekeys,
        node_peer_id,
        version,
    )?;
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
