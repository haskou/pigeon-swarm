// SPDX-License-Identifier: AGPL-3.0-only
//! A signed batch of new one-time keys for one node, and the private halves
//! that go with it (ADR 0014 sections 2.6 and 2.9). The exits of a kept
//! publication and the refill of the pool both draw and sign through this
//! module ([`signed_new_batch`], and [`signed_batch_offering`] for a refill
//! that offers held keys again), so the id rule exists once.

use pigeon_core::{
    error::CoreError,
    registration::{DrawnPrekeys, PublicationRoom, draw_one_time_prekeys},
};
use pigeon_crypto::{error::DirectoryError, prekeys::PrivateOneTimePrekeys};
use pigeon_proto::directory::{OneTimePrekey, PrekeyBatch};

use crate::{
    error::{CoreCause, SdkError},
    profile::{Profile, capability::BatchOrder},
};

/// What a new batch is made for: the node it is signed for, how many keys and
/// its sequence. A count of 0 is a valid batch (ADR 0014 section 2.6 rule 5).
#[derive(Clone, Copy)]
pub(in crate::profile::pending_publication) struct BatchFor<'a> {
    /// The peer id of the node the batch is signed for.
    pub(in crate::profile::pending_publication) node_peer_id: &'a [u8],
    /// How many keys are wanted: the batch makes as many as the cap of held
    /// private keys leaves room for (`PublicationRoom::up_to`), at most this.
    pub(in crate::profile::pending_publication) count: usize,
    /// The sequence of the batch.
    pub(in crate::profile::pending_publication) sequence: u64,
}

/// Draws up to `batch_for.count` one-time keys, as many as the cap leaves room
/// for a device holding `held` private keys, with random ids it never held or
/// published, signs their public halves for the node of `batch_for` and returns
/// the batch with the private halves. The ids are claimed, durably, before
/// signing (2.6 rule 4); nothing is written to the sealed set. A removed device
/// claims no id and signs nothing.
pub(in crate::profile::pending_publication) fn signed_new_batch(
    profile: &Profile,
    batch_for: &BatchFor<'_>,
    held: usize,
) -> Result<(PrekeyBatch, PrivateOneTimePrekeys), SdkError> {
    signed_batch_offering(profile, batch_for, held, &[])
}

/// As [`signed_new_batch`], with the public halves `again` of held keys in
/// front of the new keys, in order: no key is drawn or made for them. The
/// caller bounds `again` and the new count by the one batch (ADR 0014 section
/// 2.6.1); more is a signing failure.
pub(in crate::profile::pending_publication) fn signed_batch_offering(
    profile: &Profile,
    batch_for: &BatchFor<'_>,
    held: usize,
    again: &[OneTimePrekey],
) -> Result<(PrekeyBatch, PrivateOneTimePrekeys), SdkError> {
    // The refusal of a removed device comes before any id is claimed.
    let signer = profile.permitted_signer()?;
    let drawn = draw_claimed(
        profile,
        PublicationRoom::up_to(held, batch_for.count),
        again,
    )?;
    let order = BatchOrder {
        node_peer_id: batch_for.node_peer_id,
        sequence: batch_for.sequence,
    };
    Ok(signer.prekey_batch(order, drawn)?)
}

/// Draws the keys `room` was made for, behind the held keys `again`, and claims
/// their ids in the profile (ADR 0014 section 2.6 rule 4): every signing path
/// draws through here, so the id rule is written once. The drawn keys are
/// returned only once every claim is durable, in one store transaction, so no
/// key is signed before its id is recorded. A store failure while claiming is
/// returned and records nothing.
pub(crate) fn draw_claimed(
    profile: &Profile,
    room: PublicationRoom,
    again: &[OneTimePrekey],
) -> Result<DrawnPrekeys, SdkError> {
    profile
        .prekey_id_claims()?
        .claimed(|is_used| draw_one_time_prekeys(room, again, is_used))
}

/// A directory-record failure of the crypto layer as the SDK's error.
pub(in crate::profile) fn directory_error(error: DirectoryError) -> SdkError {
    SdkError::Core(CoreCause(CoreError::Directory(error)))
}
