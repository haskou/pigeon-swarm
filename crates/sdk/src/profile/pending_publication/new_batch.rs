// SPDX-License-Identifier: AGPL-3.0-only
//! A signed batch of new one-time keys for one node, and the private halves
//! that go with it (ADR 0014 sections 2.6 and 2.9). The exits of a kept
//! publication and the refill of the pool both draw and sign through this
//! module ([`signed_new_batch`], and [`signed_batch_offering`] for a refill
//! that offers held keys again), so the id rule exists once.

use pigeon_core::{
    account::BatchSigner,
    error::CoreError,
    registration::{PublicationRoom, signed_batch},
};
use pigeon_crypto::{account::AccountId, error::DirectoryError, prekeys::PrivateOneTimePrekeys};
use pigeon_proto::directory::{OneTimePrekey, PrekeyBatch};

use crate::{error::SdkError, profile::Profile};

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
/// the batch with the private halves. The ids are claimed before signing (2.6
/// rule 4); nothing is written to the sealed set.
pub(in crate::profile::pending_publication) fn signed_new_batch(
    profile: &Profile,
    account_id: &AccountId,
    batch_for: &BatchFor<'_>,
    held: usize,
) -> Result<(PrekeyBatch, PrivateOneTimePrekeys), SdkError> {
    signed_batch_offering(profile, account_id, batch_for, held, &[])
}

/// As [`signed_new_batch`], with the public halves `again` of held keys in
/// front of the new keys, in order: no key is drawn or made for them. The
/// caller bounds `again` and the new count by the one batch (ADR 0014 section
/// 2.6.1); more is a signing failure.
pub(in crate::profile::pending_publication) fn signed_batch_offering(
    profile: &Profile,
    account_id: &AccountId,
    batch_for: &BatchFor<'_>,
    held: usize,
    again: &[OneTimePrekey],
) -> Result<(PrekeyBatch, PrivateOneTimePrekeys), SdkError> {
    let room = PublicationRoom::up_to(held, batch_for.count);
    let signer = BatchSigner::new(
        account_id,
        profile.signer().interim_auth_key(),
        profile.crypto_device_id(),
    );
    with_claimed_ids(profile, |is_used| {
        signed_batch(
            &signer,
            batch_for.node_peer_id,
            batch_for.sequence,
            again,
            room,
            is_used,
        )
    })
}

/// Runs `build`, which draws one-time prekey ids, with the predicate that
/// claims each id it lets through in the profile before the batch is sent (ADR
/// 0014 section 2.6 rule 4); every signing path goes through here, so the id
/// rule is written once. A store failure in the predicate shows as a failed
/// draw, and the failure itself is returned.
pub(crate) fn with_claimed_ids<T>(
    profile: &Profile,
    build: impl FnOnce(&dyn Fn(u32) -> bool) -> Result<T, CoreError>,
) -> Result<T, SdkError> {
    let claims = profile.prekey_id_claims()?;
    let signed = build(&|id| claims.is_used(id));
    claims.finish()?;
    signed.map_err(SdkError::from)
}

/// A directory-record failure of the crypto layer as the SDK's error.
pub(in crate::profile) fn directory_error(error: DirectoryError) -> SdkError {
    SdkError::Core(CoreError::Directory(error))
}
