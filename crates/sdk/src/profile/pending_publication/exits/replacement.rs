// SPDX-License-Identifier: AGPL-3.0-only
//! The replacement batch of both exits and the one transaction that writes it
//! (ADR 0014 sections 2.6 and 2.9; spec section 1, decision row "Re-sign window
//! and publication exits"): a fresh batch of new one-time keys, never the kept
//! public keys, and one write of the record, the counter, the sealed set, the
//! retired ids of the replaced batch and, for a move, the end of the first
//! refusal.

use pigeon_crypto::{
    identity_records::AccountKeys,
    prekey_batch::{PrekeyBatchContent, generate_one_time_prekeys, sign_prekey_batch},
    prekeys::{MAX_HELD_ONE_TIME_PREKEYS, PrivatePrekeys},
};
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::{
    error::{PrekeyError, StoreError},
    private_prekeys,
};
use zeroize::Zeroizing;

use super::{directory_error, publication_changed};
use crate::{
    error::SdkError,
    profile::{
        Profile, ProfileError,
        pending_publication::{
            PendingPublication, RECORD_NAME, first_refusal,
            retired::StoredRetired,
            signed_floor::{SignedFloor, StoredFloor},
        },
    },
};

/// The private halves of the sealed set after a re-sign, with the stored bytes
/// they were read from.
pub(in crate::profile::pending_publication::exits) struct HeldSet {
    /// The opened set, with the new private halves added.
    pub(in crate::profile::pending_publication::exits) prekeys: PrivatePrekeys,
    /// The stored bytes the set was read from, which the write compares.
    pub(in crate::profile::pending_publication::exits) sealed: Zeroizing<Vec<u8>>,
}

/// The sealed set of private prekeys as it stands, with the bytes it was read
/// from. A profile that holds none is not the one that kept the publication.
pub(in crate::profile::pending_publication::exits) fn held_prekeys(
    profile: &Profile,
) -> Result<private_prekeys::HeldPrekeys, ProfileError> {
    private_prekeys::load_with_seal(
        &profile.database,
        &profile.root_key,
        profile.device().registration_id(),
        profile.device_id(),
    )?
    .ok_or(ProfileError::PublicationChanged)
}

/// What a fresh batch is made for: the node it is signed for, the count asked
/// (the kept batch's) and its sequence.
pub(in crate::profile::pending_publication::exits) struct BatchFor<'a> {
    /// The peer id of the node the batch is signed for.
    pub(in crate::profile::pending_publication::exits) node_peer_id: &'a [u8],
    /// How many keys are asked; the room under the cap may be less.
    pub(in crate::profile::pending_publication::exits) count: usize,
    /// The sequence of the batch.
    pub(in crate::profile::pending_publication::exits) sequence: u64,
}

/// A batch of new one-time keys as `batch_for` says, and the sealed set `held`
/// with their private halves added. The ids are claimed before the transaction
/// (a burned id is safe, 2.6 rule 4).
pub(in crate::profile::pending_publication::exits) fn fresh_batch(
    profile: &Profile,
    keys: &AccountKeys,
    batch_for: &BatchFor<'_>,
    held: private_prekeys::HeldPrekeys,
) -> Result<(PrekeyBatch, HeldSet), SdkError> {
    let room = MAX_HELD_ONE_TIME_PREKEYS.saturating_sub(held.prekeys.one_time_prekey_ids().len());
    let count = batch_for.count.min(room);
    let claims = profile.prekey_id_claims()?;
    let drawn = generate_one_time_prekeys(count, &|id| claims.is_used(id));
    // A store failure inside the predicate shows up as a failed draw; the
    // failure itself is the better error.
    claims.finish()?;
    let (public, private) = drawn.map_err(directory_error)?;
    let batch = sign_prekey_batch(
        profile.device().auth_key(),
        batch_for.node_peer_id,
        PrekeyBatchContent {
            account_id: keys.account_id(),
            device_id: profile.device_id(),
            sequence: batch_for.sequence,
            one_time_prekeys: public,
        },
    )
    .map_err(directory_error)?;
    let mut prekeys = held.prekeys;
    prekeys.add_one_time_prekeys(private)?;
    Ok((
        batch,
        HeldSet {
            prekeys,
            sealed: held.sealed,
        },
    ))
}

/// Which exit a write is the transaction of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::profile::pending_publication::exits) enum Exit {
    /// O2: a re-sign after a `STALE` answer. The first refusal of another node
    /// stays, so a kept node that answers `STALE` cannot restart the 24 hours.
    Resign,
    /// O1: the move to another node, which ends the first refusal.
    Move,
}

/// The one transaction of a re-sign or a move: the record `kept` becomes
/// `signed`, the counter is raised to what `signed` holds, the sealed set takes
/// the new private keys, the one-time ids of the replaced batch are retired at
/// stamp 0 (only those the set holds; `retired` is the list read before any
/// signature), and a move clears the first refusal. A lost compare-and-swap
/// rolls all of it back.
pub(in crate::profile::pending_publication::exits) fn write(
    profile: &Profile,
    kept: &PendingPublication,
    signed: &PendingPublication,
    (stored, retired, held): (&StoredFloor, &StoredRetired, &HeldSet),
    exit: Exit,
) -> Result<(), ProfileError> {
    let old_record = kept.encode()?;
    let new_record = signed.encode()?;
    let replaced: Vec<u32> = kept
        .batch
        .one_time_prekeys
        .iter()
        .map(|key| key.id)
        .collect();
    let retired_record = StoredRetired::encoded(
        &retired
            .list
            .with_added(&replaced, &held.prekeys.one_time_prekey_ids()),
    )?;
    profile
        .database
        .transaction(|transaction| {
            if !transaction.replace_if(RECORD_NAME, &old_record, &new_record)? {
                return Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged));
            }
            stored.raise_in(transaction, SignedFloor::of(signed))?;
            private_prekeys::replace_in(
                transaction,
                &profile.root_key,
                profile.device().registration_id(),
                profile.device_id(),
                &held.sealed,
                &held.prekeys,
            )?;
            retired.write_in(transaction, retired_record.as_deref())?;
            if exit == Exit::Move {
                first_refusal::clear_in(transaction)?;
            }
            Ok(())
        })
        .map_err(publication_changed)
}
