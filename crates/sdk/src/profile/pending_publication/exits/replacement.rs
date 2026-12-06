// SPDX-License-Identifier: AGPL-3.0-only
//! The replacement batch of both exits and the one transaction that writes it
//! (ADR 0014 sections 2.6 and 2.9; section 8, decision row "Re-sign window and
//! publication exits: values"): a fresh batch of new one-time keys, never the
//! kept public keys, and one write of the record, the counter, the sealed set,
//! the retired ids of the replaced batch and, for a move, the end of the first
//! refusal.

use pigeon_crypto::{
    error::DirectoryError, identity_records::AccountKeys, prekeys::PrivatePrekeys,
};
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::{
    error::{PrekeyError, StoreError},
    private_prekeys::HeldPrekeys,
};
use zeroize::Zeroizing;

use super::{BatchFor, publication_changed};
use crate::{
    error::SdkError,
    profile::{
        Profile, ProfileError,
        pending_publication::{
            PendingPublication, RECORD_NAME, first_refusal,
            new_batch::{directory_error, signed_new_batch},
            retired::StoredRetired,
            signed_floor::StoredFloor,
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
) -> Result<HeldPrekeys, ProfileError> {
    profile
        .vault
        .sealed_prekeys(
            &profile.database,
            profile.signer().registration_id(),
            profile.crypto_device_id(),
        )?
        .ok_or(ProfileError::PublicationChanged)
}

/// A batch of new one-time keys as `batch_for` says, and the sealed set `held`
/// with their private halves added. The count is the one asked or the room
/// under the cap of held private keys, whichever is smaller. The ids are
/// claimed before the transaction (a burned id is safe, 2.6 rule 4). `keys`
/// are the account keys of the exit: those of another account are refused with
/// [`DirectoryError::WrongAccount`] before an id is drawn.
pub(in crate::profile::pending_publication::exits) fn fresh_batch(
    profile: &Profile,
    keys: &AccountKeys,
    batch_for: &BatchFor<'_>,
    held: HeldPrekeys,
) -> Result<(PrekeyBatch, HeldSet), SdkError> {
    if keys.account_id() != profile.account_id() {
        return Err(directory_error(DirectoryError::WrongAccount));
    }
    let held_count = held.prekeys.one_time_prekey_ids().len();
    let (batch, private) = signed_new_batch(profile, batch_for, held_count)?;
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
/// `signed`, the counter is raised, the sealed set takes the new private keys,
/// the one-time ids of the replaced batch are retired at stamp 0 (only those
/// the set holds; `retired` was read before any signature), and a move clears
/// the first refusal. A lost compare-and-swap rolls all back.
pub(in crate::profile::pending_publication::exits) fn write(
    profile: &Profile,
    kept: &PendingPublication,
    signed: &PendingPublication,
    stored: &StoredFloor,
    retired: &StoredRetired,
    held: &HeldSet,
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
    let held_ids = held.prekeys.one_time_prekey_ids();
    let retired_list = retired.list.with_added(&replaced, &held_ids);
    let retired_record = StoredRetired::encoded(&retired_list)?;
    // The replaced keys are retired now, so the ledger drops them and takes the
    // new batch.
    let keep = retired_list.unretired(held_ids);
    let (ledger_store, ledger) =
        profile.ledger_with_signed_batch(&keep, &signed.node_peer_id, &signed.batch)?;
    profile
        .database
        .transaction(|transaction| {
            if !transaction.replace_if(RECORD_NAME, &old_record, &new_record)? {
                return Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged));
            }
            stored.raise_in(transaction, signed.signed_floor())?;
            profile.vault.replace_prekeys_in(
                transaction,
                profile.signer().registration_id(),
                profile.crypto_device_id(),
                &held.sealed,
                &held.prekeys,
            )?;
            retired.write_in(transaction, retired_record.as_deref())?;
            ledger_store.write_in(transaction, ledger.as_deref())?;
            if exit == Exit::Move {
                first_refusal::clear_in(transaction)?;
            }
            Ok(())
        })
        .map_err(publication_changed)
}
