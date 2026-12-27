// SPDX-License-Identifier: AGPL-3.0-only
//! The first publication of a linked device's bundle and one-time prekeys,
//! kept so that a stop in the middle can be finished (ADR 0025 section 2.8.5;
//! ADR 0014 sections 2.6.1 and 2.9.1), and the pool of one-time keys that
//! builds on it: `refill`, `custody` (the ledger), `retired`.
//!
//! `XEdDSA` signatures are randomized: a node answers `STALE` to other bytes at
//! the same version, so the exact signed bytes and the peer id of the node are
//! written before anything is sent, and a retry sends them again. The record
//! holds public data only. [`Profile::publication_state`] reads record and
//! private keys: no/no `Fresh`; record only `Fresh` (the record is replaced);
//! both `Interrupted` (send the same bytes again); keys only `Published`. The
//! linking tail and the recovery write through [`Profile::keep_publication`]
//! and send through [`send_publication`]. The batch is signed for one node
//! (2.6.1 rule 3); the exits are in `exits`, the layout in `record`. `prekeys`
//! imports this module; this module never imports `prekeys`.
//!
//! The first publication of a new identity keeps the same record, in one transaction with its
//! records, the counter, the sealed private halves and the ledger entry (`first_keep`), and
//! deletes it only after the node served the records back. [`Profile::first_publication`] reads
//! at every open whether the first records were never signed, are unconfirmed or are confirmed
//! (`first_state`); an unconfirmed one is sent again by the identity module `first_resend`.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_crypto::{clock::Clock, prekeys::PrivatePrekeys};
use pigeon_store::{
    database::Transaction,
    error::{PrekeyError, StoreError},
};
use zeroize::Zeroizing;

use super::{Profile, ProfileError, wall_clock::unix_seconds};
use crate::error::SdkError;

mod custody;
pub(in crate::profile) mod exits;
pub(in crate::profile) mod first_keep;
pub(in crate::profile) mod first_refusal;
pub(in crate::profile) mod first_state;
pub(in crate::profile) mod new_batch;
#[cfg(test)]
mod not_formatted;
mod record;
mod refill;
pub(in crate::profile) mod retired;
mod send;
pub(in crate::profile) mod signed_floor;

pub(crate) use exits::{DeviceNotListed, ForAnotherNode, Reached, kept_for_this_node};
pub(crate) use first_keep::{FirstKeep, kept_publication_failure};
pub use first_state::FirstPublication;
pub(crate) use new_batch::draw_claimed;
#[cfg(test)]
use pigeon_core::registration::{FIRST_VERSION, resign::SignedFloor};
pub(crate) use record::PendingPublication;
pub(crate) use refill::Refill;
#[cfg(test)]
pub(crate) use refill::{is_marked_resent, ledgered_ids, plant_published_node, retired_ids};
pub(crate) use send::send_publication;
use signed_floor::StoredFloor;

/// The name of the record in the database. Crate-visible so that a test can
/// damage the record by its name.
pub(crate) const RECORD_NAME: &str = "publication.pending.v1";

/// Where a profile stands on the publication of its bundle.
#[derive(Debug)]
pub(crate) enum PublicationState {
    /// Nothing was sent: make the bundle and the batch.
    Fresh,
    /// The keys are kept and a request may have left: send these again.
    /// Boxed: the two signed messages are over 500 bytes.
    Interrupted(Box<PendingPublication>),
    /// The node took both messages.
    Published,
}

/// What a write of a publication record reads before its transaction: the
/// encoded record, the stored bytes it replaces and the signed counter, so the
/// write is a compare-and-swap of exactly what was read.
pub(in crate::profile) struct PendingWrite {
    record: Vec<u8>,
    stored: Option<Zeroizing<Vec<u8>>>,
    floor: StoredFloor,
}

impl PendingWrite {
    /// Reads what the write of `pending` replaces. Errors: `StoredRecordMalformed`
    /// for a `pending` that does not encode or a damaged counter, `RecordMissing`
    /// for a stored publication record with no counter, the store's.
    pub(in crate::profile) fn read(
        profile: &Profile,
        pending: &PendingPublication,
    ) -> Result<Self, ProfileError> {
        let record = pending.encode()?;
        let stored = profile.database.get(RECORD_NAME)?;
        let replaced = stored.as_deref().map(Vec::as_slice);
        let floor = StoredFloor::read_for_keep(profile, replaced)?;
        Ok(Self {
            record,
            stored,
            floor,
        })
    }

    /// Writes the record, clears the first refusal (a new record never inherits
    /// the timer of the one it replaces) and raises the counter, inside
    /// `transaction`. Errors: `PrivatePrekeysChanged` when another write won.
    pub(in crate::profile) fn put_in(
        &self,
        transaction: &Transaction<'_>,
        pending: &PendingPublication,
    ) -> Result<(), StoreError> {
        let written = match &self.stored {
            Some(old) => transaction.replace_if(RECORD_NAME, old, &self.record)?,
            None => transaction.put_if_absent(RECORD_NAME, &self.record)?,
        };
        if !written {
            return Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged));
        }
        first_refusal::clear_in(transaction)?;
        self.floor.raise_in(transaction, pending.signed_floor())
    }
}

impl Profile {
    /// Where this profile stands on the publication of its bundle (the table of
    /// the module documentation). Errors: `StoredRecordMalformed` for a record
    /// that is not exactly what [`Profile::keep_publication`] writes,
    /// [`ProfileError::Store`].
    pub(crate) fn publication_state(&self) -> Result<PublicationState, ProfileError> {
        let record = self.database.get(RECORD_NAME)?;
        let held = self
            .vault
            .private_prekeys(
                &self.database,
                self.signer.registration_id(),
                self.device_id,
            )?
            .is_some();
        match (record, held) {
            (None, false) => Ok(PublicationState::Fresh),
            (None, true) => Ok(PublicationState::Published),
            (Some(record), held) => {
                let pending = PendingPublication::decode(&record)?;
                Ok(if held {
                    PublicationState::Interrupted(Box::new(pending))
                } else {
                    PublicationState::Fresh
                })
            }
        }
    }

    /// Keeps a publication before its first request: the record of `pending`,
    /// then the sealed `private_prekeys`, in this order (module documentation).
    /// If the keys cannot be kept the record stays and reads stale, or
    /// `Interrupted` beside a set held already; keep only while no set is held.
    /// `E` is the caller's error type.
    pub(crate) fn keep_publication<E>(
        &self,
        pending: &PendingPublication,
        private_prekeys: &PrivatePrekeys,
    ) -> Result<(), E>
    where
        E: From<ProfileError> + From<StoreError>,
    {
        self.write_pending_publication(pending)?;
        // The keys and their ledger entry are one transaction, so a set that is
        // already held refuses the keep and leaves the ledger as it was.
        self.keep_first_keys(private_prekeys, &pending.node_peer_id, &pending.batch)?;
        Ok(())
    }

    /// Writes `pending`, replacing a stale record, raises the signed counter
    /// (`publication.signed.v1`) and clears the first refusal in one
    /// transaction, so a signed value is never kept above the counter. Errors:
    /// those of [`PendingWrite::read`], `PublicationChanged` when another write
    /// won.
    fn write_pending_publication(&self, pending: &PendingPublication) -> Result<(), ProfileError> {
        let write = PendingWrite::read(self, pending)?;
        self.database
            .transaction(|transaction| write.put_in(transaction, pending))
            .map_err(exits::publication_changed)
    }

    /// Writes the record alone, standing for a stop between the two writes of
    /// [`Profile::keep_publication`]; tests only.
    #[cfg(test)]
    pub(crate) fn keep_pending_publication(
        &self,
        pending: &PendingPublication,
    ) -> Result<(), ProfileError> {
        self.write_pending_publication(pending)
    }

    /// The stored bytes of the publication record, for a test that compares the
    /// state before and after a call. Errors: [`ProfileError::Store`] when the
    /// record cannot be read.
    #[cfg(test)]
    pub(crate) fn stored_publication_record(&self) -> Result<Option<Vec<u8>>, ProfileError> {
        Ok(self.database.get(RECORD_NAME)?.map(|bytes| bytes.to_vec()))
    }

    /// The stored bytes of the signed counter (`publication.signed.v1`), for a
    /// test that states its layout and compares the state before and after a
    /// call. Errors: [`ProfileError::Store`] when the record cannot be read.
    #[cfg(test)]
    pub(crate) fn stored_signed_floor_record(&self) -> Result<Option<Vec<u8>>, ProfileError> {
        Ok(self
            .database
            .get(signed_floor::SIGNED_FLOOR_RECORD_NAME)?
            .map(|bytes| bytes.to_vec()))
    }

    /// Writes the signed counter of a first bundle and batch when the profile
    /// has none, for a fixture that seals keys without keeping a publication:
    /// the product never holds the one without the other. Errors: the store's.
    #[cfg(test)]
    pub(in crate::profile) fn plant_first_counter(&self) -> Result<(), StoreError> {
        let first = SignedFloor {
            bundle_version: FIRST_VERSION,
            batch_sequence: FIRST_VERSION,
        };
        self.database
            .put_if_absent(signed_floor::SIGNED_FLOOR_RECORD_NAME, &first.encode())?;
        Ok(())
    }
}

/// The Unix seconds of `clock` as the stamp of a record of this module. Errors:
/// [`SdkError::ClockUnusable`] for a time at or before 1970, since the stamp 0
/// means "not yet published" (`retired`); [`unix_seconds`] does not refuse 0.
pub(in crate::profile) fn publication_stamp_seconds(clock: &dyn Clock) -> Result<u64, SdkError> {
    unix_seconds(clock)
        .ok()
        .filter(|seconds| *seconds != 0)
        .ok_or(SdkError::ClockUnusable)
}

#[cfg(test)]
mod tests;
