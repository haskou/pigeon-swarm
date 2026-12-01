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
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_crypto::{
    clock::Clock, device::DeviceId, prekeys::PrivatePrekeys, registration_id::RegistrationId,
};
use pigeon_store::{
    database::Database,
    error::{PrekeyError, StoreError},
};

use super::{Profile, ProfileError, capability::Vault, wall_clock::unix_seconds};
use crate::error::SdkError;

mod custody;
pub(in crate::profile) mod exits;
pub(in crate::profile) mod first_refusal;
pub(in crate::profile) mod new_batch;
#[cfg(test)]
mod not_formatted;
mod record;
mod refill;
pub(in crate::profile) mod retired;
mod send;
pub(in crate::profile) mod signed_floor;

pub(crate) use exits::{DeviceNotListed, ForAnotherNode, Reached, kept_for_this_node};
pub(crate) use new_batch::with_claimed_ids;
use pigeon_core::registration::resign::SignedFloor;
pub(crate) use record::PendingPublication;
pub(crate) use refill::Attempt;
#[cfg(test)]
pub(crate) use refill::{RefillError, ledgered_ids, plant_published_node, retired_ids};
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
                self.device.registration_id(),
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
    /// `StoredRecordMalformed`, `PublicationChanged` when another write won,
    /// the store's.
    fn write_pending_publication(&self, pending: &PendingPublication) -> Result<(), ProfileError> {
        let record = pending.encode()?;
        let stored_record = self.database.get(RECORD_NAME)?;
        let floor = StoredFloor::read(self, SignedFloor::NOTHING)?;
        self.database
            .transaction(|transaction| {
                let written = match &stored_record {
                    Some(old) => transaction.replace_if(RECORD_NAME, old, &record)?,
                    None => transaction.put_if_absent(RECORD_NAME, &record)?,
                };
                if !written {
                    return Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged));
                }
                // A new record never inherits the timer of the one it replaces.
                first_refusal::clear_in(transaction)?;
                floor.raise_in(transaction, pending.signed_floor())
            })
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
}

/// The Unix seconds of `clock` as the stamp of a record of this module. Errors:
/// [`SdkError::ClockUnusable`] for a time at or before 1970, since the stamp 0
/// means "not yet published" (`retired`); [`unix_seconds`] does not refuse 0.
pub(in crate::profile) fn stamp_seconds(clock: &dyn Clock) -> Result<u64, SdkError> {
    unix_seconds(clock)
        .ok()
        .filter(|seconds| *seconds != 0)
        .ok_or(SdkError::ClockUnusable)
}

/// Wipes the retired one-time prekeys whose 30 days have passed at `clock`
/// (`retired`); called by `Profile::settle_prekey_custody` after the open's
/// reads and refills, when every held id is a used id. Errors: a damaged list,
/// `PublicationChanged`, or the sealed-set errors; nothing is wiped.
pub(super) fn wipe_retired_prekeys(
    database: &Database,
    (vault, registration_id, device_id): (&Vault, RegistrationId, DeviceId),
    clock: &dyn Clock,
) -> Result<(), ProfileError> {
    retired::wipe_due(
        database,
        &retired::WipedDevice {
            vault,
            registration_id,
            device_id,
        },
        clock,
    )
}

#[cfg(test)]
mod tests;
