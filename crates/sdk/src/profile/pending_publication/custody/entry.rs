// SPDX-License-Identifier: AGPL-3.0-only
//! The ledger entries of the paths that sign a batch outside a refill: the
//! creation of the identity, the keep of a publication, and the re-sign or the
//! move of a kept one. Each writes the entry of its batch before the keys are
//! sealed or in the transaction that seals them, so the ledger always holds
//! every key the profile can hold; a key the profile does not hold is pruned at
//! the next read.

use pigeon_crypto::prekeys::PrivatePrekeys;
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::private_prekeys::keep_in;

use super::{CustodyBatch, Ledger, StoredLedger};
use crate::profile::{Profile, ProfileError, wall_clock::unix_seconds};

impl Profile {
    /// The Unix second on the wall clock of this profile, or 0 when it gives no
    /// time: 0 stamps nothing and never makes a node silent.
    pub(in crate::profile::pending_publication) fn custody_time(&self) -> u64 {
        unix_seconds(&*self.wall_clock).unwrap_or(0)
    }

    /// The ledger with `batch` added for `node_peer_id`, pruned to `keep`, and
    /// its encoding: what the writer puts in its own transaction. A batch of no
    /// keys has no entry.
    ///
    /// # Errors
    /// The damaged-record error for a stored ledger that is not exactly what
    /// the SDK writes, and for a batch the ledger refuses.
    pub(in crate::profile::pending_publication) fn ledger_with_signed_batch(
        &self,
        keep: &[u32],
        node_peer_id: &[u8],
        batch: &PrekeyBatch,
    ) -> Result<(StoredLedger, Option<Vec<u8>>), ProfileError> {
        let stored = StoredLedger::read(&self.database, keep)?;
        let mut ledger = stored.ledger.clone();
        if !batch.one_time_prekeys.is_empty() {
            ledger = ledger.with_batch(
                node_peer_id,
                self.custody_time(),
                CustodyBatch {
                    sequence: batch.sequence,
                    ids: batch.one_time_prekeys.iter().map(|key| key.id).collect(),
                    confirmed: false,
                    signed: None,
                },
            )?;
        }
        let encoded = StoredLedger::encoded(&ledger)?;
        Ok((stored, encoded))
    }

    /// Seals and keeps `prekeys`, the private halves of the first batch of a
    /// device, signed for `node_peer_id`, together with the ledger entry of that
    /// batch, in one transaction: a profile that already holds a set refuses with
    /// [`pigeon_store::error::PrekeyError::PrivatePrekeysAlreadyHeld`] and the ledger is left as it
    /// was. The ledger is pruned to the keys now held, which are these.
    ///
    /// # Errors
    /// [`pigeon_store::error::PrekeyError::PrivatePrekeysAlreadyHeld`] as [`ProfileError::Store`];
    /// [`ProfileError::PublicationChanged`] when another handle wrote the ledger
    /// meanwhile; as [`Self::ledger_with_signed_batch`]; the store's.
    pub(crate) fn keep_first_keys(
        &self,
        prekeys: &PrivatePrekeys,
        node_peer_id: &[u8],
        batch: &PrekeyBatch,
    ) -> Result<(), ProfileError> {
        let keep = prekeys.one_time_prekey_ids();
        let (stored, encoded) = self.ledger_with_signed_batch(&keep, node_peer_id, batch)?;
        self.database
            .transaction(|transaction| {
                keep_in(transaction, &self.root_key, prekeys)?;
                stored.write_in(transaction, encoded.as_deref())
            })
            .map_err(super::super::exits::publication_changed)
    }
}

impl Ledger {
    /// The ids of the ledger, in the order of its nodes and batches.
    #[cfg(test)]
    pub(in crate::profile::pending_publication) fn all_ids(&self) -> Vec<u32> {
        self.nodes()
            .iter()
            .flat_map(|node| {
                node.batches
                    .iter()
                    .flat_map(|batch| batch.ids.iter().copied())
            })
            .collect()
    }
}
