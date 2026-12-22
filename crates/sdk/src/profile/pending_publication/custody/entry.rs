// SPDX-License-Identifier: AGPL-3.0-only
//! The ledger entries of the paths that sign a batch outside a refill: the
//! creation of the identity, the keep of a publication, and the re-sign or the
//! move of a kept one. Each writes the entry of its batch before the keys are
//! sealed or in the transaction that seals them, so the ledger always holds
//! every key the profile can hold; a key the profile does not hold is pruned at
//! the next read.

use pigeon_core::registration::custody::CustodyBatch;
use pigeon_crypto::prekeys::PrivatePrekeys;
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::{database::Transaction, error::StoreError};

use super::{StoredLedger, refused};
use crate::profile::{Profile, ProfileError};

impl Profile {
    /// The ledger with `batch` added for `node_peer_id`, pruned to `keep`, and
    /// its encoding, which the writer puts in its own transaction; a batch of
    /// no keys has no entry. Errors: a stored ledger that is not exactly what
    /// the SDK writes.
    pub(in crate::profile::pending_publication) fn ledger_with_signed_batch(
        &self,
        keep: &[u32],
        node_peer_id: &[u8],
        batch: &PrekeyBatch,
    ) -> Result<(StoredLedger, Option<Vec<u8>>), ProfileError> {
        let stored = StoredLedger::read(&self.database, keep)?;
        let mut ledger = stored.ledger.clone();
        if !batch.one_time_prekeys.is_empty() {
            ledger = ledger
                .with_batch(
                    node_peer_id,
                    self.stamp_seconds(),
                    CustodyBatch {
                        sequence: batch.sequence,
                        ids: batch.one_time_prekeys.iter().map(|key| key.id).collect(),
                        confirmed: false,
                        signed: None,
                        resent: false,
                    },
                )
                .map_err(refused)?;
        }
        let encoded = StoredLedger::encoded(&ledger)?;
        Ok((stored, encoded))
    }

    /// Seals and keeps `prekeys`, the private halves of a device's first batch
    /// signed for `node_peer_id`, with the batch's ledger entry in one
    /// transaction; a profile that already holds a set refuses with
    /// `PrivatePrekeysAlreadyHeld` and the ledger is untouched. Errors also:
    /// `PublicationChanged`, a refused batch, the store's.
    pub(crate) fn keep_first_keys(
        &self,
        prekeys: &PrivatePrekeys,
        node_peer_id: &[u8],
        batch: &PrekeyBatch,
    ) -> Result<(), ProfileError> {
        let kept = self.first_keys_to_keep(prekeys, node_peer_id, batch)?;
        self.database
            .transaction(|transaction| kept.put_in(self, transaction, prekeys))
            .map_err(super::super::exits::publication_changed)
    }

    /// Reads what [`Profile::keep_first_keys`] replaces, for a writer that puts
    /// the keys inside a transaction of its own.
    pub(in crate::profile::pending_publication) fn first_keys_to_keep(
        &self,
        prekeys: &PrivatePrekeys,
        node_peer_id: &[u8],
        batch: &PrekeyBatch,
    ) -> Result<FirstKeys, ProfileError> {
        let keep = prekeys.one_time_prekey_ids();
        let (stored, encoded) = self.ledger_with_signed_batch(&keep, node_peer_id, batch)?;
        Ok(FirstKeys { stored, encoded })
    }
}

/// The ledger of a first batch as read before its keep: the stored ledger and
/// the encoding that replaces it.
pub(in crate::profile::pending_publication) struct FirstKeys {
    stored: StoredLedger,
    encoded: Option<Vec<u8>>,
}

impl FirstKeys {
    /// Seals and keeps `prekeys` with the ledger entry inside `transaction`.
    pub(in crate::profile::pending_publication) fn put_in(
        &self,
        profile: &Profile,
        transaction: &Transaction<'_>,
        prekeys: &PrivatePrekeys,
    ) -> Result<(), StoreError> {
        profile.vault.keep_prekeys_in(transaction, prekeys)?;
        self.stored.write_in(transaction, self.encoded.as_deref())
    }
}
