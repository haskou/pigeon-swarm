// SPDX-License-Identifier: AGPL-3.0-only
//! The records a refill reads and writes together: the sealed set of private
//! prekeys, the retired list and the custody ledger. They are read at one time,
//! changed in memory, and written in one transaction, each a compare-and-swap of
//! the bytes that were read, so a lost race writes none of them.

use pigeon_crypto::prekeys::{PrivateOneTimePrekeys, PrivatePrekeys};
use pigeon_store::private_prekeys;
use zeroize::Zeroizing;

use super::RefillError;
use crate::profile::{
    Profile,
    pending_publication::{
        custody::{Answer, CustodyBatch, Ledger, StoredLedger},
        exits::publication_changed,
        retired::{RetiredList, StoredRetired},
        signed_floor::{SignedFloor, StoredFloor},
    },
};

/// The raised signed counter that goes with a new batch.
pub(super) struct Raise<'a> {
    /// The counter as it was read.
    pub(super) floor: &'a StoredFloor,
    /// What the new batch signed.
    pub(super) signed: SignedFloor,
}

/// The three records as read, and as they will be written.
pub(super) struct State {
    sealed: Zeroizing<Vec<u8>>,
    retired_store: StoredRetired,
    ledger_store: StoredLedger,
    prekeys: PrivatePrekeys,
    prekeys_changed: bool,
    retired: RetiredList,
    ledger: Ledger,
}

impl State {
    /// Reads the records of `profile`; the ledger is pruned to the held keys
    /// that are not retired.
    ///
    /// # Errors
    /// [`RefillError::NoHeldPrekeys`], the damaged-record errors and the store's.
    pub(super) fn read(profile: &Profile) -> Result<Self, RefillError> {
        let held = profile.held_for_refill()?;
        let retired_store = StoredRetired::read(&profile.database)?;
        let keep = retired_store
            .list
            .unretired(held.prekeys.one_time_prekey_ids());
        let ledger_store = StoredLedger::read(&profile.database, &keep)?;
        Ok(Self {
            sealed: held.sealed,
            prekeys: held.prekeys,
            prekeys_changed: false,
            retired: retired_store.list.clone(),
            ledger: ledger_store.ledger.clone(),
            retired_store,
            ledger_store,
        })
    }

    /// The private prekeys as they will be written.
    pub(super) const fn prekeys(&self) -> &PrivatePrekeys {
        &self.prekeys
    }

    /// The ledger as it will be written.
    pub(super) const fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Merges the private halves of a new batch into the held set (all or
    /// nothing) and, for a batch with keys, adds its entry to the ledger,
    /// attributed to `network`.
    ///
    /// # Errors
    /// [`RefillError::OverCap`], [`RefillError::RepeatedId`] and the ledger's
    /// refusal of the entry; nothing is changed then.
    pub(super) fn merge_batch(
        &mut self,
        private: PrivateOneTimePrekeys,
        entry: Option<(&[u8], u64, CustodyBatch)>,
        network: &[u8],
    ) -> Result<(), RefillError> {
        let ledger = match entry {
            Some((peer_id, now, batch)) => self
                .ledger
                .clone()
                .with_batch(peer_id, now, batch)?
                .attributed(peer_id, network),
            None => self.ledger.clone(),
        };
        super::merge(&mut self.prekeys, private)?;
        self.prekeys_changed = true;
        self.ledger = ledger;
        Ok(())
    }

    /// Drops `ids` from the held set and the ledger: keys no node holds.
    pub(super) fn drop_keys(&mut self, ids: &[u32]) {
        for id in ids {
            self.prekeys_changed |= self.prekeys.remove_one_time_prekey(*id);
        }
        self.ledger = std::mem::take(&mut self.ledger).without_ids(ids);
    }

    /// Applies the answer of a node: the rejected keys leave the held set, the
    /// batch is confirmed, and the keys the answer shows gone are stamped
    /// retired at its time.
    pub(super) fn apply_answer(&mut self, answer: &Answer<'_>) {
        for id in answer.rejected {
            self.prekeys_changed |= self.prekeys.remove_one_time_prekey(*id);
        }
        let (ledger, gone) = std::mem::take(&mut self.ledger).answered(answer);
        self.ledger = ledger;
        self.retired =
            self.retired
                .with_stamped(&gone, answer.now, &self.prekeys.one_time_prekey_ids());
    }

    /// Attributes the entry of `peer_id`, if the ledger has one, to `network`:
    /// the step of that network sends the node a batch.
    pub(super) fn attribute(&mut self, peer_id: &[u8], network: &[u8]) {
        self.ledger = std::mem::take(&mut self.ledger).attributed(peer_id, network);
    }

    /// Stamps `now` on every key of a node of `network` that gave no answer for
    /// 30 days at `now` and moves it from the ledger to the retired list.
    pub(super) fn stamp_silent(&mut self, now: u64, network: &[u8]) {
        let silent = self.ledger.silent_ids(now, network);
        if silent.is_empty() {
            return;
        }
        self.retired = self
            .retired
            .with_stamped(&silent, now, &self.prekeys.one_time_prekey_ids());
        self.ledger = std::mem::take(&mut self.ledger).without_ids(&silent);
    }

    /// Writes the three records, and `raise` of the signed counter, in one
    /// transaction.
    ///
    /// # Errors
    /// [`ProfileError::PublicationChanged`] when another handle wrote one of
    /// them since the read (nothing is written); the store's errors.
    pub(super) fn commit(
        &self,
        profile: &Profile,
        raise: Option<&Raise<'_>>,
    ) -> Result<(), RefillError> {
        let retired = StoredRetired::encoded(&self.retired)?;
        let ledger = StoredLedger::encoded(&self.ledger)?;
        profile
            .database
            .transaction(|transaction| {
                if self.prekeys_changed {
                    private_prekeys::replace_in(
                        transaction,
                        &profile.root_key,
                        profile.device().registration_id(),
                        profile.device_id(),
                        &self.sealed,
                        &self.prekeys,
                    )?;
                }
                self.retired_store
                    .write_in(transaction, retired.as_deref())?;
                self.ledger_store.write_in(transaction, ledger.as_deref())?;
                match raise {
                    Some(raise) => raise.floor.raise_in(transaction, raise.signed),
                    None => Ok(()),
                }
            })
            .map_err(|error| RefillError::Profile(publication_changed(error)))
    }
}
