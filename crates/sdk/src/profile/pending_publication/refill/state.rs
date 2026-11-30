// SPDX-License-Identifier: AGPL-3.0-only
//! The records a refill reads and writes together: the sealed set of private
//! prekeys, the retired list and the custody ledger. They are read at one time,
//! changed in memory, and written in one transaction, each a compare-and-swap of
//! the bytes that were read, so a lost race writes none of them.

use pigeon_core::registration::{
    custody::{Answer, CustodyBatch, Ledger, Refusal},
    resign::SignedFloor,
    retired::RetiredList,
};
use pigeon_crypto::prekeys::{PrivateOneTimePrekeys, PrivatePrekeys};
use pigeon_proto::directory::PrekeyBatch;
use pigeon_store::private_prekeys;
use zeroize::Zeroizing;

use super::RefillError;
use crate::profile::{
    Profile,
    pending_publication::{
        custody::{StoredLedger, refused},
        exits::publication_changed,
        retired::StoredRetired,
        signed_floor::StoredFloor,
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

    /// Takes the list of the node `peer_id` for a batch signed when `own` was
    /// the highest sequence signed: returns the ids to offer first (the list, if
    /// its sequence is `own`), and retires the list of a sequence something was
    /// signed after, at `now`. The ledger has no list of the node afterwards.
    pub(super) fn take_list(&mut self, peer_id: &[u8], own: u64, now: u64) -> Vec<u32> {
        let (ledger, released) = std::mem::take(&mut self.ledger).released_list(peer_id, own);
        self.ledger = ledger;
        self.stamp_retired(&released.retire, now);
        released.offer
    }

    /// Merges the private halves of the fresh keys of a new batch, if it has any,
    /// into the held set (all or nothing; a batch that offers only held keys
    /// leaves the sealed set as it is) and, for a batch with keys, adds its entry to the
    /// ledger, attributed to `network`; it closes the change of the ledger that
    /// [`Self::take_list`] began.
    ///
    /// # Errors
    /// [`RefillError::OverCap`], [`RefillError::RepeatedId`] and the ledger's
    /// refusal of the entry; nothing is changed then.
    pub(super) fn merge_batch(
        &mut self,
        private: Option<PrivateOneTimePrekeys>,
        entry: Option<(&[u8], u64, CustodyBatch)>,
        network: &[u8],
    ) -> Result<(), RefillError> {
        let ledger = match entry {
            Some((peer_id, now, batch)) => self
                .ledger
                .clone()
                .with_batch(peer_id, now, batch)
                .map_err(refused)?
                .attributed(peer_id, network),
            None => self.ledger.clone(),
        };
        if let Some(private) = private {
            super::merge(&mut self.prekeys, private)?;
            self.prekeys_changed = true;
        }
        self.ledger = ledger.without_empty_nodes();
        Ok(())
    }

    /// Drops `ids` from the held set and the ledger: keys a first message spent.
    #[cfg(test)]
    pub(super) fn drop_keys(&mut self, ids: &[u32]) {
        for id in ids {
            self.prekeys_changed |= self.prekeys.remove_one_time_prekey(*id);
        }
        self.ledger = std::mem::take(&mut self.ledger).without_ids(ids);
    }

    /// Applies the answer of a node: the batch is confirmed, the keys it did not
    /// add go on the list of the node, and the keys the answer shows gone are
    /// stamped retired at its time. Every key stays in the held set.
    pub(super) fn apply_answer(&mut self, answer: &Answer<'_>) {
        let (ledger, retire) = std::mem::take(&mut self.ledger).answered(answer);
        self.ledger = ledger;
        self.stamp_retired(&retire, answer.now);
    }

    /// Applies a refusal or a `STALE` answer to a kept batch at `now`; returns
    /// whether it answered the first request of the signer, for which an honest
    /// node stored nothing. Every key stays in the held set.
    pub(super) fn refuse(&mut self, refusal: &Refusal<'_>, now: u64) -> bool {
        let (ledger, refused) = std::mem::take(&mut self.ledger).refused(refusal);
        self.ledger = ledger;
        self.stamp_retired(&refused.retire, now);
        refused.first_request
    }

    /// Marks the kept bytes of `peer_id` as sent again and returns them, or
    /// `None` when the node keeps none.
    pub(super) fn mark_resent(&mut self, peer_id: &[u8]) -> Option<PrekeyBatch> {
        let (ledger, signed) = std::mem::take(&mut self.ledger).marked_resent(peer_id);
        self.ledger = ledger;
        signed
    }

    /// Stamps `ids` retired at `now` (the stamp 0 of a clock with no time keeps
    /// them from being wiped until a stamp), only those still held.
    fn stamp_retired(&mut self, ids: &[u32], now: u64) {
        self.retired = self
            .retired
            .with_stamped(ids, now, &self.prekeys.one_time_prekey_ids());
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
        self.stamp_retired(&silent, now);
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
