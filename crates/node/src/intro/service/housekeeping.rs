// SPDX-License-Identifier: AGPL-3.0-only
//! Housekeeping of an intro queue: the periodic and opportunistic expiry, the
//! purge on a device key change, and the open and close of a temporary
//! linking queue (ADR 0021 section 2.7, "Linking a device"). See
//! [`super::reserve`] for the ticket and [`super::data_path`] for `PutIntro`,
//! `ReadIntro` and the confirm.

use std::sync::{Arc, Weak};

use pigeon_crypto::identity_records::linking_bundle::verified::LINKING_DEVICE_ID;
use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle;
use pigeon_proto::mailbox_v1::limits::ACCOUNT_ID_BYTES;

use super::{IntroService, LinkingReserveFull};
use crate::{
    intro::{ports::PeriodicExpiry, store::IntroStoreError},
    store::lock,
};

impl IntroService {
    /// Deletes the blobs that have waited for the expiry (30 days by default)
    /// and returns how many went, after every registered [`PeriodicExpiry`] ran
    /// (the end of the grace of a temporary linking queue, ADR 0025 section
    /// 2.6.3). The node calls it periodically; every `PutIntro` and `ReadIntro`
    /// also expires the blobs, so an expired blob never holds budget.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the delete fails.
    pub fn expire(&self) -> Result<usize, IntroStoreError> {
        // Before the state lock: the registered expiry deletes through this
        // service (`close_linking_queue`) and takes that lock itself.
        for expiry in self.registered_expiry() {
            expiry.expire_due();
        }
        let now = self.now();
        let mut state = lock(&self.state);
        self.expire_locked(&mut state, now)
    }

    /// Registers `expiry` to run at every periodic [`Self::expire`]. The service
    /// keeps it weakly: when its owner drops it, it is forgotten.
    pub(crate) fn register_periodic_expiry(&self, expiry: Weak<dyn PeriodicExpiry>) {
        lock(&self.periodic).push(expiry);
    }

    /// The registered expiries that are still alive; the dead ones are dropped.
    fn registered_expiry(&self) -> Vec<Arc<dyn PeriodicExpiry>> {
        let mut registered = lock(&self.periodic);
        registered.retain(|expiry| expiry.strong_count() > 0);
        registered.iter().filter_map(Weak::upgrade).collect()
    }

    /// Deletes the whole queue of a device whose key changed (ADR 0021 section
    /// 2.6): its blobs, and their writers' shares, go.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the delete fails.
    pub fn purge_device(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
    ) -> Result<usize, IntroStoreError> {
        let queue = self.queue_keys.queue_key(account_id, device_id);
        // The key that held the queue is no longer the holder of its id: its
        // stream ends with its authorisation (ADR 0036 rule 8), whether or not
        // the delete below succeeds.
        self.close_notice(*account_id, device_id);
        let mut state = lock(&self.state);
        let removed = state.store.delete_queue(&queue)?;
        Ok(Self::release(&mut state, &removed))
    }

    /// Opens the temporary linking queue of a verified bundle, bound to its temporary device
    /// key (ADR 0021 section 2.7, "Linking a device"; ADR 0025 section 2.6.2).
    ///
    /// **The witness is the whole gate.** A [`VerifiedLinkingBundle`] exists only after the
    /// bundle's three signatures verified under the identity key whose temporary id names the
    /// queue (spec section 3.13.7), so the temporary id, the device id ([`LINKING_DEVICE_ID`])
    /// and the device key all come from it and the caller names none of them. The binding wins
    /// over the custodian in `queue_owner`, so a call with unverified values would let anyone
    /// squat the queue of a real account and choose the key that reads it; with this signature
    /// that call does not compile. Nothing on the wire reaches this function: the publish
    /// handler of the linking service is its only caller (`tests/integration/surface_guards/`
    /// pins that).
    ///
    /// A `ReadIntro` of the queue is then verified against the device key from the raw account
    /// bytes of the request.
    ///
    /// [`LINKING_DEVICE_ID`]:
    /// pigeon_crypto::identity_records::linking_bundle::verified::LINKING_DEVICE_ID
    pub fn open_linking_queue(&self, witness: &VerifiedLinkingBundle) {
        let queue = self
            .queue_keys
            .queue_key(witness.temporary_id().as_bytes(), LINKING_DEVICE_ID);
        lock(&self.state)
            .linking
            .insert(queue, *witness.device_auth_public_key());
    }

    /// Earmarks 256 KiB of the linking reserve for the temporary queue of a
    /// verified bundle (ADR 0021 section 2.7, ADR 0025 section 2.6.1 step 13
    /// and R8): whatever other queues write afterwards, this one can still take
    /// its provisioning. The publish handler calls it once, before
    /// [`Self::open_linking_queue`], under its registry lock; the earmark goes
    /// with the queue when it is closed (`close_linking_queue`). It binds nothing.
    ///
    /// # Errors
    /// [`LinkingReserveFull`] when the reserve does not have 256 KiB free of
    /// stored bytes and other earmarks; the caller refuses the invitation as
    /// `QUOTA_EXCEEDED` and binds nothing.
    pub fn earmark_linking_queue(
        &self,
        witness: &VerifiedLinkingBundle,
    ) -> Result<(), LinkingReserveFull> {
        let queue = self
            .queue_keys
            .queue_key(witness.temporary_id().as_bytes(), LINKING_DEVICE_ID);
        lock(&self.state)
            .ledger
            .earmark(&queue)
            .map_err(|_| LinkingReserveFull)
    }

    /// Whether the linking reserve has 256 KiB free for one more invitation
    /// (ADR 0025 section 2.6.1 step 11): the read-only check before any
    /// signature. [`Self::earmark_linking_queue`] decides again under the lock.
    #[must_use]
    pub fn has_linking_room(&self) -> bool {
        lock(&self.state).ledger.has_room_for_earmark()
    }

    /// Closes a temporary linking queue with its bundle: the binding, every
    /// blob and the earmark go.
    ///
    /// Crate-private on purpose: a close is reachable only from the
    /// `CloseLinking` handler after the proof check and from the linking
    /// expiry, never from a caller outside the linking service
    /// (`tests/integration/surface_guards/` pins both call sites).
    ///
    /// # Errors
    /// [`IntroStoreError`] when the delete fails.
    pub(crate) fn close_linking_queue(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
    ) -> Result<usize, IntroStoreError> {
        let queue = self.queue_keys.queue_key(account_id, device_id);
        let mut state = lock(&self.state);
        state.linking.remove(&queue);
        let removed = state.store.delete_queue(&queue);
        // The earmark goes with the binding even when the store failed: the
        // queue is unreadable and its blobs wait for the restart.
        let released = removed.map(|removed| Self::release(&mut state, &removed));
        state.ledger.unearmark(&queue);
        released
    }
}
