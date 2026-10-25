// SPDX-License-Identifier: AGPL-3.0-only
//! Housekeeping of an intro queue: the periodic and opportunistic expiry, the
//! purge on a device key change, and the open and close of a temporary
//! linking queue (ADR 0021 section 2.7, "Linking a device"). See
//! [`super::reserve`] for the ticket and [`super::data_path`] for `PutIntro`,
//! `ReadIntro` and the confirm.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::mailbox_v1::limits::ACCOUNT_ID_BYTES;

use super::IntroService;
use crate::{intro::store::IntroStoreError, store::lock};

impl IntroService {
    /// Deletes the blobs that have waited for the expiry (30 days by default)
    /// and returns how many went. The node calls it periodically; every
    /// `PutIntro` and `ReadIntro` also calls it, so an expired blob never holds
    /// budget.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the delete fails.
    pub fn expire(&self) -> Result<usize, IntroStoreError> {
        let now = self.now();
        let mut state = lock(&self.state);
        self.expire_locked(&mut state, now)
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
        let mut state = lock(&self.state);
        let removed = state.store.delete_queue(&queue)?;
        Ok(Self::release(&mut state, &removed))
    }

    /// Opens a temporary linking queue bound to `device_key`, the key of the
    /// temporary bundle (ADR 0021 section 2.7, "Linking a device").
    ///
    /// **Caller's obligation.** Call it only after the node verified that the
    /// temporary bundle is signed under the identity key whose `SHA-256` is
    /// `account_id`. The binding wins over the custodian in `queue_owner`, so
    /// an unauthenticated call would let anyone squat the queue of a real
    /// account and choose the key that reads it. Nothing on the wire reaches
    /// this function; the linking code (PS-024) is its only caller, and the
    /// bundle check is its work (ADR 0021 section 2.7).
    ///
    /// A `ReadIntro` of the queue is then verified against `device_key` from
    /// the raw `account_id` bytes of the request (PS-582).
    pub fn open_linking_queue(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
        device_key: DeviceAuthPublicKey,
    ) {
        let queue = self.queue_keys.queue_key(account_id, device_id);
        lock(&self.state).linking.insert(queue, device_key);
    }

    /// Closes a temporary linking queue with its bundle: the binding and every
    /// blob go.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the delete fails.
    pub fn close_linking_queue(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
    ) -> Result<usize, IntroStoreError> {
        let queue = self.queue_keys.queue_key(account_id, device_id);
        let mut state = lock(&self.state);
        state.linking.remove(&queue);
        let removed = state.store.delete_queue(&queue)?;
        Ok(Self::release(&mut state, &removed))
    }
}
