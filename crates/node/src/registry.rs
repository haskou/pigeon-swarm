// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox registry: which public key may read which mailbox.
//!
//! Spec §4.5: every mailbox is registered with its own public key, a device
//! authentication key (spec §3.2). The registry only ever holds a
//! [`DeviceAuthPublicKey`], so the key is in canonical form by construction
//! (handbook: validate canonical form before using external bytes). Putting a
//! mailbox into the registry is an operator or admission decision that is not
//! made here: this module stores and looks up, nothing more. The one rule it
//! does enforce is the mailbox quota of [`MailboxRegistry::register_within_quota`]
//! (spec §4.5), because the count and the insert must be one atomic step.
//!
//! [`SqliteMailboxStore`](crate::store::SqliteMailboxStore) is the node's
//! registry; [`MemoryMailboxRegistry`] is for unit tests.

use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
};

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::mailbox::MailboxId;

use crate::store::StoreError;

/// Result of registering a mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterOutcome {
    /// The mailbox is new and now has this key.
    Registered,
    /// The mailbox already had exactly this key; nothing changed.
    AlreadyRegistered,
    /// The mailbox has a different key; nothing changed. A key is never
    /// replaced silently.
    KeyConflict,
    /// The mailbox is new and the registry already holds the most mailboxes
    /// allowed; nothing was registered and nothing was removed to make room.
    /// Only [`MailboxRegistry::register_within_quota`] returns this.
    QuotaExceeded,
}

/// Port: the registered read key of each mailbox.
pub trait MailboxRegistry: Send + Sync {
    /// Gives `mailbox_id` its read key, unless it already has a different one.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn register(
        &self,
        mailbox_id: &MailboxId,
        key: &DeviceAuthPublicKey,
    ) -> Result<RegisterOutcome, StoreError>;

    /// Like [`MailboxRegistry::register`], but a *new* mailbox is refused with
    /// [`RegisterOutcome::QuotaExceeded`] when the registry already holds
    /// `max_mailboxes` mailboxes. A mailbox that is already registered is never
    /// affected by the quota: registering it again with its own key is
    /// [`RegisterOutcome::AlreadyRegistered`] and with another key
    /// [`RegisterOutcome::KeyConflict`], whatever the count. The check and the
    /// insert are one atomic step, so concurrent callers cannot overshoot.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn register_within_quota(
        &self,
        mailbox_id: &MailboxId,
        key: &DeviceAuthPublicKey,
        max_mailboxes: u64,
    ) -> Result<RegisterOutcome, StoreError>;

    /// The read key of the mailbox; `None` for an unknown mailbox.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails or holds a key that is not in
    /// canonical form (a corrupt database must not read as "no key").
    fn read_key(&self, mailbox_id: &MailboxId) -> Result<Option<DeviceAuthPublicKey>, StoreError>;

    /// How many mailboxes are registered. It is the number the quota of
    /// [`MailboxRegistry::register_within_quota`] compares against, so the node
    /// status can report `registered/max` (PS-151).
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn mailbox_count(&self) -> Result<u64, StoreError>;
}

/// Decides what registering `key` means given the key already stored.
pub(crate) fn outcome_for(
    existing: Option<&DeviceAuthPublicKey>,
    key: &DeviceAuthPublicKey,
) -> RegisterOutcome {
    match existing {
        None => RegisterOutcome::Registered,
        Some(stored) if stored == key => RegisterOutcome::AlreadyRegistered,
        Some(_) => RegisterOutcome::KeyConflict,
    }
}

/// In-memory registry, for tests.
#[derive(Debug, Default)]
pub struct MemoryMailboxRegistry {
    keys: Mutex<HashMap<MailboxId, DeviceAuthPublicKey>>,
}

impl MemoryMailboxRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl MailboxRegistry for MemoryMailboxRegistry {
    fn register(
        &self,
        mailbox_id: &MailboxId,
        key: &DeviceAuthPublicKey,
    ) -> Result<RegisterOutcome, StoreError> {
        // A panic while holding the lock cannot leave a half-written entry: the
        // map is only changed by one `insert`.
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        let outcome = outcome_for(keys.get(mailbox_id), key);
        if outcome == RegisterOutcome::Registered {
            keys.insert(*mailbox_id, *key);
        }
        Ok(outcome)
    }

    fn register_within_quota(
        &self,
        mailbox_id: &MailboxId,
        key: &DeviceAuthPublicKey,
        max_mailboxes: u64,
    ) -> Result<RegisterOutcome, StoreError> {
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        let outcome = outcome_for(keys.get(mailbox_id), key);
        if outcome != RegisterOutcome::Registered {
            return Ok(outcome);
        }
        if keys.len() as u64 >= max_mailboxes {
            return Ok(RegisterOutcome::QuotaExceeded);
        }
        keys.insert(*mailbox_id, *key);
        Ok(outcome)
    }

    fn read_key(&self, mailbox_id: &MailboxId) -> Result<Option<DeviceAuthPublicKey>, StoreError> {
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(keys.get(mailbox_id).copied())
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(keys.len() as u64)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use pigeon_crypto::device_auth::DeviceAuthKey;

    use super::*;

    /// The same contract for every adapter.
    pub(crate) fn contract(registry: &dyn MailboxRegistry) {
        let mailbox = MailboxId::new([1; 32]);
        let key = DeviceAuthKey::generate().unwrap().public_key().unwrap();
        let other = DeviceAuthKey::generate().unwrap().public_key().unwrap();

        assert_eq!(registry.read_key(&mailbox).unwrap(), None);
        assert_eq!(registry.mailbox_count().unwrap(), 0);
        assert_eq!(
            registry.register(&mailbox, &key).unwrap(),
            RegisterOutcome::Registered
        );
        assert_eq!(registry.mailbox_count().unwrap(), 1);
        assert_eq!(registry.read_key(&mailbox).unwrap(), Some(key));
        // Registering the same key again is harmless.
        assert_eq!(
            registry.register(&mailbox, &key).unwrap(),
            RegisterOutcome::AlreadyRegistered
        );
        // A different key never replaces the registered one.
        assert_eq!(
            registry.register(&mailbox, &other).unwrap(),
            RegisterOutcome::KeyConflict
        );
        assert_eq!(registry.read_key(&mailbox).unwrap(), Some(key));
        // Mailboxes are independent.
        let second = MailboxId::new([2; 32]);
        assert_eq!(registry.read_key(&second).unwrap(), None);
        assert_eq!(
            registry.register(&second, &other).unwrap(),
            RegisterOutcome::Registered
        );
        // Repeats and conflicts do not add mailboxes.
        assert_eq!(registry.mailbox_count().unwrap(), 2);
    }

    /// The quota contract every adapter must meet.
    pub(crate) fn quota_contract(registry: &dyn MailboxRegistry) {
        let key = DeviceAuthKey::generate().unwrap().public_key().unwrap();
        let other = DeviceAuthKey::generate().unwrap().public_key().unwrap();
        let (first, second, third) = (
            MailboxId::new([1; 32]),
            MailboxId::new([2; 32]),
            MailboxId::new([3; 32]),
        );
        let register = |id: &MailboxId, key: &DeviceAuthPublicKey| {
            registry.register_within_quota(id, key, 2).unwrap()
        };
        assert_eq!(register(&first, &key), RegisterOutcome::Registered);
        assert_eq!(register(&second, &key), RegisterOutcome::Registered);
        // Full: a new mailbox is refused and nothing is evicted.
        assert_eq!(register(&third, &key), RegisterOutcome::QuotaExceeded);
        assert_eq!(registry.read_key(&third).unwrap(), None);
        assert_eq!(registry.read_key(&first).unwrap(), Some(key));
        assert_eq!(registry.read_key(&second).unwrap(), Some(key));
        // The quota never touches a mailbox that is already there.
        assert_eq!(register(&first, &key), RegisterOutcome::AlreadyRegistered);
        assert_eq!(register(&first, &other), RegisterOutcome::KeyConflict);
        assert_eq!(registry.read_key(&first).unwrap(), Some(key));
        // The operator path (`register`) is not limited by the quota.
        assert_eq!(
            registry.register(&third, &other).unwrap(),
            RegisterOutcome::Registered
        );
        // A larger quota admits new mailboxes again.
        let fourth = MailboxId::new([4; 32]);
        assert_eq!(
            registry.register_within_quota(&fourth, &key, 3).unwrap(),
            RegisterOutcome::QuotaExceeded
        );
        assert_eq!(
            registry.register_within_quota(&fourth, &key, 4).unwrap(),
            RegisterOutcome::Registered
        );
    }

    #[test]
    fn memory_registry_contract() {
        contract(&MemoryMailboxRegistry::new());
    }

    #[test]
    fn memory_registry_quota_contract() {
        quota_contract(&MemoryMailboxRegistry::new());
    }
}
