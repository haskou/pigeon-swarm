// SPDX-License-Identifier: AGPL-3.0-only
//! What a draft holds, in one place, and how each item is erased.
//!
//! Every secret is a zeroizing type of `pigeon-crypto`, the root key handle of
//! `pigeon-key-protection`, or a `Zeroizing` buffer; erasing an item is dropping
//! it. The sealed mailbox records hold
//! ciphertext under the root key and public keys only, and are cleared with
//! the rest.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthKey,
    local_protection::{
        WrappedRootKey,
        database_key::{DatabaseKey, WrappedDatabaseKey},
    },
    registration_id::RegistrationId,
};
use pigeon_key_protection::handle::{RootKeyHandle, mailbox::SealedMailbox};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    own_mailboxes::AcceptedVersion,
};
use zeroize::Zeroizing;

/// The one lock that the draft, its vault and its drafter share.
pub(super) type Shared = Arc<Mutex<Secrets>>;

/// Takes the lock. A call that panicked left the items as they were (every
/// step changes a map or an `Option` whole), so a poisoned lock is taken
/// over, as `SharedVault` does.
pub(super) fn locked(shared: &Shared) -> MutexGuard<'_, Secrets> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The version of a mailbox that a node accepted and the address the node was
/// reached at (the in-memory form of the record `mailbox.registered.v1.*` of the
/// store).
pub(super) struct Registration {
    pub(super) mailbox_id: MailboxId,
    pub(super) accepted: AcceptedVersion,
}

/// The network of a mailbox and the peer id, as its handshake proved it, of a
/// node that registered it.
pub(super) type RegistrationKey = (NetworkId, Vec<u8>);

/// Everything the draft holds. Each secret item is an `Option` so that it is
/// erased by itself and the erasure of each is observable; `None` means
/// erased (or never made).
pub(super) struct Secrets {
    /// The typed password, kept until activation wraps nothing more with it
    /// and opens the profile (ADR 0025 section 2.8.5: the profile's password).
    pub(super) password: Option<Zeroizing<String>>,
    pub(super) root_key: Option<RootKeyHandle>,
    pub(super) wrapped_root_key: Option<WrappedRootKey>,
    pub(super) database_key: Option<DatabaseKey>,
    pub(super) wrapped_database_key: Option<WrappedDatabaseKey>,
    pub(super) device_key: Option<DeviceAuthKey>,
    pub(super) registration_id: RegistrationId,
    pub(super) account_id: AccountId,
    pub(super) mailboxes: BTreeMap<NetworkId, SealedMailbox>,
    pub(super) registrations: BTreeMap<RegistrationKey, Registration>,
}

impl Secrets {
    /// The root key, or `NoProfile` when the draft was erased.
    pub(super) fn root_key(&self) -> Result<&RootKeyHandle, StoreError> {
        self.root_key
            .as_ref()
            .ok_or(StoreError::KeyFile(KeyFileError::NoProfile))
    }

    /// Erases the profile items: the password, the database key and the
    /// wrapped keys.
    pub(super) fn erase_profile(&mut self) {
        drop(self.password.take());
        drop(self.database_key.take());
        // Ciphertext under keys that are erased too: nothing to zeroize.
        self.wrapped_database_key = None;
        self.wrapped_root_key = None;
    }

    /// Erases the root key.
    pub(super) fn erase_root_key(&mut self) {
        drop(self.root_key.take());
    }

    /// Erases the permanent device key.
    pub(super) fn erase_device_key(&mut self) {
        drop(self.device_key.take());
    }

    /// Erases the mailbox keys and the record of where they were registered.
    pub(super) fn erase_mailboxes(&mut self) {
        self.mailboxes.clear();
        self.registrations.clear();
    }

    /// Erases every item. Idempotent.
    pub(super) fn erase(&mut self) {
        self.erase_mailboxes();
        self.erase_device_key();
        self.erase_profile();
        self.erase_root_key();
    }
}
