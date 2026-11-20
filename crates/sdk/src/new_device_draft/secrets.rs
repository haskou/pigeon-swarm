// SPDX-License-Identifier: AGPL-3.0-only
//! What a draft holds, in one place, and how each item is erased.
//!
//! Every secret is a zeroizing type of `pigeon-crypto`, or a `Zeroizing`
//! buffer; erasing an item is dropping it. The sealed mailbox records hold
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
        RootKey, WrappedRootKey,
        database_key::{DatabaseKey, WrappedDatabaseKey},
        mailbox_key_wrap::{WrappedMailboxKey, WrappedMailboxWriteKey},
    },
    mailbox_key::{MailboxKey, MailboxPublicKey},
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
    registration_id::RegistrationId,
};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::{
    error::{KeyFileError, MailboxError, StoreError},
    own_mailboxes::OwnMailbox,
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

/// One mailbox of the draft: the keys sealed under the draft's root key, bound
/// to the mailbox as the store binds them, and the public halves that let
/// them open again.
pub(super) struct SealedMailbox {
    mailbox_public: MailboxPublicKey,
    mailbox_key: WrappedMailboxKey,
    write_public: MailboxWritePublicKey,
    write_key: WrappedMailboxWriteKey,
    version: u64,
}

impl SealedMailbox {
    /// Seals `mailbox_key` and `write_key` under `root_key` for the mailbox
    /// they make, at `version`.
    pub(super) fn seal(
        root_key: &RootKey,
        mailbox_key: &MailboxKey,
        write_key: &MailboxWriteKey,
        version: u64,
    ) -> Result<Self, StoreError> {
        let mailbox_public = mailbox_key.public_key()?;
        Ok(Self {
            mailbox_public,
            mailbox_key: mailbox_key.wrap(root_key)?,
            write_public: write_key.public_key()?,
            write_key: write_key.wrap(root_key, &mailbox_public.mailbox_id())?,
            version,
        })
    }

    /// The same mailbox at the next version with `write_key`, which must be a
    /// new key.
    pub(super) fn advanced(
        &self,
        root_key: &RootKey,
        write_key: &MailboxWriteKey,
    ) -> Result<Self, StoreError> {
        let write_public = write_key.public_key()?;
        if write_public == self.write_public {
            return Err(StoreError::Mailbox(MailboxError::OwnMailboxWriteKeyNotNew));
        }
        let version = self.version.checked_add(1).ok_or(StoreError::Mailbox(
            MailboxError::OwnMailboxVersionExhausted,
        ))?;
        Ok(Self {
            mailbox_public: self.mailbox_public,
            mailbox_key: self.mailbox_key.clone(),
            write_public,
            write_key: write_key.wrap(root_key, &self.mailbox_public.mailbox_id())?,
            version,
        })
    }

    /// The mailbox of `network` with its keys opened.
    pub(super) fn open(
        &self,
        root_key: &RootKey,
        network: &NetworkId,
    ) -> Result<OwnMailbox, StoreError> {
        let mailbox_key =
            MailboxKey::open_sealed(root_key, &self.mailbox_key, &self.mailbox_public)
                .map_err(|_| StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen))?;
        let write_key = MailboxWriteKey::open_sealed(
            root_key,
            &self.write_key,
            &self.mailbox_public.mailbox_id(),
            &self.write_public,
        )
        .map_err(|_| StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen))?;
        OwnMailbox::in_memory(network.clone(), mailbox_key, write_key, self.version)
    }

    /// The registration version the sealed keys are at.
    pub(super) const fn version(&self) -> u64 {
        self.version
    }

    /// Whether `mailbox` is this mailbox at this version (the compare of the
    /// store's compare-and-swap).
    pub(super) fn is(&self, mailbox: &OwnMailbox) -> bool {
        self.mailbox_public == *mailbox.mailbox_public_key()
            && self.version == mailbox.registration_version()
    }

    pub(super) fn mailbox_id(&self) -> MailboxId {
        self.mailbox_public.mailbox_id()
    }
}

/// The version of a mailbox that a node accepted (the in-memory form of the
/// record `mailbox.registered.v1.*` of the store).
pub(super) struct Registration {
    pub(super) mailbox_id: MailboxId,
    pub(super) version: u64,
}

/// A node address and the network it registered a mailbox of.
pub(super) type RegistrationKey = (NetworkId, String);

/// Everything the draft holds. Each secret item is an `Option` so that it is
/// erased by itself and the erasure of each is observable; `None` means
/// erased (or never made).
pub(super) struct Secrets {
    /// The typed password, kept until activation wraps nothing more with it
    /// and opens the profile (ADR 0025 section 2.8.5: the profile's password).
    pub(super) password: Option<Zeroizing<String>>,
    pub(super) root_key: Option<RootKey>,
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
    pub(super) fn root_key(&self) -> Result<&RootKey, StoreError> {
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
