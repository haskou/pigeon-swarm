// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox keys of a profile under its root key (ADR 0021 sections 2.1 and
//! 2.2): the own mailboxes of the sealed store, and the sealed mailbox of a draft
//! that has no database yet.
//!
//! Keys are made with hedged randomness under the root key, sealed under it in
//! the same database transaction that records them, and read back only through
//! the store. The keys never come from the device authentication key, the
//! identity key or the seed (section 2.12).

use pigeon_crypto::{
    clock::Clock,
    local_protection::mailbox_key_wrap::{WrappedMailboxKey, WrappedMailboxWriteKey},
    mailbox_key::{MailboxKey, MailboxPublicKey},
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::{
    database::{Database, Transaction},
    error::{MailboxError, StoreError},
    own_mailboxes::{self, Advance, OwnMailbox},
};

use super::RootKeyHandle;

/// The registration version of a new mailbox. The node accepts any version for
/// an id it holds no floor for (ADR 0021 section 2.3), so the first one is the
/// smallest that is not zero; a rotation adds one.
pub const FIRST_REGISTRATION_VERSION: u64 = 1;

/// One mailbox of a draft: the keys sealed under the draft's root key, bound to
/// the mailbox as the store binds them, and the public halves that let them
/// open again.
pub struct SealedMailbox {
    mailbox_public: MailboxPublicKey,
    mailbox_key: WrappedMailboxKey,
    write_public: MailboxWritePublicKey,
    write_key: WrappedMailboxWriteKey,
    version: u64,
}

impl SealedMailbox {
    /// The registration version the sealed keys are at.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Whether `mailbox` is this mailbox at this version (the compare of the
    /// store's compare-and-swap).
    #[must_use]
    pub fn is(&self, mailbox: &OwnMailbox) -> bool {
        self.mailbox_public == *mailbox.mailbox_public_key()
            && self.version == mailbox.registration_version()
    }

    /// The id of the mailbox the sealed keys belong to.
    #[must_use]
    pub fn mailbox_id(&self) -> MailboxId {
        self.mailbox_public.mailbox_id()
    }
}

impl RootKeyHandle {
    /// The own mailbox of `network`, opened; `None` when there is none.
    ///
    /// # Errors
    /// As `pigeon_store::own_mailboxes::load`.
    pub fn load_mailbox(
        &self,
        database: &Database,
        network: &NetworkId,
    ) -> Result<Option<OwnMailbox>, StoreError> {
        own_mailboxes::load(database, &self.root_key, network)
    }

    /// Makes the own mailbox of `network` with fresh keys, sealed at
    /// [`FIRST_REGISTRATION_VERSION`]; when another handle created it first,
    /// returns that one.
    ///
    /// # Errors
    /// [`StoreError`] when a key cannot be made, sealed or stored.
    pub fn create_mailbox(
        &self,
        database: &Database,
        network: &NetworkId,
        clock: &dyn Clock,
    ) -> Result<OwnMailbox, StoreError> {
        let (mailbox_key, write_key) = self.generate_mailbox_keys(clock)?;
        match own_mailboxes::create(
            database,
            &self.root_key,
            network,
            &mailbox_key,
            &write_key,
            FIRST_REGISTRATION_VERSION,
        ) {
            // Another handle won the race: its mailbox is the one, ours is dropped.
            Ok(_) | Err(StoreError::Mailbox(MailboxError::OwnMailboxAlreadyExists)) => {}
            Err(error) => return Err(error),
        }
        self.load_mailbox(database, network)?
            .ok_or(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
    }

    /// Stores an own mailbox of `network` with the given keys and registration
    /// version, as the registration of a network or the activation of a draft
    /// leaves it.
    ///
    /// # Errors
    /// As `pigeon_store::own_mailboxes::create`.
    pub fn create_mailbox_with_keys(
        &self,
        database: &Database,
        network: &NetworkId,
        mailbox_key: &MailboxKey,
        write_key: &MailboxWriteKey,
        registration_version: u64,
    ) -> Result<MailboxId, StoreError> {
        own_mailboxes::create(
            database,
            &self.root_key,
            network,
            mailbox_key,
            write_key,
            registration_version,
        )
    }

    /// Moves `mailbox` to its next registration version with a new write key,
    /// drops the key it superseded, and runs `also` in the same transaction with
    /// the advance it made; returns the mailbox as stored after the step. `also`
    /// sees the transaction and the advance, never the key.
    ///
    /// # Errors
    /// [`MailboxError::OwnMailboxChanged`] when the stored mailbox is no longer
    /// what `mailbox` was read from, the errors of `also` (nothing is written
    /// then) and the other store failures.
    pub fn rotate_mailbox_with(
        &self,
        database: &Database,
        mailbox: &OwnMailbox,
        clock: &dyn Clock,
        also: impl FnOnce(&Transaction<'_>, &Advance) -> Result<(), StoreError>,
    ) -> Result<OwnMailbox, StoreError> {
        let write_key = MailboxWriteKey::generate(&self.root_key, clock)?;
        own_mailboxes::advance_with(database, &self.root_key, mailbox, &write_key, also)?;
        self.load_mailbox(database, mailbox.network())?
            .ok_or(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
    }

    /// Takes the resting mailbox of `network` back into use at its next registration version, with a
    /// new write key made hedged under this key, and runs `also` in the same transaction. Returns
    /// the version, or `None` when no mailbox rests there: nothing is written then and `also` does
    /// not run. `also` sees the transaction and never the key.
    ///
    /// # Errors
    /// As `pigeon_store::own_mailboxes::wake_in`, the errors of the key and those of `also`; nothing
    /// is written then.
    pub fn wake_mailbox_with<E: From<StoreError>>(
        &self,
        database: &Database,
        network: &NetworkId,
        clock: &dyn Clock,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), E>,
    ) -> Result<Option<u64>, E> {
        let write_key = self.generate_write_key(clock)?;
        database.transaction(|transaction| {
            let woken = own_mailboxes::wake_in(transaction, &self.root_key, network, &write_key)?;
            if woken.is_some() {
                also(transaction)?;
            }
            Ok(woken)
        })
    }

    /// A new mailbox key and a first write key, made hedged under this key.
    ///
    /// # Errors
    /// The errors of `MailboxKey::generate` and `MailboxWriteKey::generate`.
    pub fn generate_mailbox_keys(
        &self,
        clock: &dyn Clock,
    ) -> Result<(MailboxKey, MailboxWriteKey), StoreError> {
        Ok((
            MailboxKey::generate(&self.root_key, clock)?,
            MailboxWriteKey::generate(&self.root_key, clock)?,
        ))
    }

    /// A new write key, made hedged under this key.
    ///
    /// # Errors
    /// The errors of `MailboxWriteKey::generate`.
    pub fn generate_write_key(&self, clock: &dyn Clock) -> Result<MailboxWriteKey, StoreError> {
        Ok(MailboxWriteKey::generate(&self.root_key, clock)?)
    }

    /// Seals `mailbox_key` and `write_key` under this key for the mailbox they
    /// make, at `version`.
    ///
    /// # Errors
    /// The errors of the key derivation and of the wrap.
    pub fn seal_mailbox(
        &self,
        mailbox_key: &MailboxKey,
        write_key: &MailboxWriteKey,
        version: u64,
    ) -> Result<SealedMailbox, StoreError> {
        let mailbox_public = mailbox_key.public_key()?;
        Ok(SealedMailbox {
            mailbox_public,
            mailbox_key: mailbox_key.wrap(&self.root_key)?,
            write_public: write_key.public_key()?,
            write_key: write_key.wrap(&self.root_key, &mailbox_public.mailbox_id())?,
            version,
        })
    }

    /// The same sealed mailbox at the next version with `write_key`, which must
    /// be a new key.
    ///
    /// # Errors
    /// [`MailboxError::OwnMailboxWriteKeyNotNew`] for the key it already holds,
    /// [`MailboxError::OwnMailboxVersionExhausted`] at the last version.
    pub fn advance_sealed(
        &self,
        sealed: &SealedMailbox,
        write_key: &MailboxWriteKey,
    ) -> Result<SealedMailbox, StoreError> {
        let write_public = write_key.public_key()?;
        if write_public == sealed.write_public {
            return Err(StoreError::Mailbox(MailboxError::OwnMailboxWriteKeyNotNew));
        }
        let version = sealed.version.checked_add(1).ok_or(StoreError::Mailbox(
            MailboxError::OwnMailboxVersionExhausted,
        ))?;
        Ok(SealedMailbox {
            mailbox_public: sealed.mailbox_public,
            mailbox_key: sealed.mailbox_key.clone(),
            write_public,
            write_key: write_key.wrap(&self.root_key, &sealed.mailbox_public.mailbox_id())?,
            version,
        })
    }

    /// The mailbox of `network` with its keys opened.
    ///
    /// # Errors
    /// [`MailboxError::MailboxKeyDoesNotOpen`] when a sealed key does not open
    /// under this key.
    pub fn open_sealed(
        &self,
        sealed: &SealedMailbox,
        network: &NetworkId,
    ) -> Result<OwnMailbox, StoreError> {
        let mailbox_key =
            MailboxKey::open_sealed(&self.root_key, &sealed.mailbox_key, &sealed.mailbox_public)
                .map_err(|_| StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen))?;
        let write_key = MailboxWriteKey::open_sealed(
            &self.root_key,
            &sealed.write_key,
            &sealed.mailbox_public.mailbox_id(),
            &sealed.write_public,
        )
        .map_err(|_| StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen))?;
        OwnMailbox::in_memory(network.clone(), mailbox_key, write_key, sealed.version)
    }
}
