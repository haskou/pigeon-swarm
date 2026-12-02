// SPDX-License-Identifier: AGPL-3.0-only
//! Where the mailbox keys of this device live: the sealed store (ADR 0021 sections 2.1 and 2.2).
//!
//! A device has one mailbox per network, each with its own mailbox key `MK` and write key `WK`
//! (section 2.1). They are made here, with hedged randomness under the root key, sealed under that
//! key in the same database transaction that records them, and read back only through the store.
//! The keys never come from the device authentication key, the identity key or the seed, and
//! nothing in this crate can hand a mailbox the device key: there is no parameter for it (section
//! 2.12).
//!
//! [`MailboxVault`] is the port the messenger uses; [`Profile`](crate::Profile) implements it over
//! its database and root key, and [`DatabaseVault`] is the vault of a caller with a database and
//! root key of its own. The trait is sealed, so no other type can implement it (rule A1 of ADR 0025
//! section 2.8.4).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pigeon_core::rotation::rounds::{self, DueRound};
use pigeon_crypto::{
    clock::Clock, local_protection::RootKey, mailbox_key::MailboxKey,
    mailbox_write_key::MailboxWriteKey,
};
use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;
use pigeon_store::{
    database::{Database, Transaction},
    error::{MailboxError, StoreError},
    own_mailboxes::{self, Advance, OwnMailbox},
    rotation_mark,
};

use crate::{error::SdkError, identifiers::NetworkId, linking::OwnLinking};

mod database_vault;
mod own_grant;
mod send_permit;

pub use database_vault::DatabaseVault;
pub(crate) use own_grant::{OwnMailboxGrant, load_own_mailbox_or_fault};
pub use send_permit::SendPermit;

/// The seal of [`MailboxVault`]: a trait of a module no other crate can name,
/// so no other crate can implement the vault (rule A1 of ADR 0025 section 2.8.4).
pub(crate) mod sealed {
    /// Implemented by the vaults of this crate only.
    pub trait Sealed {}
}

/// The registration version of a new mailbox. The node accepts any version for
/// an id it holds no floor for (ADR 0021 section 2.3), so the first one is the
/// smallest that is not zero; a rotation adds one.
pub const FIRST_REGISTRATION_VERSION: u64 = 1;

/// The mailbox keys of this device, in the sealed store.
///
/// A secret holder: what it returns carries `MK` and `WK`, which zeroize on
/// drop and have no `Debug`, `Clone` or `Serialize`.
///
/// Sealed: only [`Profile`](crate::Profile), [`SharedVault`], [`DatabaseVault`]
/// and the draft of a new device implement it. A vault a caller wrote that
/// delegated to a profile would not hand out the profile's linking state, and a
/// [`Messenger`](crate::Messenger) over it would make a second one, which
/// reopens the bypass of rule A1 of ADR 0025 section 2.8.4. A
/// caller with its own database and root key uses [`DatabaseVault`].
pub trait MailboxVault: sealed::Sealed {
    /// The linking state of the profile this vault is, if it is one.
    ///
    /// A [`Messenger`](crate::Messenger) over a vault that returns `Some` reads
    /// the mailbox with that state, so a device has exactly one state however
    /// many messengers it builds (rule A1 of ADR 0025 section 2.8.4). Only [`Profile`](crate::Profile) can return it:
    /// [`OwnLinking`] has no public constructor. A vault that is not a profile
    /// keeps the default, `None`, and the messenger then owns the state itself.
    fn linking(&self) -> Option<OwnLinking> {
        None
    }

    /// Refuses with [`SdkError::OwnDeviceRemoved`] when this device was removed
    /// from its account (ADR 0027 section 2.4): a removed device sends nothing
    /// for the account. Otherwise returns the [`SendPermit`] that one send for
    /// the account takes. Only a [`Profile`](crate::Profile) knows; the other
    /// vaults have no observed set, keep the default and never refuse (a vault
    /// that is no profile has no removed state to check).
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`]; the errors of reading the observed set.
    fn refuse_when_removed(&self) -> Result<SendPermit<'_>, SdkError> {
        Ok(SendPermit::unchecked())
    }

    /// The mailbox this device has in `network`, with its keys opened, or `None`
    /// when it has none.
    ///
    /// # Errors
    /// [`StoreError`] for a record that is malformed or does not open.
    fn load(&self, network: &NetworkId) -> Result<Option<OwnMailbox>, StoreError>;

    /// Makes the mailbox key and the first write key of `network`, stores them
    /// sealed at [`FIRST_REGISTRATION_VERSION`] and returns the mailbox. When
    /// another handle created the mailbox first, returns that one.
    ///
    /// # Errors
    /// [`StoreError`] when a key cannot be made, sealed or stored.
    fn create(&self, network: &NetworkId, clock: &dyn Clock) -> Result<OwnMailbox, StoreError>;

    /// Moves `mailbox` to the next registration version with a new write key,
    /// and drops the key it superseded, in one transaction (ADR 0021 section
    /// 2.6), together with the records of the nodes that accepted the version
    /// it leaves (ADR 0021 section 2.3). Returns the mailbox as stored after the step.
    ///
    /// # Errors
    /// [`MailboxError::OwnMailboxChanged`] when the stored mailbox is no longer
    /// what `mailbox` was read from, [`StoreError`] for the other store
    /// failures.
    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError>;

    /// The registration version of `mailbox` that the node at `node_address`
    /// accepted, as far as this device recorded it, or `None` when none was
    /// (never registered there, or a crash before the record was written).
    ///
    /// It decides whether a start registers again: a fresh signature over a
    /// version the node holds is other bytes, which the node refuses, so a
    /// device must not send the same version twice (ADR 0021 section 2.3).
    ///
    /// # Errors
    /// [`MailboxError::OwnMailboxMalformed`] for a record that is not exactly
    /// what the store writes or names another mailbox, [`StoreError::BackendFault`],
    /// [`MailboxError::OwnMailboxNotStored`] for a mailbox made with
    /// `OwnMailbox::in_memory` (pass the one `load` returned, never one that
    /// was held in memory).
    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_address: &str,
    ) -> Result<Option<u64>, StoreError>;

    /// Records that the node at `node_address` accepted the current
    /// registration version of `mailbox`.
    ///
    /// # Errors
    /// [`StoreError::BackendFault`], [`MailboxError::OwnMailboxNotStored`] for a mailbox
    /// made with `OwnMailbox::in_memory` (pass the one `load` returned, never
    /// one that was held in memory).
    fn mark_registered(&self, mailbox: &OwnMailbox, node_address: &str) -> Result<(), StoreError>;
}

/// A [`MailboxVault`] that can be shared between a messenger and the tasks that
/// use it.
///
/// A database connection is `Send` but not `Sync`, so the vault sits behind a
/// lock; every call of the trait is synchronous and the lock is never held
/// across an `await`. A call that panicked left the store as its transaction
/// left it (a step is written whole or not at all), so a poisoned lock is
/// taken over, not turned into a second panic.
#[derive(Clone)]
pub struct SharedVault(Arc<Mutex<Box<dyn MailboxVault + Send>>>);

impl SharedVault {
    /// Shares `vault`.
    pub fn new(vault: impl MailboxVault + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(vault))))
    }

    fn locked(&self) -> MutexGuard<'_, Box<dyn MailboxVault + Send>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl sealed::Sealed for SharedVault {}

impl MailboxVault for SharedVault {
    fn linking(&self) -> Option<OwnLinking> {
        self.locked().linking()
    }

    fn refuse_when_removed(&self) -> Result<SendPermit<'_>, SdkError> {
        // The inner vault decides; its permit borrows the lock guard, so it is
        // spent here and a permit for this handle is made in its place.
        self.locked()
            .refuse_when_removed()
            .map(|_inner| SendPermit::unchecked())
    }

    fn load(&self, network: &NetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        self.locked().load(network)
    }

    fn create(&self, network: &NetworkId, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        self.locked().create(network, clock)
    }

    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        self.locked().rotate(mailbox, clock)
    }

    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_address: &str,
    ) -> Result<Option<u64>, StoreError> {
        self.locked().registered_version(mailbox, node_address)
    }

    fn mark_registered(&self, mailbox: &OwnMailbox, node_address: &str) -> Result<(), StoreError> {
        self.locked().mark_registered(mailbox, node_address)
    }
}

/// [`MailboxVault::load`] of `vault` for a network as the lower crates hold it.
///
/// # Errors
/// As [`MailboxVault::load`].
pub(crate) fn load_for(
    vault: &(impl MailboxVault + ?Sized),
    network: &ProtoNetworkId,
) -> Result<Option<OwnMailbox>, StoreError> {
    vault.load(&NetworkId::from_proto(network.clone()))
}

/// [`MailboxVault::create`] of `vault` for a network as the lower crates hold it.
///
/// # Errors
/// As [`MailboxVault::create`].
pub(crate) fn create_for(
    vault: &(impl MailboxVault + ?Sized),
    network: &ProtoNetworkId,
    clock: &dyn Clock,
) -> Result<OwnMailbox, StoreError> {
    vault.create(&NetworkId::from_proto(network.clone()), clock)
}

/// [`MailboxVault::load`] over a database and the root key of its profile.
///
/// # Errors
/// As [`MailboxVault::load`].
pub(crate) fn load_mailbox(
    database: &Database,
    root_key: &RootKey,
    network: &ProtoNetworkId,
) -> Result<Option<OwnMailbox>, StoreError> {
    own_mailboxes::load(database, root_key, network)
}

/// [`MailboxVault::create`] over a database and the root key of its profile.
///
/// # Errors
/// As [`MailboxVault::create`].
pub(crate) fn create_mailbox(
    database: &Database,
    root_key: &RootKey,
    network: &ProtoNetworkId,
    clock: &dyn Clock,
) -> Result<OwnMailbox, StoreError> {
    let mailbox_key = MailboxKey::generate(root_key, clock)?;
    let write_key = MailboxWriteKey::generate(root_key, clock)?;
    match own_mailboxes::create(
        database,
        root_key,
        network,
        &mailbox_key,
        &write_key,
        FIRST_REGISTRATION_VERSION,
    ) {
        // Another handle won the race: its mailbox is the one, ours is dropped.
        Ok(_) | Err(StoreError::Mailbox(MailboxError::OwnMailboxAlreadyExists)) => {}
        Err(error) => return Err(error),
    }
    own_mailboxes::load(database, root_key, network)?
        .ok_or(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
}

/// [`MailboxVault::rotate`] over a database and the root key of its profile.
///
/// # Errors
/// As [`MailboxVault::rotate`].
pub fn rotate_mailbox(
    database: &Database,
    root_key: &RootKey,
    mailbox: &OwnMailbox,
    clock: &dyn Clock,
) -> Result<OwnMailbox, StoreError> {
    rotate_with(database, root_key, mailbox, clock, |_, _| Ok(()))
}

/// The rotation of one round of the revoke rotation (spec section 4.5.7; row
/// W5 of section 3.2.1): as [`rotate_mailbox`], and the sealed `round` is linked
/// to the version the mailbox reaches, all in **one** transaction. A crash
/// leaves either the mailbox as it was and the round unlinked, or the new
/// version, its key and the link together: never a link without its key (the
/// round would wait for ever) nor a key without its link (a restart would make
/// a second one).
///
/// # Errors
/// As [`MailboxVault::rotate`], and the errors of
/// `pigeon_core::rotation::rounds::link` (a round that is not sealed in the
/// store or is linked already). Nothing is written then.
pub(crate) fn rotate_mailbox_for_round(
    database: &Database,
    root_key: &RootKey,
    (mailbox, round): (&OwnMailbox, &DueRound),
    clock: &dyn Clock,
) -> Result<OwnMailbox, StoreError> {
    rotate_with(database, root_key, mailbox, clock, |transaction, step| {
        let read = rotation_mark::read_in(transaction)?;
        let verdict = rounds::link(&read, round, step.version())?;
        rotation_mark::apply_in(transaction, verdict)
    })
}

/// A new write key for `mailbox`, the advance to its next version with `also`
/// in the same transaction (`own_mailboxes::advance_with`), and the mailbox as
/// stored after it.
fn rotate_with(
    database: &Database,
    root_key: &RootKey,
    mailbox: &OwnMailbox,
    clock: &dyn Clock,
    also: impl FnOnce(&Transaction<'_>, &Advance) -> Result<(), StoreError>,
) -> Result<OwnMailbox, StoreError> {
    let write_key = MailboxWriteKey::generate(root_key, clock)?;
    own_mailboxes::advance_with(database, root_key, mailbox, &write_key, also)?;
    own_mailboxes::load(database, root_key, mailbox.network())?
        .ok_or(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
}

/// [`MailboxVault::registered_version`] over a database. The record lives in
/// `pigeon-store` ([`own_mailboxes::registered_version`], ADR 0021 section 2.3).
///
/// # Errors
/// As [`MailboxVault::registered_version`].
pub fn registered_version(
    database: &Database,
    mailbox: &OwnMailbox,
    node_address: &str,
) -> Result<Option<u64>, StoreError> {
    own_mailboxes::registered_version(database, mailbox, node_address)
}

/// [`MailboxVault::mark_registered`] over a database. The record lives in
/// `pigeon-store` ([`own_mailboxes::mark_registered`], ADR 0021 section 2.3).
///
/// # Errors
/// As [`MailboxVault::mark_registered`].
pub fn mark_registered(
    database: &Database,
    mailbox: &OwnMailbox,
    node_address: &str,
) -> Result<(), StoreError> {
    own_mailboxes::mark_registered(database, mailbox, node_address)
}

#[cfg(test)]
pub(crate) mod tests;
