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
//! its database and root key, and the draft of a new device over memory. This module is
//! crate-private: no caller outside the crate reaches a mailbox key, implements the vault or makes
//! one, so no vault can hide the profile it wraps (rule A1 of ADR 0025 section 2.8.4).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pigeon_core::rotation::rounds::{self, DueRound};
use pigeon_crypto::clock::Clock;
use pigeon_key_protection::handle::RootKeyHandle;
use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;
use pigeon_store::{
    admission_tokens::HeldAdmission,
    database::{Database, Transaction},
    error::StoreError,
    own_mailboxes::{self, AcceptedVersion, OwnMailbox},
    rotation_mark,
};

use crate::{error::SdkError, identifiers::NetworkId};

mod own_grant;
mod proven_node;
mod send_permit;

pub(crate) use own_grant::{
    OwnMailboxGrant, is_registered_at, load_own_mailbox_or_fault, mailbox_node,
};
pub(crate) use pigeon_key_protection::handle::mailbox::FIRST_REGISTRATION_VERSION;
#[cfg(test)]
pub(crate) use proven_node::tests::RegisteredAt;
pub(crate) use proven_node::{ProvenNode, peer_id_of, same_node};
pub use send_permit::SendPermit;

/// The mailbox keys of this device, in the sealed store.
///
/// A secret holder: what it returns carries `MK` and `WK`, which zeroize on
/// drop and have no `Debug`, `Clone` or `Serialize`.
///
/// Crate-private: only [`Profile`](crate::Profile), [`SharedVault`] and the
/// draft of a new device implement it, and a caller reads no key through it.
pub(crate) trait MailboxVault {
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

    /// The registration version of `mailbox` that the node of `node_peer_id`
    /// accepted, as far as this device recorded it, with the address recorded
    /// beside it, or `None` when none was (never registered there, or a crash
    /// before the record was written).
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
        node_peer_id: &[u8],
    ) -> Result<Option<AcceptedVersion>, StoreError>;

    /// Records that `node` accepted the current registration version of
    /// `mailbox`.
    ///
    /// # Errors
    /// [`StoreError::BackendFault`], [`MailboxError::OwnMailboxNotStored`] for a mailbox
    /// made with `OwnMailbox::in_memory` (pass the one `load` returned, never
    /// one that was held in memory).
    fn mark_registered(&self, mailbox: &OwnMailbox, node: &ProvenNode) -> Result<(), StoreError>;

    /// Records that `node`, which holds the current registration version of
    /// `mailbox`, is reached at another address now: the grants of the version
    /// name that one (ADR 0021 section 2.3). Nothing is registered.
    ///
    /// # Errors
    /// [`MailboxError::OwnMailboxChanged`] when the record no longer says that
    /// the node holds this version, and the errors of
    /// [`MailboxVault::mark_registered`]. Nothing is written then.
    fn move_registered(&self, mailbox: &OwnMailbox, node: &ProvenNode) -> Result<(), StoreError>;

    /// The admission token held for the network of `mailbox` and the node of `issuer` (its
    /// `PeerId` as its handshake proved it), or `None`. A token that expired at `clock` is
    /// deleted here, unused, and is not returned (ADR 0021 section 2.3.1).
    ///
    /// Only a [`Profile`](crate::Profile) holds tokens; the other vaults keep the default and
    /// never send one.
    ///
    /// # Errors
    /// [`SdkError::ClockUnusable`], [`SdkError::Store`] (a record that is not exactly what the
    /// store writes included).
    fn held_admission(
        &self,
        _mailbox: &OwnMailbox,
        _issuer: &[u8],
        _clock: &dyn Clock,
    ) -> Result<Option<HeldAdmission>, SdkError> {
        Ok(None)
    }

    /// Deletes the admission token held for the network of `mailbox` and the node of `issuer`:
    /// the node spent it or answered that it cannot work. Nothing held is nothing to delete.
    ///
    /// # Errors
    /// [`SdkError::Store`].
    fn discard_admission(&self, _mailbox: &OwnMailbox, _issuer: &[u8]) -> Result<(), SdkError> {
        Ok(())
    }

    /// The lock that keeps at most one `Register` with a token in flight for this vault: held
    /// from the read of the token to the settle after the answer, so a second send waits and
    /// then reads what the first left (ADR 0021 section 2.3.1). `None` for a vault with no
    /// tokens.
    fn admission_in_flight(&self) -> Option<Arc<tokio::sync::Mutex<()>>> {
        None
    }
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
pub(crate) struct SharedVault(Arc<Mutex<Box<dyn MailboxVault + Send>>>);

impl SharedVault {
    /// Shares `vault`.
    pub(crate) fn new(vault: impl MailboxVault + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(vault))))
    }

    fn locked(&self) -> MutexGuard<'_, Box<dyn MailboxVault + Send>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl MailboxVault for SharedVault {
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
        node_peer_id: &[u8],
    ) -> Result<Option<AcceptedVersion>, StoreError> {
        self.locked().registered_version(mailbox, node_peer_id)
    }

    fn mark_registered(&self, mailbox: &OwnMailbox, node: &ProvenNode) -> Result<(), StoreError> {
        self.locked().mark_registered(mailbox, node)
    }

    fn move_registered(&self, mailbox: &OwnMailbox, node: &ProvenNode) -> Result<(), StoreError> {
        self.locked().move_registered(mailbox, node)
    }

    fn held_admission(
        &self,
        mailbox: &OwnMailbox,
        issuer: &[u8],
        clock: &dyn Clock,
    ) -> Result<Option<HeldAdmission>, SdkError> {
        self.locked().held_admission(mailbox, issuer, clock)
    }

    fn discard_admission(&self, mailbox: &OwnMailbox, issuer: &[u8]) -> Result<(), SdkError> {
        self.locked().discard_admission(mailbox, issuer)
    }

    fn admission_in_flight(&self) -> Option<Arc<tokio::sync::Mutex<()>>> {
        self.locked().admission_in_flight()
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

/// [`MailboxVault::load`] over a database and the root key handle of its profile.
///
/// # Errors
/// As [`MailboxVault::load`].
pub(crate) fn load_mailbox(
    database: &Database,
    key: &RootKeyHandle,
    network: &ProtoNetworkId,
) -> Result<Option<OwnMailbox>, StoreError> {
    key.load_mailbox(database, network)
}

/// [`MailboxVault::create`] over a database and the root key handle of its
/// profile.
///
/// # Errors
/// As [`MailboxVault::create`].
pub(crate) fn create_mailbox(
    database: &Database,
    key: &RootKeyHandle,
    network: &ProtoNetworkId,
    clock: &dyn Clock,
) -> Result<OwnMailbox, StoreError> {
    key.create_mailbox(database, network, clock)
}

/// [`MailboxVault::rotate`] over a database and the root key handle of its
/// profile. `also` writes in the transaction of the rotation.
///
/// # Errors
/// As [`MailboxVault::rotate`], and those of `also`. Nothing is written then.
pub(crate) fn rotate_mailbox(
    database: &Database,
    key: &RootKeyHandle,
    mailbox: &OwnMailbox,
    clock: &dyn Clock,
    also: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
) -> Result<OwnMailbox, StoreError> {
    key.rotate_mailbox_with(database, mailbox, clock, |transaction, _| also(transaction))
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
    key: &RootKeyHandle,
    mailbox: &OwnMailbox,
    round: &DueRound,
    clock: &dyn Clock,
) -> Result<OwnMailbox, StoreError> {
    key.rotate_mailbox_with(database, mailbox, clock, |transaction, step| {
        let read = rotation_mark::read_in(transaction)?;
        let verdict = rounds::link(&read, round, step.version())?;
        rotation_mark::apply_in(transaction, verdict)
    })
}

/// [`MailboxVault::registered_version`] over a database. The record lives in
/// `pigeon-store` ([`own_mailboxes::registered_version`], ADR 0021 section 2.3).
///
/// # Errors
/// As [`MailboxVault::registered_version`].
pub(crate) fn registered_version(
    database: &Database,
    mailbox: &OwnMailbox,
    node_peer_id: &[u8],
) -> Result<Option<AcceptedVersion>, StoreError> {
    own_mailboxes::registered_version(database, mailbox, node_peer_id)
}

/// [`MailboxVault::mark_registered`] over a database. The record lives in
/// `pigeon-store` ([`own_mailboxes::mark_registered`], ADR 0021 section 2.3).
///
/// # Errors
/// As [`MailboxVault::mark_registered`].
pub(crate) fn mark_registered(
    database: &Database,
    mailbox: &OwnMailbox,
    node: &ProvenNode,
) -> Result<(), StoreError> {
    own_mailboxes::mark_registered(database, mailbox, node.peer_id(), node.address())
}

#[cfg(test)]
mod shared_tests;
#[cfg(test)]
pub(crate) mod tests;
