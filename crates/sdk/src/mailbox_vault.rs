// SPDX-License-Identifier: AGPL-3.0-only
//! Where the mailbox keys of this device live: the sealed store (ADR 0021
//! sections 2.1 and 2.2, PS-500).
//!
//! A device has one mailbox per network, each with its own mailbox key `MK` and
//! write key `WK` (ADR 0021 section 2.1). They are made here, with hedged
//! randomness under the root key, sealed under that key in the same database
//! transaction that records them, and read back only through the store. The
//! keys never come from the device authentication key, the identity key or the
//! seed, and nothing in this crate can hand a mailbox the device key: there is
//! no parameter for it (the rule of PS-392 is reversed, ADR 0021 section 2.12).
//!
//! [`MailboxVault`] is the port the messenger uses; [`Profile`](crate::Profile)
//! implements it over its database and root key, and a test implements it over
//! a real database with the functions of this module.

use std::{
    fmt::Write as _,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use pigeon_crypto::{
    clock::Clock, local_protection::RootKey, mailbox_key::MailboxKey,
    mailbox_write_key::MailboxWriteKey,
};
use pigeon_proto::{identity_records::NetworkId, mailbox::MailboxId};
use pigeon_store::{
    database::Database,
    error::StoreError,
    own_mailboxes::{self, OwnMailbox},
};

/// The registration version of a new mailbox. The node accepts any version for
/// an id it holds no floor for (ADR 0021 section 2.3), so the first one is the
/// smallest that is not zero; a rotation adds one.
pub const FIRST_REGISTRATION_VERSION: u64 = 1;

/// The name of the record that remembers which registration version a node
/// accepted, followed by the network id and the node address, each in
/// lower-case hex and separated by a dot. A registration is local to one node
/// (ADR 0021 section 2.3), so a mailbox read from two nodes has two records. It
/// holds no secret: the mailbox id and a version, both of which the node knows.
const REGISTERED_RECORD_PREFIX: &str = "mailbox.registered.v1.";

/// Length of the value of that record: the mailbox id (32) and the version (8,
/// big endian).
const REGISTERED_VALUE_LEN: usize = 32 + 8;

/// The mailbox keys of this device, in the sealed store.
///
/// A secret holder: what it returns carries `MK` and `WK`, which zeroize on
/// drop and have no `Debug`, `Clone` or `Serialize`.
pub trait MailboxVault {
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
    /// 2.6). Returns the mailbox as stored after the step.
    ///
    /// # Errors
    /// [`StoreError::OwnMailboxChanged`] when the stored mailbox is no longer
    /// what `mailbox` was read from, [`StoreError`] for the other store
    /// failures.
    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError>;

    /// The registration version of `mailbox` that the node at `node_address`
    /// accepted, as far as this device recorded it, or `None` when none was
    /// (never registered there, a crash before the record was written, or a
    /// record of another mailbox).
    ///
    /// It decides whether a start registers again: a fresh signature over a
    /// version the node holds is other bytes, which the node refuses, so a
    /// device must not send the same version twice (ADR 0021 section 2.3).
    ///
    /// # Errors
    /// [`StoreError::Sqlite`].
    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_address: &str,
    ) -> Result<Option<u64>, StoreError>;

    /// Records that the node at `node_address` accepted the current
    /// registration version of `mailbox`.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`].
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

impl MailboxVault for SharedVault {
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

/// [`MailboxVault::load`] over a database and the root key of its profile.
///
/// # Errors
/// As [`MailboxVault::load`].
pub fn load_mailbox(
    database: &Database,
    root_key: &RootKey,
    network: &NetworkId,
) -> Result<Option<OwnMailbox>, StoreError> {
    own_mailboxes::load(database, root_key, network)
}

/// [`MailboxVault::create`] over a database and the root key of its profile.
///
/// # Errors
/// As [`MailboxVault::create`].
pub fn create_mailbox(
    database: &Database,
    root_key: &RootKey,
    network: &NetworkId,
    clock: &dyn Clock,
) -> Result<OwnMailbox, StoreError> {
    let mailbox_key = MailboxKey::generate(Some(root_key), clock)?;
    let write_key = MailboxWriteKey::generate(Some(root_key), clock)?;
    match own_mailboxes::create(
        database,
        root_key,
        network,
        &mailbox_key,
        &write_key,
        FIRST_REGISTRATION_VERSION,
    ) {
        // Another handle won the race: its mailbox is the one, ours is dropped.
        Ok(_) | Err(StoreError::OwnMailboxAlreadyExists) => {}
        Err(error) => return Err(error),
    }
    own_mailboxes::load(database, root_key, network)?.ok_or(StoreError::OwnMailboxMalformed)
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
    let write_key = MailboxWriteKey::generate(Some(root_key), clock)?;
    database.transaction(|transaction| {
        let step = own_mailboxes::advance_in(transaction, root_key, mailbox, &write_key)?;
        own_mailboxes::discard_superseded_write_key_in(transaction, &step)?;
        Ok(())
    })?;
    own_mailboxes::load(database, root_key, mailbox.network())?
        .ok_or(StoreError::OwnMailboxMalformed)
}

/// The record that remembers the version of the mailbox in `network` that the
/// node at `node_address` accepted.
fn registered_record_name(network: &NetworkId, node_address: &str) -> String {
    let mut name = String::from(REGISTERED_RECORD_PREFIX);
    push_hex(&mut name, network.as_bytes());
    name.push('.');
    push_hex(&mut name, node_address.as_bytes());
    name
}

fn push_hex(text: &mut String, bytes: &[u8]) {
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
}

/// [`MailboxVault::registered_version`] over a database.
///
/// A value that is not exactly a mailbox id and a version, or that names
/// another mailbox than `mailbox`, counts as no record: the only cost of
/// reading it so is one more registration attempt, which is safe.
///
/// # Errors
/// As [`MailboxVault::registered_version`].
pub fn registered_version(
    database: &Database,
    mailbox: &OwnMailbox,
    node_address: &str,
) -> Result<Option<u64>, StoreError> {
    let name = registered_record_name(mailbox.network(), node_address);
    let Some(value) = database.get(&name)? else {
        return Ok(None);
    };
    let Ok(value) = <[u8; REGISTERED_VALUE_LEN]>::try_from(value.as_slice()) else {
        return Ok(None);
    };
    let (stored_id, version) = value.split_at(32);
    if stored_id != mailbox.mailbox_id().as_bytes() {
        return Ok(None);
    }
    Ok(<[u8; 8]>::try_from(version).ok().map(u64::from_be_bytes))
}

/// [`MailboxVault::mark_registered`] over a database.
///
/// # Errors
/// As [`MailboxVault::mark_registered`].
pub fn mark_registered(
    database: &Database,
    mailbox: &OwnMailbox,
    node_address: &str,
) -> Result<(), StoreError> {
    let id: MailboxId = mailbox.mailbox_id();
    let mut value = Vec::with_capacity(REGISTERED_VALUE_LEN);
    value.extend_from_slice(id.as_bytes());
    value.extend_from_slice(&mailbox.registration_version().to_be_bytes());
    database.put(
        &registered_record_name(mailbox.network(), node_address),
        &value,
    )
}
