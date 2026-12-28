// SPDX-License-Identifier: AGPL-3.0-only
//! The mailboxes this device registered: per network the mailbox key `MK`, its registration
//! version and the write key `WK` of each version (ADR 0021 sections 2.1, 2.2 and 2.6).
//!
//! Both private keys are stored only sealed under the root key (`WrappedMailboxKey`,
//! `WrappedMailboxWriteKey`). The types hold secrets, so they have no `Debug`, `Clone` or
//! `Serialize`, and no error of this module carries a key, a mailbox id or a network id.
//!
//! Records: `mailbox.own.v1.<network>` (103 bytes), `mailbox.write-key.v1.<mailbox>.<version>` (95
//! bytes), `mailbox.registered.v1.<network>.<node peer id>` (43 to 297 bytes, module `registered`),
//! and `mailbox.rest.v1.<network>` (103 bytes, module `rest`) in the place of the first one while
//! the use of the network has ended on this device. The layouts, the derived mailbox id and the
//! accepted risk R7 (the seal does not authenticate version or network) are in ADR 0021 section
//! 2.5.3, `own_mailboxes.rs`.
//! Rules: canonical form before any key is opened, and a value that is not exactly what this
//! module writes is refused whole; a version goes up by one only ([`advance_in`]); a record is
//! replaced only if it is still the bytes the caller read (`OwnMailboxChanged`); [`create_in`] and
//! [`advance_in`] write through a [`Transaction`].

mod advance;
mod records;
mod registered;
mod rest;

pub use self::advance::{
    Advance, advance, advance_in, advance_with, discard_superseded_write_key_in,
};
pub use self::registered::{
    AcceptedVersion, StaleRegistrations, discard_stale_registrations_in, holds_registration,
    mark_registered, mark_registered_with, move_registered_with, registered_version,
    stale_registrations,
};
pub(crate) use self::rest::{count_in, rest_in};
pub use self::rest::{is_in_use_in, is_resting, is_resting_in, wake_in};

use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::mailbox_key::{MailboxKey, MailboxPublicKey};
use pigeon_crypto::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;
use zeroize::Zeroizing;

use self::records::{
    MAILBOX_PREFIX, MailboxRecord, WriteKeyRecord, mailbox_name, network_of_name, write_key_name,
};
use crate::database::{Database, Transaction};
use crate::error::{MailboxError, StoreError};
use crate::mailbox_names::open_error;

/// One mailbox of this device, read from the store with its keys opened
/// ([`load`]), or held in memory only ([`OwnMailbox::in_memory`]).
///
/// A secret type: the keys zeroize on drop, and there is no `Debug`, `Clone` or
/// `Serialize`. A loaded value also holds the exact stored bytes of the mailbox
/// record, which [`advance_in`] compares against; an in-memory value holds none.
pub struct OwnMailbox {
    network: NetworkId,
    mailbox_public: MailboxPublicKey,
    registration_version: u64,
    mailbox_key: MailboxKey,
    write_key: MailboxWriteKey,
    stored: Zeroizing<Vec<u8>>,
}

impl OwnMailbox {
    /// A mailbox that lives only in memory, for a new device that is not active
    /// yet (ADR 0025 section 2.8.5, "Wipe"): the keys are held here, nothing is
    /// written, and no [`Database`] is needed.
    ///
    /// The keys are moved in, so they zeroize on drop. The inputs get the checks
    /// [`load`] applies (a valid [`NetworkId`]; each public half derived from its
    /// key and read back through its canonical-form parser: 33 bytes, type byte,
    /// canonical encoding), so the value has exactly the fields a stored one would
    /// have.
    ///
    /// It has no stored bytes: [`advance_in`] refuses it with
    /// [`MailboxError::OwnMailboxNotStored`] before it seals or writes anything,
    /// even over a stored mailbox of the same network, and [`advance`],
    /// [`mark_registered`], [`move_registered_with`], [`registered_version`] and
    /// [`stale_registrations`] refuse it with the same error and touch nothing, so
    /// no registration is recorded for a mailbox never stored.
    /// To advance a mailbox, store it with [`create`] and use what [`load`] returns.
    ///
    /// # Errors
    ///
    /// [`StoreError::Crypto`] when a key does not give a public half, and
    /// [`MailboxError::OwnMailboxMalformed`] when a public half is not in
    /// canonical form; neither happens for a key made by `pigeon-crypto`.
    pub fn in_memory(
        network: NetworkId,
        mailbox_key: MailboxKey,
        write_key: MailboxWriteKey,
        registration_version: u64,
    ) -> Result<Self, StoreError> {
        let mailbox_public = canonical_mailbox_public(&mailbox_key)?;
        canonical_write_public(&write_key)?;
        Ok(Self {
            network,
            mailbox_public,
            registration_version,
            mailbox_key,
            write_key,
            stored: Zeroizing::new(Vec::new()),
        })
    }

    /// The network the mailbox is registered in.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// The mailbox id, computed from the stored `MK_public`.
    #[must_use]
    pub fn mailbox_id(&self) -> MailboxId {
        self.mailbox_public.mailbox_id()
    }

    /// `MK_public`.
    #[must_use]
    pub const fn mailbox_public_key(&self) -> &MailboxPublicKey {
        &self.mailbox_public
    }

    /// The current registration version.
    #[must_use]
    pub const fn registration_version(&self) -> u64 {
        self.registration_version
    }

    /// The mailbox key `MK`, to sign reads and registrations with.
    #[must_use]
    pub const fn mailbox_key(&self) -> &MailboxKey {
        &self.mailbox_key
    }

    /// The write key `WK` of the current registration version.
    #[must_use]
    pub const fn write_key(&self) -> &MailboxWriteKey {
        &self.write_key
    }
}

/// Stores a new mailbox of this device in `network`, at `registration_version`,
/// with its first write key, in one transaction.
///
/// Returns the mailbox id. The keys are sealed under `root_key` bound to that
/// id; the first registration version is the caller's (the store does not
/// choose protocol values).
///
/// # Errors
///
/// [`MailboxError::OwnMailboxAlreadyExists`] when the network already has a
/// mailbox, [`MailboxError::NetworkNotInUse`] when its mailbox rests because the
/// use of the network ended (nothing is written in both), [`StoreError::Protection`] or
/// [`StoreError::Crypto`] when a key cannot be sealed, [`StoreError::BackendFault`].
pub fn create(
    database: &Database,
    root_key: &RootKey,
    network: &NetworkId,
    mailbox_key: &MailboxKey,
    write_key: &MailboxWriteKey,
    registration_version: u64,
) -> Result<MailboxId, StoreError> {
    database.transaction(|transaction| {
        create_in(
            transaction,
            root_key,
            network,
            mailbox_key,
            write_key,
            registration_version,
        )
    })
}

/// As [`create`], inside a [`Transaction`]: the two records are stored with the
/// other writes of the transaction or not at all.
///
/// # Errors
///
/// As [`create`]. The caller returns the error from its closure to roll the
/// transaction back.
pub fn create_in(
    transaction: &Transaction<'_>,
    root_key: &RootKey,
    network: &NetworkId,
    mailbox_key: &MailboxKey,
    write_key: &MailboxWriteKey,
    registration_version: u64,
) -> Result<MailboxId, StoreError> {
    if is_resting_in(transaction, network)? {
        return Err(StoreError::Mailbox(MailboxError::NetworkNotInUse));
    }
    let mailbox_public = mailbox_key.public_key()?;
    let mailbox_id = mailbox_public.mailbox_id();
    let mailbox_record = MailboxRecord {
        mailbox_public,
        version: registration_version,
        sealed: mailbox_key.wrap(root_key)?,
    };
    let write_record = write_key_record(root_key, &mailbox_id, write_key)?;
    require_written(
        transaction.put_if_absent(&mailbox_name(network), &mailbox_record.encode())?,
        StoreError::Mailbox(MailboxError::OwnMailboxAlreadyExists),
    )?;
    require_written(
        transaction.put_if_absent(
            &write_key_name(&mailbox_id, registration_version),
            &write_record.encode(),
        )?,
        StoreError::Mailbox(MailboxError::OwnMailboxAlreadyExists),
    )?;
    Ok(mailbox_id)
}

/// The mailbox this device has in `network`, with its keys opened, or `None`
/// when it has none.
///
/// # Errors
///
/// [`MailboxError::OwnMailboxMalformed`] for a record that is not exactly what
/// this module writes, or a mailbox without the write key of its current
/// version; [`MailboxError::MailboxKeyDoesNotOpen`] for a sealed key that does
/// not open for its mailbox; [`StoreError::Protection`] for a format version or
/// length the writer cannot produce; [`StoreError::BackendFault`].
pub fn load(
    database: &Database,
    root_key: &RootKey,
    network: &NetworkId,
) -> Result<Option<OwnMailbox>, StoreError> {
    let Some(stored) = database.get(&mailbox_name(network))? else {
        return Ok(None);
    };
    let record = MailboxRecord::decode(&stored)?;
    let mailbox_id = record.mailbox_public.mailbox_id();
    let mailbox_key = MailboxKey::open_sealed(root_key, &record.sealed, &record.mailbox_public)
        .map_err(open_error)?;
    let write_key = load_write_key(database, root_key, &mailbox_id, record.version)?
        .ok_or(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))?;
    Ok(Some(OwnMailbox {
        network: network.clone(),
        mailbox_public: record.mailbox_public,
        registration_version: record.version,
        mailbox_key,
        write_key,
        stored,
    }))
}

/// The registration version in the stored record of the own mailbox of `network`, or `None` when
/// there is none. The record is read strictly and no key is opened.
///
/// # Errors
///
/// [`MailboxError::OwnMailboxMalformed`] for a record that is not exactly what this module writes;
/// [`StoreError::Protection`] for a sealed key of another format; [`StoreError::BackendFault`].
pub fn stored_version(database: &Database, network: &NetworkId) -> Result<Option<u64>, StoreError> {
    database
        .get(&mailbox_name(network))?
        .map(|stored| MailboxRecord::decode(&stored).map(|record| record.version))
        .transpose()
}

/// The networks this device has a mailbox in, in name order.
///
/// # Errors
///
/// [`MailboxError::OwnMailboxMalformed`] for a record name that is not the
/// canonical name of a network, [`StoreError::BackendFault`].
pub fn networks(database: &Database) -> Result<Vec<NetworkId>, StoreError> {
    database
        .names_with_prefix(MAILBOX_PREFIX)?
        .iter()
        .map(|name| network_of_name(name))
        .collect()
}

/// The write key of `mailbox_id` at `registration_version`, or `None` when
/// that version's record is not stored (for instance after it was superseded
/// and discarded).
///
/// # Errors
///
/// As [`load`].
pub fn load_write_key(
    database: &Database,
    root_key: &RootKey,
    mailbox_id: &MailboxId,
    registration_version: u64,
) -> Result<Option<MailboxWriteKey>, StoreError> {
    let Some(stored) = database.get(&write_key_name(mailbox_id, registration_version))? else {
        return Ok(None);
    };
    let record = WriteKeyRecord::decode(&stored)?;
    MailboxWriteKey::open_sealed(root_key, &record.sealed, mailbox_id, &record.write_public)
        .map(Some)
        .map_err(open_error)
}

/// Seals `write_key` for `mailbox_id` and pairs it with its public half.
fn write_key_record(
    root_key: &RootKey,
    mailbox_id: &MailboxId,
    write_key: &MailboxWriteKey,
) -> Result<WriteKeyRecord, StoreError> {
    let write_public: MailboxWritePublicKey = write_key.public_key()?;
    Ok(WriteKeyRecord {
        write_public,
        sealed: write_key.wrap(root_key, mailbox_id)?,
    })
}

/// `MK_public` of `mailbox_key`, read back through the parser [`load`] uses,
/// so it is in canonical form.
fn canonical_mailbox_public(mailbox_key: &MailboxKey) -> Result<MailboxPublicKey, StoreError> {
    let derived = mailbox_key.public_key()?;
    MailboxPublicKey::from_serialized(&derived.serialize())
        .map_err(|_| StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
}

/// `WK_public` of `write_key`, read back through the parser [`load`] uses, so
/// it is in canonical form.
fn canonical_write_public(
    write_key: &MailboxWriteKey,
) -> Result<MailboxWritePublicKey, StoreError> {
    let derived = write_key.public_key()?;
    MailboxWritePublicKey::from_serialized(&derived.serialize())
        .map_err(|_| StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
}

/// `Ok` when a compare-and-swap or an insert took effect, `refusal` otherwise.
const fn require_written(written: bool, refusal: StoreError) -> Result<(), StoreError> {
    if written { Ok(()) } else { Err(refusal) }
}

#[cfg(test)]
mod tests {
    use zeroize::ZeroizeOnDrop;

    use super::*;

    /// Compiles only for a type that zeroizes on drop.
    const fn zeroizes_on_drop<T: ZeroizeOnDrop>(_: &T) {}

    /// A mailbox from real keys of the operating system generator, through the
    /// test-support constructors (product keys are hedged).
    fn in_memory_mailbox() -> OwnMailbox {
        let mailbox_key = MailboxKey::generate_for_tests().expect("mailbox key");
        let write_key = MailboxWriteKey::generate_for_tests().expect("write key");
        let network = NetworkId::new(b"public".to_vec()).expect("network");
        OwnMailbox::in_memory(network, mailbox_key, write_key, 1).expect("in memory")
    }

    /// The compare-and-swap of `advance_in` matches on these bytes; empty
    /// matches no stored mailbox record.
    #[test]
    fn an_in_memory_mailbox_holds_no_stored_bytes() {
        assert!(in_memory_mailbox().stored.is_empty());
    }

    /// The destructuring names every field with no `..`: a field added later
    /// must be classified here before this test compiles.
    #[test]
    fn every_secret_field_of_an_in_memory_mailbox_zeroizes_on_drop() {
        let mailbox = in_memory_mailbox();
        let OwnMailbox {
            network: _,
            mailbox_public: _,
            registration_version: _,
            mailbox_key,
            write_key,
            stored,
        } = &mailbox;
        zeroizes_on_drop(mailbox_key);
        zeroizes_on_drop(write_key);
        zeroizes_on_drop(stored);
    }

    #[test]
    fn an_in_memory_mailbox_cannot_be_copied_or_printed() {
        assert!(!implements!(OwnMailbox: Clone));
        assert!(!implements!(OwnMailbox: std::fmt::Debug));
        assert!(!implements!(OwnMailbox: std::fmt::Display));
        // The negative control of the probe: a type that has the traits reads true.
        assert!(implements!(Advance: Clone));
        assert!(implements!(Advance: std::fmt::Debug));
    }
}
