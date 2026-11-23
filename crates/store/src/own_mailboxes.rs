// SPDX-License-Identifier: AGPL-3.0-only
//! The mailboxes this device registered: for each network its mailbox key
//! `MK`, its current registration version and the write key `WK` of each
//! registration version (ADR 0021 sections 2.1, 2.2 and 2.6, PS-500).
//!
//! Both private keys are stored **only sealed** under the root key, as the
//! `WrappedMailboxKey` and `WrappedMailboxWriteKey` of `pigeon-crypto`
//! (ADR 0021 section 2.2). In a product build their scalar leaves its type
//! only through those seals, and the write key also through
//! `WriteGrant::append_to` of `pigeon-crypto` (ADR 0021 section 2.5), into a
//! payload that only a session encrypts; in a test build, tests also read both
//! through `pigeon_crypto::canary_bytes`.
//! The records sit inside the `SQLCipher` database like every other; no
//! secret is anywhere else. The types here hold secrets, so they have no
//! `Debug`, `Clone` or `Serialize`, and no error of this module carries a key,
//! a mailbox id or a network id.
//!
//! # Record names and layout
//!
//! All integers are big endian; all hex is lower case, and a name or a value
//! that is not exactly what this module writes is refused whole
//! ([`MailboxError::OwnMailboxMalformed`]), so one mailbox has one encoding.
//!
//! ```text
//! mailbox.own.v1.<network id, hex>                         one per (device, network)
//!   format (1) = 1 | MK_public (33) | registration_version (8) | sealed MK (61)      103 bytes
//!
//! mailbox.write-key.v1.<mailbox id, 64 hex>.<version, 16 hex>   one per (mailbox, version)
//!   format (1) = 1 | WK_public (33) | sealed WK (61)                                  95 bytes
//!
//! mailbox.registered.v1.<network id, hex>.<node address, UTF-8 bytes in hex>
//!   format (1) = 1 | mailbox id (32) | registered_version (8)                         41 bytes
//! ```
//!
//! The third record, written by [`mark_registered`], is the version of the
//! mailbox that the node at that address accepted (ADR 0021 sections 2.3 and
//! 2.6, PS-501, PS-569): one per (network, node), because a registration is
//! local to one node. It holds no secret and is not sealed. It is read by
//! [`registered_version`], which refuses a record of another length, format or
//! mailbox. A start registers again only when it differs from the current
//! version of the mailbox. [`advance`] removes the records of the network in
//! the transaction that moves the mailbox to its next version, and the new
//! version is recorded only after a node accepted it.
//!
//! - ADR 0021 section 2.1 gives a device one mailbox per network, so the network
//!   names the mailbox record. The mailbox id is not stored: it is
//!   `SHA-256("pigeon.mailbox-id.v1" || MK_public)`, computed from the
//!   validated canonical key each time, so id and key cannot disagree.
//! - A write key lives per registration version, in its own record named by
//!   the mailbox id and the version. The version in the name is 16 digits, so
//!   the names of one mailbox sort by version. The record of version `v` is
//!   therefore deletable on its own, in the same transaction that writes
//!   `v + 1` (PS-558): [`advance_in`] writes the record of the next version and
//!   moves the version of the mailbox record by compare-and-swap, and
//!   [`discard_superseded_write_key_in`] removes the record it superseded.
//! - The public halves sit in clear next to the sealed keys, because the
//!   crypto seal binds each key to its mailbox id and public half (the AAD
//!   of `mailbox_key_wrap`): a sealed key moved to the record of another
//!   mailbox or of another kind does not open, and an edited public half does
//!   not either. The registration version is **not** in the seal: a record
//!   copied whole to the row of another version of the same mailbox opens as
//!   the key it is, and so does a mailbox record copied to the name of another
//!   network. The `version` and `network` fields in the clear are therefore
//!   **not authenticated** on the native `SQLCipher` store. This is accepted,
//!   not fail-closed: moving a row needs the `SQLCipher` key, because the
//!   pages authenticate the record name and the value together, so an attacker
//!   without it can only roll the file back (accepted risk R7, bounded by the
//!   version floor of the node); an attacker with the database key, which is
//!   unwrapped from the root key and resident with it while the account is
//!   unlocked, already holds `MK` and can sign any registration, so binding
//!   the version or the network into the seal would add no protection. This
//!   assumes that every backend authenticates the record name together with
//!   the value; the web store must bind the name into the AEAD (PS-194).
//!
//! # Rules
//!
//! - **Canonical form first.** A stored value is checked for the format byte,
//!   its exact length and the canonical form of its public keys before any
//!   key is opened; a sealed key then gets the version window and length check
//!   of `from_bytes`, and the tag check of `open`.
//! - **A registration version only goes up by one** ([`advance_in`]), and
//!   never to the current write key of the mailbox (older ones may have been
//!   discarded, so they are not compared).
//! - **Compare-and-swap.** The mailbox record is replaced only if it is still
//!   exactly the bytes the caller read ([`OwnMailbox`] keeps them), in one
//!   statement; a lost race is [`MailboxError::OwnMailboxChanged`] and nothing
//!   is written.
//! - **Atomic with other writes.** [`create_in`] and [`advance_in`] write
//!   through a [`Transaction`], so the records of one step are stored together
//!   or not at all.

mod advance;
mod records;
mod registered;

pub use self::advance::{
    Advance, advance, advance_in, advance_with, discard_superseded_write_key_in,
};
pub use self::registered::{
    StaleRegistrations, discard_stale_registrations_in, mark_registered, registered_version,
    stale_registrations,
};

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
    /// A mailbox that lives only in memory, for a new device that is not
    /// active yet (ADR 0025 section 2.8.5, "Wipe"; PS-711): the keys are held
    /// here, nothing is written, and no [`Database`] is needed.
    ///
    /// The keys are moved in, so they zeroize when the value is dropped. The
    /// inputs get the checks [`load`] applies to a stored record: `network` is
    /// a [`NetworkId`], valid by construction, and each public half is
    /// derived from its key and read back through its canonical-form parser
    /// (33 bytes, type byte, canonical encoding), so a value built here has
    /// exactly the fields a stored one would have.
    ///
    /// The value has no stored bytes. [`advance_in`] therefore refuses it with
    /// [`MailboxError::OwnMailboxNotStored`] before it seals the new write key
    /// or runs its compare-and-swap or its insert: it writes nothing, even
    /// over a stored mailbox of the same network; [`advance`] refuses it
    /// earlier, with the same error from its read of the registered records.
    /// To advance a mailbox, store it with [`create`] and use what
    /// [`load`] returns. The value is meant for a caller without a database:
    /// [`mark_registered`], [`registered_version`] and [`stale_registrations`]
    /// refuse it with [`MailboxError::OwnMailboxNotStored`] and touch nothing,
    /// so no registration is recorded for a mailbox that was never stored.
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
/// mailbox (nothing is written), [`StoreError::Protection`] or
/// [`StoreError::Crypto`] when a key cannot be sealed, [`StoreError::Sqlite`].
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
/// length the writer cannot produce; [`StoreError::Sqlite`].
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

/// The networks this device has a mailbox in, in name order.
///
/// # Errors
///
/// [`MailboxError::OwnMailboxMalformed`] for a record name that is not the
/// canonical name of a network, [`StoreError::Sqlite`].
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
    /// test-support constructors (product keys are hedged, card PS-741).
    fn in_memory_mailbox() -> OwnMailbox {
        let mailbox_key = MailboxKey::generate_for_tests().expect("mailbox key");
        let write_key = MailboxWriteKey::generate_for_tests().expect("write key");
        let network = NetworkId::new(b"public".to_vec()).expect("network");
        OwnMailbox::in_memory(network, mailbox_key, write_key, 1).expect("in memory")
    }

    /// The compare-and-swap of `advance_in` matches on these bytes; empty
    /// matches no stored mailbox record (PS-719).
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
}
