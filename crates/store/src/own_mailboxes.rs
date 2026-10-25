// SPDX-License-Identifier: AGPL-3.0-only
//! The mailboxes this device registered: for each network its mailbox key
//! `MK`, its current registration version and the write key `WK` of each
//! registration version (ADR 0021 sections 2.1, 2.2 and 2.6, PS-500).
//!
//! Both private keys are stored **only sealed** under the root key, as the
//! `WrappedMailboxKey` and `WrappedMailboxWriteKey` of `pigeon-crypto`
//! (PS-510). Their scalar never leaves its type except through those seals.
//! The records sit inside the `SQLCipher` database like every other; no
//! secret is anywhere else. The types here hold secrets, so they have no
//! `Debug`, `Clone` or `Serialize`, and no error of this module carries a key,
//! a mailbox id or a network id.
//!
//! # Record names and layout
//!
//! All integers are big endian; all hex is lower case, and a name or a value
//! that is not exactly what this module writes is refused whole
//! ([`StoreError::OwnMailboxMalformed`]), so one mailbox has one encoding.
//!
//! ```text
//! mailbox.own.v1.<network id, hex>                         one per (device, network)
//!   format (1) = 1 | MK_public (33) | registration_version (8) | sealed MK (61)      103 bytes
//!
//! mailbox.write-key.v1.<mailbox id, 64 hex>.<version, 16 hex>   one per (mailbox, version)
//!   format (1) = 1 | WK_public (33) | sealed WK (61)                                  95 bytes
//! ```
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
//!   statement; a lost race is [`StoreError::OwnMailboxChanged`] and nothing
//!   is written.
//! - **Atomic with other writes.** [`create_in`] and [`advance_in`] write
//!   through a [`Transaction`], so the records of one step are stored together
//!   or not at all.

mod records;

use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::mailbox_key::{MailboxKey, MailboxPublicKey};
use pigeon_crypto::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox::MailboxId;
use zeroize::Zeroizing;

use self::records::{
    MAILBOX_PREFIX, MailboxRecord, WriteKeyRecord, mailbox_name, network_of_name, write_key_name,
};
use crate::database::{Database, Transaction};
use crate::error::StoreError;
use crate::mailbox_names::open_error;

/// One mailbox of this device, read from the store with its keys opened.
///
/// A secret type: the keys zeroize on drop, and there is no `Debug`, `Clone` or
/// `Serialize`. It also holds the exact stored bytes of the mailbox record, which
/// [`advance_in`] compares against.
pub struct OwnMailbox {
    network: NetworkId,
    mailbox_public: MailboxPublicKey,
    registration_version: u64,
    mailbox_key: MailboxKey,
    write_key: MailboxWriteKey,
    stored: Zeroizing<Vec<u8>>,
}

impl OwnMailbox {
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

/// What [`advance_in`] did: the mailbox moved from `previous_version` to
/// `version`. Public data. Only [`advance_in`] makes one, and it is the proof
/// that [`discard_superseded_write_key_in`] asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advance {
    mailbox_id: MailboxId,
    previous_version: u64,
    version: u64,
}

impl Advance {
    /// The version the mailbox is at after the step.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The version the step left behind.
    #[must_use]
    pub const fn previous_version(&self) -> u64 {
        self.previous_version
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
/// [`StoreError::OwnMailboxAlreadyExists`] when the network already has a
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
        StoreError::OwnMailboxAlreadyExists,
    )?;
    require_written(
        transaction.put_if_absent(
            &write_key_name(&mailbox_id, registration_version),
            &write_record.encode(),
        )?,
        StoreError::OwnMailboxAlreadyExists,
    )?;
    Ok(mailbox_id)
}

/// The mailbox this device has in `network`, with its keys opened, or `None`
/// when it has none.
///
/// # Errors
///
/// [`StoreError::OwnMailboxMalformed`] for a record that is not exactly what
/// this module writes, or a mailbox without the write key of its current
/// version; [`StoreError::MailboxKeyDoesNotOpen`] for a sealed key that does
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
    let mailbox_key =
        MailboxKey::open(root_key, &record.sealed, &record.mailbox_public).map_err(open_error)?;
    let write_key = load_write_key(database, root_key, &mailbox_id, record.version)?
        .ok_or(StoreError::OwnMailboxMalformed)?;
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
/// [`StoreError::OwnMailboxMalformed`] for a record name that is not the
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
    MailboxWriteKey::open(root_key, &record.sealed, mailbox_id, &record.write_public)
        .map(Some)
        .map_err(open_error)
}

/// Moves `mailbox` to the next registration version with `new_write_key` and
/// deletes the sealed write key of the version it leaves, all in one
/// transaction (PS-558): a crash leaves both records or only the new one.
/// Returns the step.
///
/// # Errors
///
/// See [`advance_in`].
pub fn advance(
    database: &Database,
    root_key: &RootKey,
    mailbox: &OwnMailbox,
    new_write_key: &MailboxWriteKey,
) -> Result<Advance, StoreError> {
    database.transaction(|transaction| {
        let step = advance_in(transaction, root_key, mailbox, new_write_key)?;
        discard_superseded_write_key_in(transaction, &step)?;
        Ok(step)
    })
}

/// Moves `mailbox` (as the caller read it) to registration version `v + 1`
/// with `new_write_key`, inside a [`Transaction`]: the version of the mailbox
/// record is moved, by compare-and-swap on the bytes that were read, and the
/// sealed key of `v + 1` is written, together with the other writes of the
/// transaction. The key of version `v` stays until
/// [`discard_superseded_write_key_in`] is called in the same transaction.
///
/// # Errors
///
/// - [`StoreError::OwnMailboxWriteKeyNotNew`]: `new_write_key` has the public
///   half of the current one.
/// - [`StoreError::OwnMailboxVersionExhausted`]: the version cannot go up.
/// - [`StoreError::OwnMailboxChanged`]: the stored mailbox is no longer what
///   `mailbox` was read from (checked first: a lost race is always this signal).
/// - [`StoreError::OwnMailboxAlreadyExists`]: the mailbox is unchanged but a
///   stray record of version `v + 1` exists.
/// - [`StoreError::Protection`], [`StoreError::Crypto`]: sealing failed.
/// - [`StoreError::Sqlite`]: the database failed.
///
/// The caller returns the error from its closure to roll back.
pub fn advance_in(
    transaction: &Transaction<'_>,
    root_key: &RootKey,
    mailbox: &OwnMailbox,
    new_write_key: &MailboxWriteKey,
) -> Result<Advance, StoreError> {
    let mailbox_id = mailbox.mailbox_id();
    let previous_version = mailbox.registration_version;
    let version = previous_version
        .checked_add(1)
        .ok_or(StoreError::OwnMailboxVersionExhausted)?;
    if new_write_key.public_key()? == mailbox.write_key.public_key()? {
        return Err(StoreError::OwnMailboxWriteKeyNotNew);
    }
    let write_record = write_key_record(root_key, &mailbox_id, new_write_key)?;
    let next_mailbox_record = MailboxRecord::with_version(&mailbox.stored, version)?;
    // The compare-and-swap comes first: a stale read must be refused as
    // `OwnMailboxChanged` (the retry signal of PS-558), not as the permanent
    // `OwnMailboxAlreadyExists` that the winner's record of `v + 1` would give.
    require_written(
        transaction.replace_if(
            &mailbox_name(&mailbox.network),
            &mailbox.stored,
            &next_mailbox_record,
        )?,
        StoreError::OwnMailboxChanged,
    )?;
    require_written(
        transaction.put_if_absent(
            &write_key_name(&mailbox_id, version),
            &write_record.encode(),
        )?,
        StoreError::OwnMailboxAlreadyExists,
    )?;
    Ok(Advance {
        mailbox_id,
        previous_version,
        version,
    })
}

/// Deletes the sealed write key of the version that `advance` left behind,
/// inside the transaction that wrote its successor (PS-558). The record goes
/// only while the record of the new version is stored, in one statement, so a
/// step that did not write the successor discards nothing. Returns `false`
/// when the old record was not there.
///
/// # Errors
///
/// [`StoreError::Sqlite`].
pub fn discard_superseded_write_key_in(
    transaction: &Transaction<'_>,
    advance: &Advance,
) -> Result<bool, StoreError> {
    transaction.delete_if_present(
        &write_key_name(&advance.mailbox_id, advance.previous_version),
        &write_key_name(&advance.mailbox_id, advance.version),
    )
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

/// `Ok` when a compare-and-swap or an insert took effect, `refusal` otherwise.
const fn require_written(written: bool, refusal: StoreError) -> Result<(), StoreError> {
    if written { Ok(()) } else { Err(refusal) }
}
