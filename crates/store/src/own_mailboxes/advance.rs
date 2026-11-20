// SPDX-License-Identifier: AGPL-3.0-only
//! Moving an own mailbox to its next registration version (ADR 0021 section
//! 2.6, PS-500, PS-558): the compare-and-swap of the mailbox record, the write
//! key of the new version and the removal of the superseded one, as steps of
//! one transaction. Documented in [`super`].

use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_proto::mailbox_id::MailboxId;

use super::records::{MailboxRecord, mailbox_name, write_key_name};
use super::registered::{discard_stale_registrations_in, require_stored, stale_registrations};
use super::{OwnMailbox, require_written, write_key_record};
use crate::database::{Database, Transaction};
use crate::error::{MailboxError, StoreError};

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

/// Moves `mailbox` to the next registration version with `new_write_key`,
/// deletes the sealed write key of the version it leaves and the registered
/// records that name the version it leaves (PS-569), all in one transaction
/// (PS-558): a crash or an error leaves the mailbox exactly as it was. Returns
/// the step.
///
/// # Errors
///
/// See [`advance_in`]; [`MailboxError::OwnMailboxNotStored`] for a mailbox built
/// in memory, refused by [`stale_registrations`] before the transaction opens
/// (PS-734); [`MailboxError::OwnMailboxMalformed`] for a registered record name
/// that is not canonical (see [`stale_registrations`]).
pub fn advance(
    database: &Database,
    root_key: &RootKey,
    mailbox: &OwnMailbox,
    new_write_key: &MailboxWriteKey,
) -> Result<Advance, StoreError> {
    advance_with(database, root_key, mailbox, new_write_key, |_, _| Ok(()))
}

/// [`advance`] with one more write of the caller in its transaction: `also`
/// runs after every step of the advance, with the step, and its error rolls
/// the whole transaction back. The steps of an advance are listed here once,
/// so a caller that adds a write (the link of a rotation round, PS-808) cannot
/// leave one of them out.
///
/// # Errors
///
/// As [`advance`], and the error of `also`.
pub fn advance_with(
    database: &Database,
    root_key: &RootKey,
    mailbox: &OwnMailbox,
    new_write_key: &MailboxWriteKey,
    also: impl FnOnce(&Transaction<'_>, &Advance) -> Result<(), StoreError>,
) -> Result<Advance, StoreError> {
    let stale = stale_registrations(database, mailbox)?;
    database.transaction(|transaction| {
        let step = advance_in(transaction, root_key, mailbox, new_write_key)?;
        discard_superseded_write_key_in(transaction, &step)?;
        discard_stale_registrations_in(transaction, &stale)?;
        also(transaction, &step)?;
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
/// - [`MailboxError::OwnMailboxNotStored`]: `mailbox` was built in memory and
///   holds no stored bytes (checked first, before the new write key is sealed:
///   a caller error, not a damaged record, PS-734).
/// - [`MailboxError::OwnMailboxWriteKeyNotNew`]: `new_write_key` has the public
///   half of the current one.
/// - [`MailboxError::OwnMailboxVersionExhausted`]: the version cannot go up.
/// - [`MailboxError::OwnMailboxChanged`]: the stored mailbox is no longer what
///   `mailbox` was read from (checked first: a lost race is always this signal).
/// - [`MailboxError::OwnMailboxAlreadyExists`]: the mailbox is unchanged but a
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
    require_stored(mailbox)?;
    let mailbox_id = mailbox.mailbox_id();
    let previous_version = mailbox.registration_version;
    let version = previous_version.checked_add(1).ok_or(StoreError::Mailbox(
        MailboxError::OwnMailboxVersionExhausted,
    ))?;
    if new_write_key.public_key()? == mailbox.write_key.public_key()? {
        return Err(StoreError::Mailbox(MailboxError::OwnMailboxWriteKeyNotNew));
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
        StoreError::Mailbox(MailboxError::OwnMailboxChanged),
    )?;
    require_written(
        transaction.put_if_absent(
            &write_key_name(&mailbox_id, version),
            &write_record.encode(),
        )?,
        StoreError::Mailbox(MailboxError::OwnMailboxAlreadyExists),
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
