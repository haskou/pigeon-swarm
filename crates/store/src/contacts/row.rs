// SPDX-License-Identifier: AGPL-3.0-only
//! One stored contact as the contact list reads it: every record of a contact is read once, and
//! what a signature check needs of it goes with the exact bytes it was read from.
//!
//! [`ContactRow`] is the contact record of one account, its layout, its pinned key and its account
//! checked at every read, with no signature. [`ContactRowNames`] says which contacts have no row in
//! the small families of a contact (the tombstone, the trust record, the mark that it wrote, the
//! local name), by the names of the rows alone: a list asks for no row that is not there, and a row
//! that is there is read by the module that owns it.

use std::collections::BTreeSet;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::handle::name::HandleName;
use zeroize::Zeroizing;

use super::codec::Rows;
use super::listing::account_of_rows;
use super::tombstone::{self, refuse_beside_tombstone};
use super::{ContactRecord, RESERVED_PREFIX, account_hex};
use crate::correspondents::trust;
use crate::database::{Database, RawRecords};
#[cfg(doc)]
use crate::error::ContactError;
use crate::error::StoreError;
use crate::{heard_from, local_names};

/// The exact bytes of a stored contact record, as one read gave them. Two are equal when every byte
/// is, so a check that was made of one holds for the other. It names a contact of the user, so it
/// has no `Debug`, `Clone`, `Display` or `Serialize`.
#[derive(PartialEq, Eq)]
pub struct ContactBytes(Zeroizing<Vec<u8>>);

/// The stored contact of one account, from one read of its record: who it is, the username it was
/// added by and the exact bytes. No signature was checked, so it is never trust. No `Debug`,
/// `Clone`, `Display` or `Serialize`: it names a contact of the user.
pub struct ContactRow {
    account_id: AccountId,
    username: Option<HandleName>,
    bytes: ContactBytes,
}

impl ContactRow {
    /// The account of the contact: the one the two keys of its stored `IdentityDoc` name, tied to
    /// the pinned key and to the name of the row.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The username the contact was added by, or `None` for one added any other way.
    #[must_use]
    pub const fn username(&self) -> Option<&HandleName> {
        self.username.as_ref()
    }

    /// The exact bytes of the record.
    #[must_use]
    pub const fn bytes(&self) -> &ContactBytes {
        &self.bytes
    }

    /// The exact bytes of the record, moved out.
    #[must_use]
    pub fn into_bytes(self) -> ContactBytes {
        self.bytes
    }

    /// The contact these bytes hold, as [`super::load`] gives it, with no further read. The caller
    /// verifies both signed records before it shows anything of them.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] for a device key that is not canonical.
    pub fn record(&self) -> Result<ContactRecord, StoreError> {
        ContactRecord::decode(&self.bytes.0, &self.account_id)
    }
}

/// The contact stored for `account_id`, or `None` when the profile has none. A tombstone beside it
/// is not looked for ([`ContactRowNames::refuse_beside_tombstone`]).
///
/// # Errors
///
/// [`ContactError::ContactMalformed`] for a record whose layout does not read back or that is not
/// the one of its account; [`StoreError::BackendFault`].
pub fn contact_row(
    database: &Database,
    account_id: &AccountId,
) -> Result<Option<ContactRow>, StoreError> {
    row_of_contact_named(database, &account_hex(account_id))
}

/// The contact whose record name ends in `account_hex`, or `None` when no contact is stored under
/// that name: the one read of a contact for a list, inside a transaction or outside one.
///
/// # Errors
///
/// As [`contact_row`].
pub(crate) fn row_of_contact_named(
    reader: &impl RawRecords,
    account_hex: &str,
) -> Result<Option<ContactRow>, StoreError> {
    let name = format!("{RESERVED_PREFIX}{account_hex}");
    let Some(bytes) = reader.get(&name)? else {
        return Ok(None);
    };
    let rows = Rows::read(&bytes)?;
    let account_id = account_of_rows(&name, &rows)?;
    Ok(Some(ContactRow {
        account_id,
        username: rows.into_username(),
        bytes: ContactBytes(bytes),
    }))
}

/// Which accounts may have a row in each small family of a contact. Only an absent row is ever
/// answered from it; a value is always read by its own module. It names contacts of the user, so it
/// has no `Debug`, `Clone`, `Display` or `Serialize`.
pub struct ContactRowNames(Option<StoredNames>);

/// What follows the prefix in the name of each row of a family: an account in hex. `local_names`
/// also holds `device.` and a device key in hex for each named device of the user: no account.
struct StoredNames {
    tombstones: BTreeSet<String>,
    trust: BTreeSet<String>,
    heard_from: BTreeSet<String>,
    local_names: BTreeSet<String>,
}

impl ContactRowNames {
    /// The names stored now, one walk of names for each family: for a read of every contact.
    ///
    /// # Errors
    ///
    /// [`StoreError::BackendFault`].
    pub fn stored(database: &Database) -> Result<Self, StoreError> {
        Ok(Self(Some(StoredNames {
            tombstones: hexes_after(database, tombstone::NAME_PREFIX)?,
            trust: hexes_after(database, trust::NAME_PREFIX)?,
            heard_from: hexes_after(database, heard_from::RESERVED_PREFIX)?,
            local_names: hexes_after(database, local_names::NAME_PREFIX)?,
        })))
    }

    /// No name was read, so every row may be there: for a read of one contact.
    #[must_use]
    pub const fn not_read() -> Self {
        Self(None)
    }

    /// Whether `account_id` may have a trust record.
    #[must_use]
    pub fn may_have_trust(&self, account_id: &AccountId) -> bool {
        self.may_have(account_id, |names| &names.trust)
    }

    /// Whether `account_id` may have the mark that it wrote.
    #[must_use]
    pub fn may_have_heard_from(&self, account_id: &AccountId) -> bool {
        self.may_have(account_id, |names| &names.heard_from)
    }

    /// Whether `account_id` may have a local name.
    #[must_use]
    pub fn may_have_local_name(&self, account_id: &AccountId) -> bool {
        self.may_have(account_id, |names| &names.local_names)
    }

    /// Refuses the held contact `account_id` when it stands beside a tombstone, as
    /// [`super::load`] does: what is read of it is shown as the contact's.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactTombstoneMalformed`] for a contact held beside a tombstone;
    /// [`StoreError::BackendFault`].
    pub fn refuse_beside_tombstone(
        &self,
        database: &Database,
        account_id: &AccountId,
    ) -> Result<(), StoreError> {
        if self.may_have(account_id, |names| &names.tombstones) {
            refuse_beside_tombstone(database, account_id)
        } else {
            Ok(())
        }
    }

    fn may_have(
        &self,
        account_id: &AccountId,
        family: impl FnOnce(&StoredNames) -> &BTreeSet<String>,
    ) -> bool {
        self.0
            .as_ref()
            .is_none_or(|names| family(names).contains(&account_hex(account_id)))
    }
}

/// What follows `prefix` in the name of every row under it, with no row read.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
pub(super) fn hexes_after(
    database: &Database,
    prefix: &str,
) -> Result<BTreeSet<String>, StoreError> {
    let names = database.names_with_prefix(prefix)?;
    Ok(names
        .iter()
        .filter_map(|name| name.strip_prefix(prefix))
        .map(str::to_owned)
        .collect())
}

#[cfg(test)]
mod tests;
