// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts a contact list shows, read from the profile file alone (ADR 0028 section 2.9).
//!
//! The list is the one enumeration of the accepted correspondents this profile holds a contact of
//! (the one of `Profile::grantees`, ADR 0021 section 2.5): an account the user added, wrote to first or
//! replied to. A stranger whose first message stored its records is a held contact but was never
//! accepted, so it cannot put itself, under a name it chose, among the contacts of the user. The
//! own account is never listed.
//!
//! A name is shown only from a profile that verifies, by the one body every held profile is read
//! through (`contact_profile::verified_again`), with the keys the contact record pins. A profile
//! that is absent, malformed or does not verify gives no name, and so does a contact record that
//! no longer verifies: the contact stays listed. A contact with no held profile costs no signature
//! check, so the list does not say that its stored keys verify. The signatures of the same bytes
//! are checked once in an open account ([`CheckedNames`]); a changed byte is checked again.
//!
//! The name the user gave a contact is read from its own row of the profile file and shown apart
//! from the display name; a row that does not read back leaves the contact listed with no local
//! name, and a failure of the database is the error of the whole list. The username a contact was
//! added by is read from its contact record, with no signature check, and is a label: the list
//! never looks it up again. A contact record that does not read back (a stored name that is not
//! canonical, a record held beside a tombstone) leaves the contact out and counted, like a trust
//! record that does not.
//!
//! The trust state is read from the trust record of the account. A malformed one is never read
//! as "not verified": that contact is left out and counted, as one whose contact record names no
//! account, whose correspondent record is malformed or whose mark that it wrote is malformed.
//! Only a failure of the database is an error, and it is the error of the whole list, never a
//! shorter list. No node is asked.
//!
//! One contact is read by its account too ([`Messenger::listed_contact`]), through the function
//! that reads each contact of the list. A contact the list leaves out and counts is an error there.

use std::sync::Arc;

use pigeon_crypto::account::AccountId;
use pigeon_store::{
    contacts::{ContactRow, ContactRowNames},
    correspondents::AcceptedBy,
    error::StoreError,
    local_names::LocalName,
};

use self::checked::CheckedName;
pub(crate) use self::checked::CheckedNames;
use super::{Messenger, contact_profile::verified_again};
use crate::{
    contacts::StoredContact,
    error::{SdkError, StoreCause},
    port::{DirectoryConnector, NodeConnector},
    profile::{ContactTrust, directory::AcceptedContact},
};

mod checked;

/// One contact of the list: its account, the display name of its verified profile, the name the
/// user gave it, the username it was added by, its trust state, how it was accepted and whether a
/// text of it was stored here. It names a contact of the user, so it has no `Debug`, `Clone`,
/// `Display` or `Serialize`.
pub(crate) struct ListedContact {
    /// The account, as the stored contact names it.
    pub(crate) account_id: AccountId,
    /// The display name of the profile held for the contact, verified again; `None` when no
    /// profile is held, the held one is malformed or does not verify, or the contact record no
    /// longer verifies. May be empty.
    pub(crate) display_name: Option<String>,
    /// The name the user gave the contact, as the profile file keeps it; `None` when the user gave
    /// none or the stored name does not read back.
    pub(crate) local_name: Option<String>,
    /// The username the contact was added by, as the contact record keeps it; `None` for a
    /// contact added any other way.
    pub(crate) username: Option<String>,
    /// The trust state the profile stores for the contact.
    pub(crate) trust: ContactTrust,
    /// How the contact was accepted and whether a text of it was stored here.
    pub(crate) accepted: AcceptedContact,
}

/// The contacts of the list and how many could not be read. It holds the user's contact graph,
/// so it has no `Debug`, `Clone`, `Display` or `Serialize`.
#[derive(Default)]
pub(crate) struct ContactListing {
    /// The contacts, ascending by the bytes of their account.
    pub(crate) contacts: Vec<ListedContact>,
    /// The contacts left out, by the record that could not be read: a contact record that names
    /// no account or does not read back (of an accepted correspondent: the contact of a stranger
    /// is never read), a malformed correspondent or trust record or mark that it wrote.
    pub(crate) unreadable: usize,
}

/// What reading one record of one contact came to, for a list that must not stop at one damaged
/// contact: the value, `None` for a record that is malformed or no longer verifies, and the error
/// only when the database itself failed.
pub(super) fn of_one_contact<T>(read: Result<T, SdkError>) -> Result<Option<T>, SdkError> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(error) if is_database_failure(&error) => Err(error),
        Err(_) => Ok(None),
    }
}

/// Whether `error` is a failure of the database and not of one contact's records: a store error
/// outside the contact family (a backend fault, a row or a page that failed its authentication).
/// A malformed contact, profile or trust record and a record that no longer verifies are damage
/// to one contact.
const fn is_database_failure(error: &SdkError) -> bool {
    match error {
        SdkError::Store(StoreCause(cause)) => !matches!(cause, StoreError::Contact(_)),
        _ => false,
    }
}

/// The contact `account_id` as the list shows it, with the trust state `trust_of` reads, the name
/// `name_of` reads, the name of the user `local_name_of` reads, the username `username_of` reads
/// and the acceptance `accepted_of` reads. The one place that says what each read does to a
/// contact, for the list and for the read of one contact: a trust state, a username or an
/// acceptance that cannot be read is the error, and a name or a local name that cannot be read
/// leaves the contact without it. Each is read once.
///
/// # Errors
/// The error of a trust state, a username or an acceptance that cannot be read, and a failure of
/// the database in any read ([`is_database_failure`]).
fn contact_from(
    account_id: AccountId,
    trust_of: impl FnOnce(&AccountId) -> Result<ContactTrust, SdkError>,
    name_of: impl FnOnce(&AccountId) -> Result<Option<String>, SdkError>,
    local_name_of: impl FnOnce(&AccountId) -> Result<Option<String>, SdkError>,
    username_of: impl FnOnce(&AccountId) -> Result<Option<String>, SdkError>,
    accepted_of: impl FnOnce(&AccountId) -> Result<AcceptedContact, SdkError>,
) -> Result<ListedContact, SdkError> {
    let trust = trust_of(&account_id)?;
    let username = username_of(&account_id)?;
    let accepted = accepted_of(&account_id)?;
    let display_name = of_one_contact(name_of(&account_id))?.flatten();
    let local_name = of_one_contact(local_name_of(&account_id))?.flatten();
    Ok(ListedContact {
        account_id,
        display_name,
        local_name,
        username,
        trust,
        accepted,
    })
}

impl ContactListing {
    /// Adds what the read of one contact came to: a contact that cannot be read is left out and
    /// counted.
    ///
    /// # Errors
    /// The error of a read that is a failure of the database ([`is_database_failure`]): it is the
    /// error of the whole listing.
    fn add(&mut self, read: Result<ListedContact, SdkError>) -> Result<(), SdkError> {
        match of_one_contact(read)? {
            Some(contact) => self.contacts.push(contact),
            None => self.unreadable += 1,
        }
        Ok(())
    }
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// The contacts of the contact list (see the module documentation), with nothing sorted for
    /// display. Reads each record of a contact once and writes nothing to the store.
    ///
    /// A contact that has a held profile costs the signature checks of its two stored records and
    /// of that profile, unless `checked` holds a name for exactly those bytes; a contact with none
    /// costs no signature check. `checked` then holds the names of this read and no other.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database; `checked` is as it was.
    pub(crate) fn listed_contacts(
        &self,
        checked: &mut CheckedNames,
    ) -> Result<ContactListing, SdkError> {
        let names = self.profile.contact_row_names()?;
        let mut listing = ContactListing::default();
        let mut of_this_read = CheckedNames::new();
        let skipped = self.profile.visit_accepted_contacts(|by, row| {
            let account_id = *row.account_id();
            listing.add(self.contact_of(by, row, &names, checked, |name| {
                of_this_read.keep(&account_id, Arc::clone(name));
            }))
        })?;
        listing.unreadable += skipped;
        *checked = of_this_read;
        Ok(listing)
    }

    /// The contact `account_id` as [`Messenger::listed_contacts`] lists it, or `None` for an
    /// account that the list neither holds nor counts: one the user did not accept, whose contact
    /// record is not read then, one with no contact record, and the own account. It reads the
    /// records of that account alone, with the checks its row costs in the list, and writes
    /// nothing; `checked` stays as the last read of the whole list left it.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a contact that the list leaves out and counts, and for a failure
    /// of the database.
    pub(crate) fn listed_contact(
        &self,
        account_id: &AccountId,
        checked: &CheckedNames,
    ) -> Result<Option<ListedContact>, SdkError> {
        self.profile
            .accepted_contact_row(account_id)?
            .map(|(by, row)| {
                self.contact_of(by, row, &ContactRowNames::not_read(), checked, |_| ())
            })
            .transpose()
    }

    /// The accepted contact of `row` with every other read of it: the one function behind the
    /// list and the read of one contact. `on_name` gets the name that was checked, now or before.
    /// Errors: as [`contact_from`].
    fn contact_of(
        &self,
        by: AcceptedBy,
        row: ContactRow,
        names: &ContactRowNames,
        checked: &CheckedNames,
        on_name: impl FnOnce(&Arc<CheckedName>),
    ) -> Result<ListedContact, SdkError> {
        let username = row.username().map(|name| name.as_str().to_owned());
        contact_from(
            *row.account_id(),
            |account_id| self.profile.listed_trust(names, account_id),
            |account_id| {
                let name = self.checked_name(row, checked.of(account_id))?;
                Ok(name.map(|name| {
                    on_name(&name);
                    name.display_name().to_owned()
                }))
            },
            |account_id| {
                let name = self.profile.listed_local_name(names, account_id)?;
                Ok(name.map(LocalName::into_string))
            },
            |account_id| {
                self.profile
                    .refuse_contact_beside_tombstone(names, account_id)?;
                Ok(username)
            },
            |account_id| {
                let heard_from = self.profile.listed_heard_from(names, account_id)?;
                Ok(AcceptedContact { by, heard_from })
            },
        )
    }

    /// The display name of the profile held for the contact of `row`, or `None` when no profile is
    /// held: `kept` when it is of exactly these bytes, else the name that the checks of the two
    /// records of the contact and of the profile give now.
    ///
    /// # Errors
    /// As [`Messenger::contact_profile`].
    fn checked_name(
        &self,
        row: ContactRow,
        kept: Option<&Arc<CheckedName>>,
    ) -> Result<Option<Arc<CheckedName>>, SdkError> {
        let Some(profile) = self.profile.held_contact_profile(row.account_id())? else {
            return Ok(None);
        };
        if let Some(kept) = kept.filter(|kept| kept.is_of(row.bytes(), &profile)) {
            return Ok(Some(Arc::clone(kept)));
        }
        let contact = StoredContact::from_record(row.account_id(), &row.record()?)?;
        let verified = verified_again(&profile, contact.identity_doc_crypto().keys())?;
        let display_name = verified.content().display_name.clone();
        Ok(Some(Arc::new(CheckedName::new(
            row.into_bytes(),
            profile,
            display_name,
        ))))
    }
}

#[cfg(test)]
mod tests;
