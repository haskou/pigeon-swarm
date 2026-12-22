// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts a contact list shows, read from the profile file alone (ADR 0028 section 2.9).
//!
//! The list is the one enumeration of the accepted correspondents this profile holds a contact of
//! (`Profile::grantees`, ADR 0021 section 2.5): an account the user added, wrote to first or
//! replied to. A stranger whose first message stored its records is a held contact but was never
//! accepted, so it cannot put itself, under a name it chose, among the contacts of the user. The
//! own account is never listed.
//!
//! A name is shown only from a profile that verifies: the held profile goes through
//! `Messenger::held_profile_verified`, the one path a profile is shown through, with the keys
//! the contact record pins. A profile that is absent, malformed or does not verify gives no name,
//! and so does a contact record that no longer verifies: the contact stays listed. A contact with
//! no held profile costs no signature check, so the list does not say that its stored keys
//! verify.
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
//! account or whose correspondent record is malformed. Only a failure of the database is an
//! error, and it is the error of the whole list, never a shorter list. No node is asked.

use pigeon_crypto::account::AccountId;
use pigeon_store::{error::StoreError, local_names::LocalName};

use super::Messenger;
use crate::{
    error::{SdkError, StoreCause},
    port::{DirectoryConnector, NodeConnector},
    profile::ContactTrust,
};

/// One contact of the list: its account, the display name of its verified profile, the name the
/// user gave it, the username it was added by and its trust state. It names a contact of the
/// user, so it has no `Debug`, `Clone`, `Display` or `Serialize`.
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
}

/// The contacts of the list and how many could not be read. It holds the user's contact graph,
/// so it has no `Debug`, `Clone`, `Display` or `Serialize`.
pub(crate) struct ContactListing {
    /// The contacts, ascending by the bytes of their account.
    pub(crate) contacts: Vec<ListedContact>,
    /// The contacts left out, by the record that could not be read: a contact record that names
    /// no account or does not read back (of an accepted correspondent: the contact of a stranger
    /// is never read), a malformed correspondent or trust record.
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

/// The listing of the accepted `accounts`, each with the trust state `trust_of` reads, the name
/// `name_of` reads, the name of the user `local_name_of` reads and the username `username_of`
/// reads; `skipped` contacts were left out before. The one place that says what the read of one
/// contact does to the list: a trust state or a username that cannot be read leaves the contact
/// out and counts it (the contact record it comes from does not read back), a name or a local
/// name that cannot be read leaves the row without it, and a failure of the database in any read
/// is the error of the whole listing.
///
/// # Errors
/// The first error of `trust_of`, `name_of`, `local_name_of` or `username_of` that is a failure
/// of the database ([`is_database_failure`]).
fn listing_of(
    accounts: Vec<AccountId>,
    skipped: usize,
    mut trust_of: impl FnMut(&AccountId) -> Result<ContactTrust, SdkError>,
    mut name_of: impl FnMut(&AccountId) -> Result<Option<String>, SdkError>,
    mut local_name_of: impl FnMut(&AccountId) -> Result<Option<String>, SdkError>,
    mut username_of: impl FnMut(&AccountId) -> Result<Option<String>, SdkError>,
) -> Result<ContactListing, SdkError> {
    let mut unreadable = skipped;
    let mut contacts = Vec::with_capacity(accounts.len());
    for account_id in accounts {
        let Some(trust) = of_one_contact(trust_of(&account_id))? else {
            unreadable += 1;
            continue;
        };
        let Some(username) = of_one_contact(username_of(&account_id))? else {
            unreadable += 1;
            continue;
        };
        let display_name = of_one_contact(name_of(&account_id))?.flatten();
        let local_name = of_one_contact(local_name_of(&account_id))?.flatten();
        contacts.push(ListedContact {
            account_id,
            display_name,
            local_name,
            username,
            trust,
        });
    }
    Ok(ContactListing {
        contacts,
        unreadable,
    })
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// The contacts of the contact list (see the module documentation), with nothing sorted for
    /// display. Reads the store and writes nothing.
    ///
    /// Every contact that has a held profile costs the signature checks of its two stored records
    /// and of that profile; a contact with none costs no signature check.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database.
    pub(crate) fn listed_contacts(&self) -> Result<ContactListing, SdkError> {
        let accepted = self.profile.grantees()?;
        listing_of(
            accepted.accounts,
            accepted.skipped,
            |account_id| self.profile.contact_trust_crypto(account_id),
            |account_id| self.listed_name(account_id),
            |account_id| {
                Ok(self
                    .profile
                    .contact_local_name(account_id)?
                    .map(LocalName::into_string))
            },
            |account_id| {
                Ok(self
                    .profile
                    .contact_username(account_id)?
                    .map(|name| name.as_str().to_owned()))
            },
        )
    }

    /// The display name of the profile held for the contact `account_id`, verified again, or
    /// `None` when no profile is held. Errors: as [`Messenger::contact_profile`].
    pub(super) fn listed_name(&self, account_id: &AccountId) -> Result<Option<String>, SdkError> {
        // The held row is read first, without a signature: a contact with no profile must not
        // cost the checks of its two stored records on every read of the list.
        if self.profile.held_contact_profile(account_id)?.is_none() {
            return Ok(None);
        }
        let verified = self.held_profile_verified(account_id)?;
        Ok(verified.map(|verified| verified.content().display_name.clone()))
    }
}

#[cfg(test)]
mod tests;
