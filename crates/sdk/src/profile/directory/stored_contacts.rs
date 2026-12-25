// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of the profile: read back with their records verified,
//! and replaced by a newer accepted record in one compare-and-swap of the
//! store. The rules that decide are in [`crate::contacts`]; this module only
//! moves the records between them and the database.

use std::cell::Cell;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::identity_records::device_list::reload::StoredRevocations;
use pigeon_store::{
    contacts::{self, ContactRecord},
    database::Transaction,
    error::{ContactError, StoreError},
    kept_nodes as stored_kept_nodes,
};

use crate::identifiers::AccountId as SdkAccountId;
use crate::profile::{
    Profile,
    directory::{contact_device_notices, revoked_rows, trust::mark_identity_change_in},
    transaction::SWAP_ROUNDS,
};
use crate::{
    contacts::{FoldOutcome, Folded, KnownTrust, Source, StoredContact, fold_answers},
    error::{SdkError, StoreCause},
};

pub(in crate::profile) mod accept;
mod kept_nodes;

use self::accept::{Accepted, AcceptedFrom};

/// The writes of a caller that go in the transaction of the contact they belong to, given that
/// contact as the transaction leaves it.
type TransactionWrites<'a> = &'a dyn Fn(&Transaction<'_>, &StoredContact) -> Result<(), StoreError>;

/// A contact as the store holds it and as the SDK reads it back.
pub(crate) struct ReadContact {
    /// The record exactly as stored (the `expected` of the next compare-and-swap).
    record: ContactRecord,
    /// The contact, both records verified again.
    pub(in crate::profile) contact: StoredContact,
}

/// What it means that the profile holds no contact when a call stores the records it fetched.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::profile) enum NoContact {
    /// The account is new to the profile: its records make its contact.
    New,
    /// The contact was held when the call began, so it was deleted while the call waited for a
    /// node: nothing is written back.
    Deleted,
}

impl NoContact {
    /// For a call that began with a held contact (`held_at_start`) or with none.
    pub(in crate::profile) const fn after(held_at_start: bool) -> Self {
        if held_at_start {
            Self::Deleted
        } else {
            Self::New
        }
    }
}

impl ReadContact {
    /// The record exactly as stored.
    pub(in crate::profile) const fn record(&self) -> &ContactRecord {
        &self.record
    }

    /// The contact, both records verified again.
    pub(crate) const fn contact(&self) -> &StoredContact {
        &self.contact
    }

    /// The contact alone, for a caller that commits nothing on it.
    pub(crate) fn into_contact(self) -> StoredContact {
        self.contact
    }
}

impl Profile {
    /// The contact stored for `account_id`, with both records verified again,
    /// or `None` when the profile has none.
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] when a stored record no longer verifies;
    /// [`SdkError::Store`] for a record the store cannot read.
    pub(crate) fn contact_crypto(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<StoredContact>, SdkError> {
        Ok(self.read_contact(account_id)?.map(|read| read.contact))
    }

    /// The contact stored for `account_id`, with both records verified again,
    /// or `None` when the profile has none.
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] when a stored record no longer verifies;
    /// [`SdkError::Store`] for a record the store cannot read.
    pub fn contact(&self, account_id: &SdkAccountId) -> Result<Option<StoredContact>, SdkError> {
        self.contact_crypto(account_id.as_crypto())
    }

    /// The contact stored for `account_id` with the record it was read from;
    /// both records are verified again by `StoredContact::from_record`.
    pub(in crate::profile) fn read_contact(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<ReadContact>, SdkError> {
        let Some(record) = contacts::load(&self.database, account_id)? else {
            return Ok(None);
        };
        let contact = StoredContact::from_record(account_id, &record)?;
        Ok(Some(ReadContact { record, contact }))
    }

    /// The revoked keys of the tombstone of `account_id` when the profile holds no contact for it
    /// (`read` is `None`); `None` for a held contact and for an account never deleted. They are
    /// applied to the contact its records make (`StoredContact::with_deleted_revocations`), and
    /// the store checks the rest of the tombstone in the transaction that writes the contact
    /// (ADR 0011 section 2.6.7, "The re-add of a deleted account").
    ///
    /// # Errors
    /// [`SdkError::Store`] with `ContactTombstoneMalformed` for a tombstone that does not read
    /// back, which is never taken for none.
    pub(in crate::profile) fn deleted_contact_revocations(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
    ) -> Result<Option<StoredRevocations>, SdkError> {
        if read.is_some() {
            return Ok(None);
        }
        Ok(contacts::load_tombstone(&self.database, account_id)?
            .map(|tombstone| tombstone.revocations().clone()))
    }

    /// Writes `contact` over the record `read` came from (`None`: none stored)
    /// in one compare-and-swap; equal bytes are rewritten, so it still fails if
    /// another handle changed them. Errors: `ContactMalformed` (the record
    /// would not read back or would admit more than `contact`; nothing
    /// written), `ContactChanged`, the store's.
    pub(in crate::profile) fn store_contact(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
    ) -> Result<(), SdkError> {
        self.store_contact_with(account_id, read, contact, |_| Ok(()))
            .map(drop)
    }

    /// As [`Profile::store_contact`], in one transaction with the writes `also`
    /// makes: stored together or not at all (ADR 0011 section 2.6, step 6). The
    /// same transaction deletes the session rows of every key `contact` newly
    /// revokes (point 6.5) after `also` wrote, and raises one removed-device
    /// notice for each and counts the devices `contact` adds, unless no contact
    /// was stored before (point 6.6).
    pub(in crate::profile) fn store_contact_with(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
    ) -> Result<ReadContact, SdkError> {
        self.store_contact_flagged(account_id, read, contact, |writes, _| {
            also(writes).map_err(SdkError::from)
        })
    }

    /// As [`Profile::store_contact_with`], for writes that fail with an error of their own and
    /// need to know whether this write of the contact removed the tombstone of a deleted account
    /// (the head of a message request keeps that flag, ADR 0011 section 2.6.7). `E` is the error
    /// of the closure and of the transaction; the errors of the store and of the contact rules
    /// convert into it.
    pub(in crate::profile) fn store_contact_flagged<E: From<StoreError> + From<SdkError>>(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
        also: impl FnOnce(&Transaction<'_>, bool) -> Result<(), E>,
    ) -> Result<ReadContact, E> {
        let stored = ReadContact {
            record: contact.to_record()?,
            contact: contact.clone(),
        };
        self.store_record_with(account_id, read, &stored, also)?;
        Ok(stored)
    }

    /// Stores `basis` again, unchanged, in one transaction with the writes
    /// `also` makes: the swap fails with `ContactChanged` when the stored
    /// contact no longer is the record `basis` was read from, so what `also`
    /// commits was decided on the contact as it still is. No signature is
    /// verified. Errors: `ContactChanged`, and `also`'s.
    pub(in crate::profile) fn commit_on_unchanged_contact(
        &self,
        basis: &ReadContact,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
    ) -> Result<(), SdkError> {
        self.store_record_with(
            basis.contact.account_id_crypto(),
            Some(basis),
            basis,
            |writes, _| also(writes),
        )
        .map_err(SdkError::from)
    }

    /// The transaction behind every write of a contact: the swap of `held` for
    /// `new`, `also`, the deletion of the rows of the keys `new` newly revokes
    /// and, when a contact was stored before, one notice for each of those keys
    /// (those `new` does not hold as revoked are counted in the aggregate) and
    /// the count of the devices `new` adds; the wake fires after the commit, and so does the
    /// change of a name.
    fn store_record_with<E: From<StoreError>>(
        &self,
        account_id: &AccountId,
        held: Option<&ReadContact>,
        new: &ReadContact,
        also: impl FnOnce(&Transaction<'_>, bool) -> Result<(), E>,
    ) -> Result<(), E> {
        let (expected, record) = (held.map(ReadContact::record), new.record());
        let newly_revoked = revoked_rows::newly_revoked_by_store(held, new);
        let keys: Vec<_> = newly_revoked.iter().map(|(_, key)| *key).collect();
        let queue = self.queue_drop();
        let raised = self.database.transaction::<_, E>(|writes| {
            // Also when the contact is unchanged: replacing a record by itself
            // is how the transaction checks that the stored contact still is
            // the one read. Another handle may have stored a revocation in the
            // gap, and what `also` commits was decided against the older read.
            let tombstone_removed = contacts::replace_in(writes, account_id, expected, record)?;
            also(writes, tombstone_removed)?;
            revoked_rows::delete_rows(writes, account_id, &keys, &queue)?;
            // The notices come from the same diff, in the same transaction:
            // the list and its notices are stored together or not at all
            // (ADR 0011 section 2.6, merge list, point 6.6).
            Ok(contact_device_notices::raise(
                writes,
                account_id,
                held,
                new,
                &newly_revoked,
            )?)
        })?;
        // After the commit only: a rolled-back transaction announces nothing.
        if raised {
            self.contact_device_notices.wake();
        }
        // Other keys can end the check of the held profile, and with it the name. The first record
        // of an accepted account (one the linking carried over) makes it a listed contact; when the
        // acceptance does not read back it is told too, for a change too many costs one read and a
        // missing one leaves an old name on the screen.
        let renamed = match expected {
            Some(held) => held != record,
            None => self.is_correspondent_crypto(account_id).unwrap_or(true),
        };
        if renamed {
            self.name_changes.tell(account_id);
        }
        Ok(())
    }

    /// Stores the `IdentityDoc` and `DeviceList` bytes a node served for
    /// `account_id` as the contact's last accepted records in one
    /// compare-and-swap. A `DeviceList` goes first to the stale step (ADR 0011
    /// section 2.6, points 6.1, 6.2): an older list or a fork stores only what
    /// it revoked, a fork returns `PeerEquivocation`.
    ///
    /// # Errors
    /// `PeerRecord`, `PeerEquivocation`, `Store` (`ContactChanged`).
    pub(crate) fn accept_contact_crypto(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<StoredContact, SdkError> {
        self.accept_contact_answers(account_id, &[(identity_doc, device_list)])
    }

    /// Stores the `IdentityDoc` and `DeviceList` bytes a node served for
    /// `account_id` as the contact's last accepted records in one
    /// compare-and-swap. A `DeviceList` goes first to the stale step (ADR 0011
    /// section 2.6, points 6.1, 6.2): an older list or a fork stores only what
    /// it revoked, a fork returns `PeerEquivocation`.
    ///
    /// # Errors
    /// `PeerRecord`, `PeerEquivocation`, `Store` (`ContactChanged`).
    pub fn accept_contact(
        &self,
        account_id: &SdkAccountId,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<StoredContact, SdkError> {
        self.accept_contact_crypto(account_id.as_crypto(), identity_doc, device_list)
    }

    /// Every answer of a fetch that asked several nodes, accepted for
    /// `account_id`. **Every** answer goes to the contact rules, the lower ones
    /// included (ADR 0011 section 2.6, point 6.1: keeping only the highest
    /// would drop a revocation), in ascending order of version and bytes, so
    /// the result does not depend on the answer order.
    ///
    /// # Errors
    /// The first refusal when none was accepted; `Transport` for no answer at
    /// all (rule R3).
    pub(crate) fn accept_contact_answers(
        &self,
        account_id: &AccountId,
        answers: &[(&[u8], &[u8])],
    ) -> Result<StoredContact, SdkError> {
        self.accept_answers_into_basis(Source::Served, account_id, answers)
            .map(|stored| stored.contact)
    }

    /// Adds the contact that `answers` prove, for an account that came from no card and no entry
    /// of a lookup (the first sight of an account the linking carried): as
    /// [`Profile::accept_contact_answers`], and then `account_id` joins the
    /// accepted correspondents (ADR 0021 section 2.5) in a transaction of its
    /// own ([`Profile::accept_on`]), only when the fold reports no refusal
    /// (point 6.1) and the account is not marked changed. What the answers
    /// taught, a mark included, stays stored when the account is not accepted.
    /// Inside this crate only.
    ///
    /// # Errors
    /// As there, and those of [`Profile::accept_on`];
    /// `ChangedIdentityNotAccepted` also when the answers were refused and
    /// brought the mark.
    pub(crate) fn add_contact_from_answers(
        &self,
        account_id: &AccountId,
        answers: &[(&[u8], &[u8])],
    ) -> Result<StoredContact, SdkError> {
        self.add_contact_answered(account_id, answers, AcceptedFrom::Other, &|_, _| Ok(()))
            .map(|accepted| accepted.contact)
    }

    /// As [`Profile::add_contact_from_answers`] for the account of an entry a username lookup
    /// found: the contact is also labelled with `username`, the name of that entry, in the same
    /// write that makes it a correspondent. A refused add stores no label. The label is not an
    /// identity: the account is the one the answers prove. An entry names no node, so the nodes
    /// kept with the contact are deleted with that write; the answer says whether there were any.
    pub(crate) fn add_contact_from_entry_answers(
        &self,
        account_id: &AccountId,
        answers: &[(&[u8], &[u8])],
        username: &HandleName,
    ) -> Result<(Accepted, bool), SdkError> {
        // Read after the commit only: a transaction that rolls back is the error of the add.
        let removed = Cell::new(false);
        let accepted = self.add_contact_answered(
            account_id,
            answers,
            AcceptedFrom::Entry(username),
            &|writes, _| {
                removed.set(stored_kept_nodes::delete_in(writes, account_id)?);
                Ok(())
            },
        )?;
        Ok((accepted, removed.get()))
    }

    /// The body of every add: the contact with what the answers taught of it, whose active devices
    /// then count as fetched in this open, then its correspondent record, the texts of its message
    /// request, its label and the writes of `also` in one transaction.
    fn add_contact_answered(
        &self,
        account_id: &AccountId,
        answers: &[(&[u8], &[u8])],
        from: AcceptedFrom<'_>,
        also: TransactionWrites<'_>,
    ) -> Result<Accepted, SdkError> {
        let basis = self
            .accept_answers_into_basis(Source::Served, account_id, answers)
            .map_err(|refused| self.refusal_of_records(account_id, refused))?;
        self.record_fetched_devices(basis.contact());
        self.accept_on(basis, from, also)
    }

    /// The username of the contact `account_id`, read from the contact record with no signature
    /// check and no check of a device key, or `None` for a contact that has none and for an
    /// account with no contact.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a record the store cannot read (`ContactMalformed` for a stored
    /// name that is not canonical).
    pub(crate) fn contact_username(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<HandleName>, SdkError> {
        Ok(contacts::username_of(&self.database, account_id)?)
    }

    /// [`Profile::accept_answers_after_wait`] for a caller to which an account with no contact is
    /// always a new one: an add, and a caller that waited for no node since it read the contact.
    pub(in crate::profile) fn accept_answers_into_basis(
        &self,
        source: Source,
        account_id: &AccountId,
        answers: &[(&[u8], &[u8])],
    ) -> Result<ReadContact, SdkError> {
        self.accept_answers_after_wait(source, account_id, answers, NoContact::New)
    }

    /// The decision and the store behind every acceptance of records, as
    /// [`Profile::accept_contact_answers`] for records of `source`: folds
    /// `answers` and stores what they taught in one compare-and-swap; a lost swap
    /// decides again (`SWAP_ROUNDS`). A proved identity change
    /// (`contacts::conflict`) is marked on every exit. Returns the contact with
    /// the record it was stored as (or read as, when the answers taught nothing
    /// and nothing was written): the basis of the compare-and-swap of a send or an
    /// add that decides on the contact it just settled.
    ///
    /// `no_contact` says what it means that none is held now. It is asked of the read that each
    /// swap is decided on, so a contact deleted between that read and the swap is caught too.
    ///
    /// # Errors
    /// `ProfileNotAContact` for a contact that was deleted ([`NoContact::Deleted`]), with nothing
    /// written; else as [`Profile::accept_contact_answers`].
    pub(in crate::profile) fn accept_answers_after_wait(
        &self,
        source: Source,
        account_id: &AccountId,
        answers: &[(&[u8], &[u8])],
        no_contact: NoContact,
    ) -> Result<ReadContact, SdkError> {
        for _ in 0..SWAP_ROUNDS {
            let read = self.read_contact(account_id)?;
            if read.is_none() && no_contact == NoContact::Deleted {
                return Err(SdkError::ProfileNotAContact);
            }
            let deleted = self.deleted_contact_revocations(account_id, read.as_ref())?;
            let held = read.as_ref().map(|read| &read.contact);
            let trust = self.trust_before_acceptance(account_id, held)?;
            let known = KnownTrust::of(&trust);
            let FoldOutcome { result, change } =
                fold_answers(source, held, known, account_id, answers);
            let mark =
                |writes: &Transaction<'_>| mark_identity_change_in(writes, &trust, change.as_ref());
            let folded = match result {
                Ok(folded) => folded,
                Err(refused) => match self.mark_identity_change(&trust, change.as_ref()) {
                    Ok(()) => return Err(refused),
                    Err(StoreError::Contact(ContactError::TrustChanged)) => continue,
                    Err(other) => return Err(other.into()),
                },
            };
            let (contact, refusal) = match folded {
                Folded::Changed { contact, refusal } => {
                    let contact = match &deleted {
                        Some(deleted) => contact.with_deleted_revocations(deleted)?,
                        None => *contact,
                    };
                    (Box::new(contact), refusal)
                }
                Folded::Unchanged => {
                    let basis = read.ok_or(StoreError::Contact(ContactError::ContactMalformed))?;
                    if change.is_none() {
                        return Ok(basis);
                    }
                    match self.commit_on_unchanged_contact(&basis, mark) {
                        Ok(()) => return Ok(basis),
                        Err(SdkError::Store(StoreCause(StoreError::Contact(
                            ContactError::ContactChanged | ContactError::TrustChanged,
                        )))) => {
                            continue;
                        }
                        Err(other) => return Err(other),
                    }
                }
            };
            before_fold_store();
            // What the answers taught is stored first, then the refusal is
            // reported (ADR 0011 section 2.6, merge list, point 6.1).
            let stored = self.store_contact_with(account_id, read.as_ref(), &contact, mark);
            return match stored {
                Ok(stored) => refusal.map_or(Ok(stored), Err),
                Err(SdkError::Store(StoreCause(StoreError::Contact(
                    ContactError::ContactChanged | ContactError::TrustChanged,
                )))) => {
                    continue;
                }
                Err(other) => return Err(other),
            };
        }
        Err(StoreError::Contact(ContactError::ContactChanged).into())
    }
}

/// Runs between the decision on the answers and the store of the contact they
/// make, so a test can make another handle write the contact in that gap.
/// Nothing in a release build.
#[cfg(test)]
fn before_fold_store() {
    tests::run_before_fold_store_hook();
}

/// Nothing happens between the decision and the store outside tests.
#[cfg(not(test))]
const fn before_fold_store() {}

#[cfg(test)]
pub(in crate::profile) mod tests;
