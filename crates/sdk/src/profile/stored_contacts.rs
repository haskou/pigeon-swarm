// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of the profile (PS-446): read back with their records verified,
//! and replaced by a newer accepted record in one compare-and-swap of the
//! store. The rules that decide are in [`crate::contacts`]; this module only
//! moves the records between them and the database.
//!
//! A contact stored by PS-449 (format 2: older signed lists) is migrated the
//! first time it is read, here and nowhere else: `Profile::read_contact`
//! verifies the lists and replaces the record, in one compare-and-swap, by one
//! that holds the revoked keys they taught (PS-464).

use pigeon_crypto::account::AccountId;
use pigeon_store::{
    contacts::{self, ContactRecord},
    correspondents,
    database::Transaction,
    error::{ContactError, StoreError},
};

use super::{Profile, contact_device_notices, revoked_sessions, trust::mark_identity_change_in};
use crate::{
    contacts::{FoldOutcome, Folded, KnownTrust, Source, StoredContact, fold_answers},
    error::SdkError,
};

/// How many times an acceptance reads the contact again after another handle
/// or process wrote it in between. Each round decides again against the
/// record that won, so an older record loses at the second round at the
/// latest; three rounds are far more than two writers of one profile need.
const WRITE_ATTEMPTS: usize = 3;

/// The writes of a caller that go in the transaction of the contact they belong to.
type TransactionWrites<'a> = &'a dyn Fn(&Transaction<'_>) -> Result<(), StoreError>;

/// A contact as the store holds it and as the SDK reads it back.
pub(super) struct ReadContact {
    /// The record exactly as stored (the `expected` of the next compare-and-swap).
    record: ContactRecord,
    /// The contact, both records verified again.
    pub(super) contact: StoredContact,
}

impl Profile {
    /// The contact stored for `account_id`, with both records verified again,
    /// or `None` when the profile has none. A contact stored in the format of
    /// PS-449 is migrated first (see the module documentation).
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] when a stored record no longer verifies;
    /// [`SdkError::Store`] for a record the store cannot read, or
    /// `ContactChanged` when another handle kept rewriting a contact that
    /// needed migrating.
    pub fn contact(&self, account_id: &AccountId) -> Result<Option<StoredContact>, SdkError> {
        Ok(self.read_contact(account_id)?.map(|read| read.contact))
    }

    /// The contact stored for `account_id` with the record it was read from,
    /// migrated to revoked keys when the record holds legacy stale lists. The
    /// lists are verified by `StoredContact::from_record`, the migrated record
    /// replaces the legacy one only if the stored value is still the one read,
    /// and a lost race reads again (`WRITE_ATTEMPTS` rounds at most).
    pub(super) fn read_contact(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<ReadContact>, SdkError> {
        for _ in 0..WRITE_ATTEMPTS {
            let Some(record) = contacts::load(&self.database, account_id)? else {
                return Ok(None);
            };
            let contact = StoredContact::from_record(account_id, &record)?;
            if record.legacy_stale_device_lists().is_empty() {
                return Ok(Some(ReadContact { record, contact }));
            }
            let migrated = contact.to_record()?;
            match contacts::replace(&self.database, account_id, Some(&record), &migrated) {
                Ok(()) => {
                    return Ok(Some(ReadContact {
                        record: migrated,
                        contact,
                    }));
                }
                Err(StoreError::Contact(ContactError::ContactChanged)) => {}
                Err(other) => return Err(other.into()),
            }
        }
        Err(StoreError::Contact(ContactError::ContactChanged).into())
    }

    /// Writes `contact` over the record `read` came from (`None`: no contact
    /// was stored) in one compare-and-swap. When the stored record already is
    /// `contact` the swap rewrites the same bytes, so it still fails if another
    /// handle changed the record since it was read.
    ///
    /// # Errors
    /// [`SdkError::Store`] with `ContactMalformed` when the record would not
    /// read back, or what it reads back would admit more than `contact`
    /// (`StoredContact::to_record`; nothing was written);
    /// [`SdkError::Store`] with `ContactChanged` when another handle wrote the
    /// contact since it was read (nothing was written), and the other store
    /// errors of [`contacts::replace`].
    pub(super) fn store_contact(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
    ) -> Result<(), SdkError> {
        self.store_contact_with(account_id, read, contact, |_| Ok(()))
            .map(drop)
    }

    /// As [`Profile::store_contact`], in one database transaction with the
    /// writes `also` makes: the contact and those writes are stored together or
    /// not at all, and a lost compare-and-swap in either leaves neither
    /// (PS-482, ADR 0011 section 2.6, decrypt-then-bind list, step 6).
    ///
    /// The same transaction deletes the session rows of every key that `contact`
    /// holds as revoked and the record it replaces did not (point 6.5, PS-348),
    /// after `also` has written, so nothing `also` wrote under such a key
    /// survives, and raises one notice of a removed device for each of those keys
    /// unless no contact was stored before (first sight, `contact_device_notices`).
    /// Returns the contact with the record exactly as stored: the
    /// basis of a later compare-and-swap that checks nothing changed.
    ///
    /// # Errors
    /// As [`Profile::store_contact`], and the error of `also` (the transaction
    /// is rolled back, the contact, the deletion and the notices included).
    pub(super) fn store_contact_with(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
    ) -> Result<ReadContact, SdkError> {
        let record = contact.to_record()?;
        self.store_record_with(account_id, read.map(|read| &read.record), &record, also)?;
        Ok(ReadContact {
            record,
            contact: contact.clone(),
        })
    }

    /// Stores `basis` again, unchanged, in one transaction with the writes `also`
    /// makes: the swap fails with `ContactChanged` when the stored contact no
    /// longer is the record `basis` was read from, so what `also` commits was
    /// decided on the contact as it still is. The record is not built again, so
    /// no signature is verified.
    ///
    /// # Errors
    /// [`SdkError::Store`] with `ContactChanged` when another handle wrote the
    /// contact since `basis` was read, and the error of `also`.
    pub(super) fn commit_on_unchanged_contact(
        &self,
        basis: &ReadContact,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
    ) -> Result<(), SdkError> {
        self.store_record_with(
            basis.contact.account_id(),
            Some(&basis.record),
            &basis.record,
            also,
        )
    }

    /// The transaction behind both: the swap of the contact, `also`, the
    /// deletion of the rows of the keys `record` newly revokes and, when a
    /// contact was stored before, one notice for each of those keys. The
    /// event of the notices goes out after the commit.
    fn store_record_with(
        &self,
        account_id: &AccountId,
        expected: Option<&ContactRecord>,
        record: &ContactRecord,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
    ) -> Result<(), SdkError> {
        let newly_revoked = revoked_sessions::newly_revoked_entries(expected, record);
        let keys: Vec<_> = newly_revoked.iter().map(|(_, key)| *key).collect();
        let removed = self.database.transaction(|writes| {
            // Also when the contact is unchanged: replacing a record by itself
            // is how the transaction checks that the stored contact still is
            // the one read. Another handle may have stored a revocation in the
            // gap, and what `also` commits was decided against the older read.
            contacts::replace_in(writes, account_id, expected, record)?;
            also(writes)?;
            revoked_sessions::delete_rows(writes, account_id, &keys)?;
            // The notices come from the same diff, in the same transaction:
            // the revocation and its notice are stored together or not at all
            // (ADR 0011 section 2.6, merge list, point 6.6).
            contact_device_notices::raise(writes, account_id, expected, &newly_revoked)
        })?;
        // After the commit only: a rolled-back transaction announces nothing.
        self.contact_events.removed(removed);
        Ok(())
    }

    /// Accepts the `IdentityDoc` and `DeviceList` bytes a node served for
    /// `account_id` and stores them as the contact's last accepted records,
    /// replacing the stored ones in one compare-and-swap.
    ///
    /// Every received `DeviceList` goes first to the stale step of the contact
    /// rules (`contacts::accept_from`, ADR 0011 section 2.6, merge list, points
    /// 6.1 and 6.2). A contact seen for the first time is pinned to the
    /// ML-DSA-87 key of its `IdentityDoc`. A list **newer** than the stored one
    /// is verified and joined to it. A list **older** than the stored one is not
    /// stored as the contact's list, but when it is signed by the account and
    /// revokes something the contact does not have revoked, the contact learns
    /// the revocation and adds the key to its revoked set, so the revocation
    /// survives a restart and a newer list that omits it (PS-449, PS-464); the
    /// contact returned keeps its newest list. Another `DeviceList` signed for
    /// the stored version (a fork) is handled the same way, with one difference:
    /// after the revocation it taught is stored, the call still returns
    /// [`SdkError::PeerEquivocation`]; read the contact back with
    /// [`Profile::contact`]. A list that teaches nothing (the stored bytes
    /// again, an older list, another list for the stored version) costs no
    /// signature check and writes nothing: the same bytes again are accepted,
    /// the others are refused as `RecordError::NotNewer`. The `IdentityDoc`
    /// older than the stored one is refused, the same bytes again are accepted,
    /// another one for the stored version is an equivocation; when the contact is
    /// held, a refused `IdentityDoc` does not stop its list: the list is checked
    /// under the keys of the stored `IdentityDoc`, stored, and the error of the
    /// document is returned after it. Nothing is written when the records are
    /// refused and teach nothing, so the two never go out of step. If another
    /// handle of the profile wrote the contact in between, the contact is read
    /// again and the decision made again (three rounds at most).
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] when a record does not verify or is older than
    /// the stored one (a `DeviceList` only when it revokes nothing new);
    /// [`SdkError::PeerEquivocation`] when another `IdentityDoc` is signed for
    /// the stored version, or another `DeviceList` taught a revocation (also
    /// after storing what a fork taught); [`SdkError::Store`] for a stored record
    /// the store cannot read, `ContactRevokedKeysFull` when the revoked set would
    /// pass its cap (nothing is written; a verified list cannot carry that many),
    /// and `ContactChanged` when the contact kept changing under every attempt.
    pub fn accept_contact(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<StoredContact, SdkError> {
        self.accept_contact_answers(account_id, &[(identity_doc, device_list)])
    }

    /// Every answer of a fetch that asked several nodes, accepted for
    /// `account_id`: each answer is an `IdentityDoc` and a `DeviceList` of one
    /// node. **Every** answer goes on to the contact rules, the lower ones
    /// included (ADR 0011 section 2.6, merge list, point 6.1: keeping only the
    /// highest answer would drop a revocation), in ascending order of the version
    /// of their list and, at one version, of their bytes, so the result and the
    /// stored bytes do not depend on the order the nodes answered in. An answer that is refused does not stop the ones after it.
    /// What the answers teach is stored in **one** transaction, a compare-and-swap
    /// against the contact the fold read; when another handle won that swap, every
    /// answer is decided again from the contact that won.
    ///
    /// # Errors
    /// The first refusal in fold order when no answer was accepted, and
    /// [`SdkError::Transport`] (`TimedOut`) when there is no answer at all (an
    /// empty slice is a fetch that got no answer, rule R3; no request ran
    /// here);
    /// after the store, the first report an answer asked for
    /// ([`SdkError::PeerEquivocation`] for a fork that taught, or the error of an
    /// `IdentityDoc` that was refused beside a list that taught). Otherwise as
    /// [`Profile::accept_contact`].
    pub fn accept_contact_answers(
        &self,
        account_id: &AccountId,
        answers: &[(&[u8], &[u8])],
    ) -> Result<StoredContact, SdkError> {
        self.accept_answers_into_basis(Source::Served, account_id, answers)
            .map(|stored| stored.contact)
    }

    /// As [`Profile::accept_contact_answers`] for records of `source`, returning
    /// the contact with the record it was stored as (or read as, when the answers
    /// taught nothing and nothing was written): the basis of the compare-and-swap
    /// of a send that decides on the contact it just settled.
    pub(super) fn accept_answers_into_basis(
        &self,
        source: Source,
        account_id: &AccountId,
        answers: &[(&[u8], &[u8])],
    ) -> Result<ReadContact, SdkError> {
        self.settle_answers(source, account_id, answers, None)
    }

    /// Adds the contact the answers of a card's nodes prove: as
    /// [`Profile::accept_contact_answers`] for served records, and `account_id`
    /// joins the accepted correspondents (ADR 0021 section 2.5) in the **same**
    /// transaction as the contact, so the two are stored together or not at all.
    ///
    /// The correspondent is added only when the fold reports no refusal (an
    /// equivocation, or a refused `IdentityDoc` beside a list that taught): a fold
    /// that stored what a refused record still taught (the revocation of point
    /// 6.1) returns its refusal and leaves the account no correspondent. An answer
    /// refused outright beside an accepted one is one refused answer (rule C1) and
    /// does not stop the add. A contact the
    /// profile already holds (a stranger's first message stored it) and that the
    /// answers leave unchanged is committed unchanged, with the correspondent,
    /// so its pin and records stay as they were. Adding the same account again
    /// changes nothing.
    ///
    /// Inside this crate only: the caller is the user action of
    /// `Messenger::add_contact`, which also settles the safety number.
    ///
    /// # Errors
    /// As [`Profile::accept_contact_answers`]; [`SdkError::Store`] with
    /// `CorrespondentMalformed` for a stored correspondent record that is not the
    /// one the store writes (nothing is written, the new contact included).
    pub(crate) fn add_contact_from_answers(
        &self,
        account_id: &AccountId,
        answers: &[(&[u8], &[u8])],
    ) -> Result<StoredContact, SdkError> {
        let add_correspondent =
            |writes: &Transaction<'_>| correspondents::add_in(writes, account_id);
        self.settle_answers(
            Source::Served,
            account_id,
            answers,
            Some(&add_correspondent),
        )
        .map(|stored| stored.contact)
    }

    /// The decision and the store behind both: folds `answers`, stores what they
    /// taught in one compare-and-swap and, when `when_accepted` is given and no
    /// answer was refused, makes its writes in that transaction. A lost swap
    /// decides again from the contact that won (`WRITE_ATTEMPTS` rounds).
    ///
    /// The identity change an answer proved (`contacts::conflict`) is marked on
    /// every exit: in the transaction of the contact when one is written, and in
    /// a transaction of its own before a refusal is returned (`trust.rs`). A
    /// mark that loses its compare-and-swap decides again, as a contact does.
    fn settle_answers(
        &self,
        source: Source,
        account_id: &AccountId,
        answers: &[(&[u8], &[u8])],
        when_accepted: Option<TransactionWrites<'_>>,
    ) -> Result<ReadContact, SdkError> {
        for _ in 0..WRITE_ATTEMPTS {
            let read = self.read_contact(account_id)?;
            let held = read.as_ref().map(|read| &read.contact);
            let trust = self.trust_before_acceptance(account_id, held)?;
            let known = KnownTrust::of(trust.as_ref());
            let FoldOutcome { result, change } =
                fold_answers(source, held, known, account_id, answers);
            let mark = |writes: &Transaction<'_>| {
                mark_identity_change_in(writes, account_id, trust.as_ref(), change.as_ref())
            };
            let folded = match result {
                Ok(folded) => folded,
                Err(refused) => {
                    match self.mark_identity_change(account_id, trust.as_ref(), change.as_ref()) {
                        Ok(()) => return Err(refused),
                        Err(StoreError::Contact(ContactError::TrustChanged)) => continue,
                        Err(other) => return Err(other.into()),
                    }
                }
            };
            let (contact, refusal) = match folded {
                Folded::Changed { contact, refusal } => (contact, refusal),
                Folded::Unchanged => {
                    let basis = read.ok_or(StoreError::Contact(ContactError::ContactMalformed))?;
                    if when_accepted.is_none() && change.is_none() {
                        return Ok(basis);
                    }
                    let writes = |transaction: &Transaction<'_>| {
                        when_accepted.map_or(Ok(()), |writes| writes(transaction))?;
                        mark(transaction)
                    };
                    match self.commit_on_unchanged_contact(&basis, writes) {
                        Ok(()) => return Ok(basis),
                        Err(SdkError::Store(StoreError::Contact(
                            ContactError::ContactChanged | ContactError::TrustChanged,
                        ))) => {
                            continue;
                        }
                        Err(other) => return Err(other),
                    }
                }
            };
            before_fold_store();
            // What the answers taught is stored first, then the refusal is
            // reported (ADR 0011 section 2.6, merge list, point 6.1); a refusal
            // also keeps the writes of `when_accepted` out of the transaction.
            let writes = when_accepted.filter(|_| refusal.is_none());
            let stored = self.store_contact_with(account_id, read.as_ref(), &contact, |tx| {
                writes.map_or(Ok(()), |writes| writes(tx))?;
                mark(tx)
            });
            return match stored {
                Ok(stored) => refusal.map_or(Ok(stored), Err),
                Err(SdkError::Store(StoreError::Contact(
                    ContactError::ContactChanged | ContactError::TrustChanged,
                ))) => {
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
mod tests;
