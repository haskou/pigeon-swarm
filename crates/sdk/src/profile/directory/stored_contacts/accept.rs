// SPDX-License-Identifier: AGPL-3.0-only
//! The one way a user action makes an account an accepted correspondent (ADR 0021 section 2.5):
//! the answer to a message request, a first send, the add of a card or of an entry of a username
//! lookup, and [`Profile::add_correspondent`]. The rule is
//! `pigeon_core::contacts::trust::accept_gate`: an account whose identity is marked changed does
//! not become one before the user compared its safety number and reconfirmed it (ADR 0025 section
//! 10, "Verification"). An account that is one already keeps the gate of a send.
//!
//! The rule is read three times on the way of an account. Before any node is asked, a mark that
//! is stored already refuses it ([`Profile::refuse_stored_change`]). After the contact of the
//! answers is committed, with the mark they may have brought, the same check gives its error also
//! for records that were refused ([`Profile::refusal_of_records`]). The transaction that writes
//! the correspondent reads the mark again, on the contact as it still is: a mark that another
//! handle stored in between refuses it, and a contact that changed in between is
//! `ContactChanged`. Nothing is accepted then; the contact and its mark stay.
//!
//! That transaction also moves the texts of a message request into the chat history, each with the
//! time it was opened at, and it is the last one that decides: the account is accepted with its
//! texts in the chat or not at all. A text is moved only while the contact of the transaction
//! names the device that sent it as active, under the same key; any other one is deleted, counted
//! ([`Accepted::ended_request`]) and never acknowledged, because a removed device may
//! be in the hands of a thief. The list must have been served in this open: an acceptance that
//! asked no node is refused while the request holds a text.

use pigeon_core::contacts::trust::{self as rules, ChangedIdentityNotAccepted, TrustRead};
use pigeon_crypto::{account::AccountId, handle::name::HandleName};
use pigeon_store::{
    correspondents::{self, AddedFrom, trust},
    database::Transaction,
    error::{MessageRequestError, StoreError},
    message_requests::{self, RequestText},
};

use super::{ReadContact, TransactionWrites};
use crate::{
    contacts::StoredContact,
    error::SdkError,
    profile::{HistoryWriteError, Profile},
};

/// What the user added an account from, as the caller of an acceptance knows it. It is kept with
/// the account for the contact list and decides nothing.
#[derive(Clone, Copy)]
pub(super) enum AcceptedFrom<'a> {
    /// A contact card.
    Card,
    /// An entry of a username lookup, with the name it showed: the label of the contact.
    Entry(&'a HandleName),
    /// Neither: the store tells the acceptance of a message request from any other.
    Other,
}

impl<'a> AcceptedFrom<'a> {
    /// The name the contact is labelled with, `None` to keep the label it has.
    const fn username(self) -> Option<&'a HandleName> {
        match self {
            Self::Entry(username) => Some(username),
            Self::Card | Self::Other => None,
        }
    }

    /// Writes the correspondent record of `account`, with the way it was added.
    fn add_in(self, writes: &Transaction<'_>, account: &AccountId) -> Result<(), StoreError> {
        match self {
            Self::Card => correspondents::add_from_in(writes, account, AddedFrom::Card),
            Self::Entry(_) => correspondents::add_from_in(writes, account, AddedFrom::Username),
            Self::Other => correspondents::add_in(writes, account),
        }
    }
}

/// What a committed acceptance left.
pub(crate) struct Accepted {
    /// The contact of the accepted account, as stored.
    pub(crate) contact: StoredContact,
    /// How many texts of its message request were deleted, `None` when the account had no open
    /// request.
    pub(crate) ended_request: Option<usize>,
}

impl Profile {
    /// Refuses the account with the bytes `claim` when what the profile holds of it says already
    /// that it may not be accepted. Reads the store only, so a caller runs it before it asks any
    /// node. An account with no stored contact has no mark.
    ///
    /// # Errors
    /// As [`Profile::check_acceptance`].
    pub(crate) fn refuse_stored_change(&self, claim: &[u8; 32]) -> Result<(), SdkError> {
        self.held_account_of_claim_crypto(claim)?
            .map_or(Ok(()), |account| self.check_acceptance(&account))
    }

    /// Whether `account` is an accepted correspondent or may become one, from the store as it is
    /// now.
    ///
    /// # Errors
    /// [`SdkError::ChangedIdentityNotAccepted`] for an account that is marked changed and was
    /// never accepted; [`SdkError::Store`] with `CorrespondentMalformed` or `TrustMalformed` for
    /// a damaged record, which is never read as a good one.
    pub(crate) fn check_acceptance(&self, account: &AccountId) -> Result<(), SdkError> {
        let correspondent = correspondents::contains(&self.database, account)?;
        gate_of(correspondent, &trust::load(&self.database, account)?)
    }

    /// The error of an acceptance whose served records were refused: the one of
    /// [`Profile::check_acceptance`] when `account` is marked changed and was never accepted (the
    /// refused records may be the ones that marked it), else `refused` as it is.
    pub(crate) fn refusal_of_records(&self, account: &AccountId, refused: SdkError) -> SdkError {
        match self.check_acceptance(account) {
            Err(SdkError::ChangedIdentityNotAccepted) => SdkError::ChangedIdentityNotAccepted,
            _ => refused,
        }
    }

    /// Makes `account` an accepted correspondent with no contact fetched for it.
    ///
    /// # Errors
    /// As [`Profile::check_acceptance`], and [`SdkError::Store`] with `RequestTextsLeft` for an
    /// account whose message request holds a text; nothing is written then.
    pub(in crate::profile) fn accept_account(&self, account: &AccountId) -> Result<(), SdkError> {
        self.database
            .transaction(|writes| accept_in(writes, account, AcceptedFrom::Other, |_| Ok(())))?;
        self.name_changes.tell(account);
        Ok(())
    }

    /// Makes the account of `basis`, the contact a send just fetched, an accepted correspondent.
    /// An account that is one already is left as it is: nothing is written.
    ///
    /// # Errors
    /// As [`Profile::accept_on`].
    pub(crate) fn accept_fetched(&self, basis: ReadContact) -> Result<Accepted, SdkError> {
        if self.is_correspondent_crypto(basis.contact.account_id_crypto())? {
            return Ok(Accepted {
                contact: basis.contact,
                ended_request: None,
            });
        }
        self.accept_on(basis, AcceptedFrom::Other, &|_, _| Ok(()))
    }

    /// Makes the account of `basis` an accepted correspondent, added `from`, labels its contact
    /// with the username of an entry (any other way keeps the label it has), moves the texts of
    /// its message request into the chat history and makes the writes of `also`, in one
    /// transaction that holds only while the stored contact is still the one `basis` was read
    /// from.
    ///
    /// # Errors
    /// As [`Profile::check_acceptance`]; [`SdkError::Store`] with `ContactChanged` when another
    /// handle changed the contact, with `RequestMalformed` for a text that does not read back and
    /// with `RequestTextsLeft` for one of a device whose list this open did not fetch;
    /// [`SdkError::HistoryWrite`] when the history has no room for the texts; and the errors of
    /// `also`. Nothing is written then.
    pub(super) fn accept_on(
        &self,
        basis: ReadContact,
        from: AcceptedFrom<'_>,
        also: TransactionWrites<'_>,
    ) -> Result<Accepted, SdkError> {
        before_accept_commit();
        let relabelled = basis
            .contact
            .relabelled_by(from.username())
            .map(|contact| {
                let record = contact.to_record()?;
                Ok::<_, SdkError>(ReadContact { record, contact })
            })
            .transpose()?;
        let next = relabelled.as_ref().unwrap_or(&basis);
        let account = basis.contact.account_id_crypto();
        let settings = self.history_settings();
        let mut ended_request = None;
        self.store_record_with(account, Some(&basis), next, |writes, _| {
            accept_in(writes, account, from, |writes| {
                let moves = |text: &RequestText| self.moves_text(&basis.contact, text);
                let deleted = message_requests::move_texts_in(writes, &settings, account, moves)?;
                ended_request =
                    message_requests::has_head_in(writes, account.as_bytes())?.then_some(deleted);
                Ok(())
            })?;
            Ok::<_, SdkError>(also(writes, &next.contact)?)
        })?;
        self.name_changes.tell(account);
        Ok(Accepted {
            contact: relabelled.unwrap_or(basis).contact,
            ended_request,
        })
    }

    /// Whether `text` goes into the chat with `contact`: its device is active in the list of the
    /// contact, under the key the text came with.
    ///
    /// # Errors
    /// `RequestTextsLeft` when no list served in this open names that device: the contact alone
    /// does not say that the device is listed today, so the text is neither moved nor deleted.
    fn moves_text(&self, contact: &StoredContact, text: &RequestText) -> Result<bool, StoreError> {
        let Some(holder) = contact
            .holder_of(text.device_id())
            .filter(|holder| holder.key().device_address_hash() == *text.device_key_hash())
        else {
            return Ok(false);
        };
        if self.lists_fetched.confirm(&holder).is_none() {
            return Err(MessageRequestError::RequestTextsLeft.into());
        }
        Ok(true)
    }
}

/// The body of every acceptance: the rule read in `writes`, the texts of the request moved by
/// `texts`, then the correspondent record with the way the account was added, which the store
/// refuses while a text is left.
fn accept_in(
    writes: &Transaction<'_>,
    account: &AccountId,
    from: AcceptedFrom<'_>,
    texts: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
) -> Result<(), SdkError> {
    let correspondent = correspondents::contains_in(writes, account)?;
    gate_of(correspondent, &trust::load_in(writes, account)?)?;
    texts(writes).map_err(|error| match error {
        StoreError::History(_) => HistoryWriteError::from(error).into(),
        other => SdkError::from(other),
    })?;
    Ok(from.add_in(writes, account)?)
}

/// The rule for `read`, its refusal as the SDK error.
fn gate_of(correspondent: bool, read: &TrustRead) -> Result<(), SdkError> {
    rules::accept_gate(correspondent, read)
        .map_err(|ChangedIdentityNotAccepted| SdkError::ChangedIdentityNotAccepted)
}

/// Runs in the gap between the commit of the fetched contact and the transaction that accepts its
/// account, where another handle can mark or change the contact: a test makes it do so. Nothing in
/// a release build.
#[cfg(test)]
use super::tests::run_before_accept_commit_hook as before_accept_commit;

/// Nothing happens between the two commits outside tests.
#[cfg(not(test))]
const fn before_accept_commit() {}

#[cfg(test)]
impl Profile {
    /// Accepts the request of `account` as an acceptance leaves it, for the tests that start at an
    /// accepted request: the texts go into the chat history and the account becomes a
    /// correspondent in one transaction. No list counts as fetched for it.
    pub(crate) fn accept_request_for_a_test(&self, account: &AccountId) {
        let settings = self.history_settings();
        self.transact_with::<_, StoreError>(|writes| {
            message_requests::move_texts_in(writes, &settings, account, |_| Ok(true))?;
            correspondents::add_in(writes, account)
        })
        .expect("a request of a test is accepted");
    }

    /// Holds a contact for `account` from its records, when none is held.
    pub(crate) fn hold_contact_for_a_test(&self, account: &AccountId, doc: &[u8], list: &[u8]) {
        if matches!(self.contact_crypto(account), Ok(None)) {
            self.accept_contact_crypto(account, doc, list).unwrap();
        }
    }
}
