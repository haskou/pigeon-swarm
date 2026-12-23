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

use pigeon_core::contacts::trust::{self as rules, ChangedIdentityNotAccepted, TrustRead};
use pigeon_crypto::{account::AccountId, handle::name::HandleName};
use pigeon_store::{
    correspondents::{self, trust},
    database::Transaction,
};

use super::{ReadContact, TransactionWrites};
use crate::{
    contacts::StoredContact,
    error::SdkError,
    profile::{Profile, directory::revoked_rows},
};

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
    /// As [`Profile::check_acceptance`]; nothing is written then.
    pub(in crate::profile) fn accept_account(&self, account: &AccountId) -> Result<(), SdkError> {
        self.database
            .transaction(|writes| accept_in(writes, account))
    }

    /// Makes the account of `basis`, the contact a send just fetched, an accepted correspondent.
    /// An account that is one already is left as it is: nothing is written.
    ///
    /// # Errors
    /// As [`Profile::accept_on`].
    pub(crate) fn accept_fetched(&self, basis: ReadContact) -> Result<(), SdkError> {
        if self.is_correspondent_crypto(basis.contact.account_id_crypto())? {
            return Ok(());
        }
        self.accept_on(basis, None, &|_, _| Ok(())).map(drop)
    }

    /// Makes the account of `basis` an accepted correspondent, labels its contact with `username`
    /// (`None` keeps the label it has) and makes the writes of `also`, in one transaction that
    /// holds only while the stored contact is still the one `basis` was read from.
    ///
    /// # Errors
    /// As [`Profile::check_acceptance`]; [`SdkError::Store`] with `ContactChanged` when another
    /// handle changed the contact, and the errors of `also`. Nothing is written then.
    pub(super) fn accept_on(
        &self,
        basis: ReadContact,
        username: Option<&HandleName>,
        also: TransactionWrites<'_>,
    ) -> Result<StoredContact, SdkError> {
        before_accept_commit();
        let relabelled = basis
            .contact
            .relabelled_by(username)
            .map(|contact| {
                let record = contact.to_record()?;
                Ok::<_, SdkError>(ReadContact { record, contact })
            })
            .transpose()?;
        let next = relabelled.as_ref().unwrap_or(&basis);
        let account = basis.contact.account_id_crypto();
        self.store_record_with(
            account,
            Some(&basis.record),
            &next.record,
            &revoked_rows::newly_revoked_by_store(Some(&basis), next),
            |writes, _| {
                accept_in(writes, account)?;
                Ok::<_, SdkError>(also(writes, &next.contact)?)
            },
        )?;
        Ok(relabelled.unwrap_or(basis).contact)
    }
}

/// The body of every acceptance: the rule read in `writes`, then the correspondent record.
fn accept_in(writes: &Transaction<'_>, account: &AccountId) -> Result<(), SdkError> {
    let correspondent = correspondents::contains_in(writes, account)?;
    gate_of(correspondent, &trust::load_in(writes, account)?)?;
    Ok(correspondents::add_in(writes, account)?)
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
