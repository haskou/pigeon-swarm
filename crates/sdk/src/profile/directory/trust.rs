// SPDX-License-Identifier: AGPL-3.0-only
//! Verifying and reconfirming a contact by its safety number (spec section 3.2,
//! "Verification", and section 3.6.6 item 3; flow F09).
//!
//! The Verified and changed rules are one pure function,
//! `pigeon_core::contacts::trust::decide`; this module reads the store, hands
//! the rules the keys and the typed number, maps their refusals and has the
//! store apply the verdict. The state is a record of the store
//! (`pigeon_store::correspondents::trust`) keyed by the contact's `AccountId`
//! and by nothing else: there is no name in it, so a rename keeps it, and a new
//! account of the same person is a new contact that starts unverified. An
//! identity change never moves the Verified bit: it only marks the contact
//! changed, which is what lets the send of a later card block a verified
//! contact.
//!
//! # The commands
//!
//! [`Profile::verify_contact`] and [`Profile::reconfirm_contact`] are the only
//! writers of the Verified bit and the only clearers of the changed mark, and
//! each takes the number the user typed from what the other party shows. There
//! is no path that confirms without it. The number is computed here, on this
//! user action only, from the own identity key and the identity key of the
//! contact **the profile holds** (never a byte of a card or a record that has
//! just arrived), and compared only through [`SafetyNumber::matches_typed`]
//! (exactly 60 ASCII digits after dropping U+0020, nothing else), never by
//! comparing digits. A refusal carries no digit of the input. A front end that
//! holds a contact card finds the account they take with
//! [`Profile::held_contact_account`], which reads the stored contact only.
//!
//! - A verify of a contact marked changed is refused and names the reconfirm.
//! - A reconfirm is only of a contact marked changed. It keeps the Verified
//!   bit, clears the mark and records the changed identity key as acknowledged,
//!   so the same key is not marked again.
//! - The number is the same before and after a reconfirm (an `AccountId` and
//!   the classical identity key do not change), so the user confirms the same
//!   60 digits again; what changed is the post-quantum key, which the safety
//!   number does not cover.
//! - Both write by compare-and-swap against the record they read. A mark that
//!   lands between the read and the write is [`TrustError::Retry`] and the mark
//!   is kept.
//!
//! The number comes from identity keys only: a device revocation, a newer
//! `DeviceList` or a newer `IdentityDoc` with the same keys leave it unchanged.
//!
//! This is the numeric form of spec section 3.2. The QR form is client work
//! (the Phase 2 row of the spec) and is not part of the SDK.
//!
//! # The mark and the gate
//!
//! The mark of an identity change is written here and nowhere else, with the
//! store's compare-and-swap against the record read before the acceptance that
//! proved it (`contacts::conflict` decides; `settle_answers` of
//! `stored_contacts.rs` and the attached-records receive of
//! `sessions/first_message` write). The mark keeps the Verified bit and the
//! acknowledged key: only a reconfirm clears it. The send reads the gate here
//! (`pigeon_core::contacts::trust::send_gate`): once before anything is asked
//! of a node, and again in the transaction that commits the session
//! (`device_send`).

use pigeon_core::contacts::trust::{
    self as rules, NumberCheck, SendGate, TrustRead, TrustRefusal, TrustStep, TrustVerdict,
    VerifiedIdentityChanged,
};
use pigeon_crypto::account::AccountId;
use pigeon_store::{
    contacts::held_account_of_claim,
    correspondents::trust,
    database::Transaction,
    error::{ContactError, StoreError},
};

use crate::profile::Profile;
use crate::{
    contact_card::ContactCard,
    contacts::{IdentityChange, StoredContact},
    device_account::DeviceAccount,
    error::{SdkError, TrustError},
};

/// The trust state of one contact, as the user sees it (spec section 3.2).
///
/// `Verified` and `changed` are independent: an identity change keeps the
/// Verified bit (spec section 3.6.6 item 3), so a contact can be both, and the
/// send decides between a block (verified and changed) and a warning (changed
/// only). Public data: no key and no account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ContactTrust {
    verified: bool,
    changed: bool,
}

impl ContactTrust {
    /// Whether the user verified the safety number of this contact.
    #[must_use]
    pub const fn verified(self) -> bool {
        self.verified
    }

    /// Whether the identity of this contact is marked as changed and the user
    /// has not reconfirmed it.
    #[must_use]
    pub const fn changed(self) -> bool {
        self.changed
    }

    /// The state the read stands for; no record is the default state.
    fn of_read(read: &TrustRead) -> Self {
        Self {
            verified: read.verified(),
            changed: read.changed(),
        }
    }
}

impl Profile {
    /// The trust state of `peer`: no record is unverified and not changed. It
    /// asks for no contact, so a mark written for a held contact reads the same
    /// whatever else the profile holds. Computes no safety number.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `TrustMalformed` for a stored record that is not
    /// canonical (never read as unverified), `Sqlite`.
    pub fn contact_trust(&self, peer: &AccountId) -> Result<ContactTrust, SdkError> {
        let read = trust::load(&self.database, peer)?;
        Ok(ContactTrust::of_read(&read))
    }

    /// The account of the contact this profile holds for the account `card`
    /// claims, or `None` when it holds none: the id that
    /// [`Profile::verify_contact`], [`Profile::reconfirm_contact`] and
    /// [`Profile::contact_trust`] take. The card's nodes are not read. The id
    /// comes from the stored contact (`contacts::held_account_of_claim` of the
    /// store), never from the claim alone, so a card names only a contact whose
    /// stored `IdentityDoc` has two keys that name its claim (spec section
    /// 3.13.7) and a PQ key that is the pinned one. Writes nothing, computes no
    /// safety number and checks no signature: [`Profile::verify_contact`] and
    /// [`Profile::reconfirm_contact`] load the contact again, verifying it.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `ContactMalformed` for a stored contact of that
    /// claim that does not give its own account (never `None`), `Sqlite`.
    pub fn held_contact_account(&self, card: &ContactCard) -> Result<Option<AccountId>, SdkError> {
        Ok(held_account_of_claim(&self.database, card.account_bytes())?)
    }

    /// Records `peer` as verified, if `typed` is the safety number of the own
    /// account and the contact (see the module documentation).
    ///
    /// Verifying a contact that is already verified, after the number matches,
    /// changes nothing. The Verified bit set here survives an identity change.
    ///
    /// # Errors
    /// [`TrustError::NotAContact`] when the profile holds no contact for `peer`
    /// or its keys are not those of `peer`; [`TrustError::ReconfirmRequired`]
    /// for a contact marked changed; [`TrustError::NumberMismatch`] when
    /// `typed` is not the number (nothing is written); [`TrustError::Retry`]
    /// when another handle wrote the state in between; [`TrustError::Sdk`] for
    /// a contact or record that cannot be read (`TrustMalformed` included) and
    /// a number that cannot be derived.
    pub fn verify_contact(
        &self,
        account: &DeviceAccount,
        peer: &AccountId,
        typed: &str,
    ) -> Result<(), TrustError> {
        let contact = self.contact(peer)?.ok_or(TrustError::NotAContact)?;
        let read = trust::load(&self.database, peer).map_err(SdkError::from)?;
        let check = number_check(account, &contact, typed)?;
        let verdict = rules::decide(&read, TrustStep::Verify(check)).map_err(trust_error)?;
        self.write_trust(verdict)
    }

    /// The user reconfirms a contact marked changed: if `typed` is its safety
    /// number, the contact stays verified, the mark is cleared and the changed
    /// identity key is recorded as acknowledged, so it is not marked again. The
    /// number is the one the contact had before (see the module documentation).
    ///
    /// # Errors
    /// [`TrustError::NotAContact`] when the profile holds no contact for
    /// `peer`; [`TrustError::NotChanged`] for a contact that is not marked
    /// changed; [`TrustError::NumberMismatch`] when `typed` is not the number
    /// (the mark is kept and nothing is written); [`TrustError::Retry`] when
    /// another handle wrote the state in between (the mark is kept);
    /// [`TrustError::Sdk`] as for [`Profile::verify_contact`].
    pub fn reconfirm_contact(
        &self,
        account: &DeviceAccount,
        peer: &AccountId,
        typed: &str,
    ) -> Result<(), TrustError> {
        let contact = self.contact(peer)?.ok_or(TrustError::NotAContact)?;
        let read = trust::load(&self.database, peer).map_err(SdkError::from)?;
        let check = number_check(account, &contact, typed)?;
        let verdict = rules::decide(&read, TrustStep::Reconfirm(check)).map_err(trust_error)?;
        self.write_trust(verdict)
    }

    /// The gate of a send to `peer` (`rules::send_gate`): one read of the
    /// store, no hash and no safety number.
    ///
    /// # Errors
    /// [`SdkError::VerifiedIdentityChanged`] for a verified contact marked
    /// changed; [`SdkError::Store`] with `TrustMalformed` (the send is refused,
    /// never let through) or `Sqlite`.
    pub(crate) fn send_gate(&self, peer: &AccountId) -> Result<SendGate, SdkError> {
        gate_of(&trust::load(&self.database, peer)?)
    }

    /// The trust read of `account_id`, made before an acceptance of its records
    /// decides on the contact `held`: the state the mark is decided on and
    /// written against. A first sight (`held` is `None`) has no pin, so nothing
    /// can be marked and nothing is read.
    ///
    /// # Errors
    /// [`SdkError::Store`] with `TrustMalformed` (the acceptance is refused) or
    /// `Sqlite`.
    pub(in crate::profile) fn trust_before_acceptance(
        &self,
        account_id: &AccountId,
        held: Option<&StoredContact>,
    ) -> Result<TrustRead, SdkError> {
        if held.is_none() {
            return Ok(TrustRead::absent(*account_id));
        }
        Ok(trust::load(&self.database, account_id)?)
    }

    /// Writes the mark of `change` alone, in a transaction of its own, over the
    /// record `read` (see the module documentation); nothing for no change.
    ///
    /// # Errors
    /// [`ContactError::TrustChanged`] when the record moved since `read`
    /// (nothing was written; read again and decide again);
    /// [`StoreError::Sqlite`].
    pub(in crate::profile) fn mark_identity_change(
        &self,
        read: &TrustRead,
        change: Option<&IdentityChange>,
    ) -> Result<(), StoreError> {
        let Some(change) = change else {
            return Ok(());
        };
        trust::apply(&self.database, marked(read, change)?)
    }

    /// Applies `verdict` to the record it was decided from; a lost swap is
    /// [`TrustError::Retry`].
    fn write_trust(&self, verdict: TrustVerdict) -> Result<(), TrustError> {
        before_trust_write();
        match trust::apply(&self.database, verdict) {
            Ok(()) => Ok(()),
            Err(StoreError::Contact(ContactError::TrustChanged)) => Err(TrustError::Retry),
            Err(other) => Err(SdkError::from(other).into()),
        }
    }
}

/// As [`Profile::mark_identity_change`], inside `transaction`: the mark is
/// stored with what the same answer taught, or not at all.
///
/// # Errors
/// As [`Profile::mark_identity_change`].
pub(in crate::profile) fn mark_identity_change_in(
    transaction: &Transaction<'_>,
    read: &TrustRead,
    change: Option<&IdentityChange>,
) -> Result<(), StoreError> {
    let Some(change) = change else {
        return Ok(());
    };
    trust::apply_in(transaction, marked(read, change)?)
}

/// The verdict that marks `change` over `read`. A mark asks for no number and
/// no command check, so the only refusal is a state no writer produces, which
/// the store reports as a malformed record.
fn marked(read: &TrustRead, change: &IdentityChange) -> Result<TrustVerdict, StoreError> {
    rules::decide(read, TrustStep::Mark(change.conflicting_key()))
        .map_err(|_| StoreError::Contact(ContactError::TrustMalformed))
}

/// The gate of a send for `read`, the block as the SDK error.
fn gate_of(read: &TrustRead) -> Result<SendGate, SdkError> {
    rules::send_gate(read).map_err(|VerifiedIdentityChanged| SdkError::VerifiedIdentityChanged)
}

/// The gate of a send to `peer` read inside `transaction`, the one that commits
/// the session of the send (`device_send`): a mark stored since the first read
/// drops the blob.
///
/// # Errors
/// The outer error is the store's (`TrustMalformed`, `Sqlite`), which rolls the
/// transaction back; the inner one is the gate's block.
pub(in crate::profile) fn send_gate_in(
    transaction: &Transaction<'_>,
    peer: &AccountId,
) -> Result<Result<SendGate, SdkError>, StoreError> {
    Ok(gate_of(&trust::load_in(transaction, peer)?))
}

/// The own keys, the keys of the stored contact and the number the user typed:
/// what the rules compare. The own keys come from the seed and the contact's
/// from its verified `IdentityDoc`.
fn number_check<'a>(
    account: &'a DeviceAccount,
    contact: &'a StoredContact,
    typed: &'a str,
) -> Result<NumberCheck<'a>, TrustError> {
    let own = account.account().keys().map_err(SdkError::from)?;
    Ok(NumberCheck {
        own,
        contact: contact.identity_doc().keys(),
        typed,
    })
}

/// The refusal of the rules as the error of the command.
fn trust_error(refusal: TrustRefusal) -> TrustError {
    match refusal {
        TrustRefusal::NotTheContact => TrustError::NotAContact,
        TrustRefusal::ReconfirmRequired => TrustError::ReconfirmRequired,
        TrustRefusal::NotChanged => TrustError::NotChanged,
        TrustRefusal::NumberMismatch => TrustError::NumberMismatch,
        TrustRefusal::Number(error) => SdkError::from(error).into(),
        TrustRefusal::Malformed(_) => {
            SdkError::from(StoreError::Contact(ContactError::TrustMalformed)).into()
        }
    }
}

/// Runs in the gap between the read of the trust record and its write, where
/// another handle can mark the contact: a test makes it do so. Nothing in a
/// release build.
#[cfg(test)]
use self::tests::run_before_trust_write_hook as before_trust_write;

/// Nothing happens between the read and the write outside tests.
#[cfg(not(test))]
const fn before_trust_write() {}

#[cfg(test)]
mod tests;
