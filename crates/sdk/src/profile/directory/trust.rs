// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: the public trust API states each refusal and bound.
//!
//! Verifying and reconfirming a contact by its safety number (ADR 0025
//! section 10, "Verification"; ADR 0011 section 2.8; flow F09). The rules are one pure function,
//! `pigeon_core::contacts::trust::decide`; this module reads the store and has
//! it apply the verdict. The state is a store record keyed by the contact's
//! `AccountId` alone; an identity change never moves the Verified bit, it only
//! marks the contact changed.
//!
//! [`Profile::verify_contact`] and [`Profile::reconfirm_contact`] are the only
//! writers of the Verified bit and clearers of the mark; each takes the number
//! the user typed, computed from the identity keys **the profile holds** and
//! compared only through [`SafetyNumber::matches_typed`]; a refusal carries no
//! digit. A reconfirm keeps the bit, clears the mark and records the key as
//! acknowledged. Both write by compare-and-swap ([`TrustError::Retry`]).

use pigeon_core::contacts::trust::{
    self as rules, NumberCheck, SendGate, TrustRead, TrustRefusal, TrustStep, TrustVerdict,
    VerifiedIdentityChanged,
};
use pigeon_crypto::{account::AccountId, identity_records::AccountKeys};
use pigeon_store::{
    contacts::held_account_of_claim,
    correspondents::trust,
    database::Transaction,
    error::{ContactError, StoreError},
};

use crate::identifiers::{AccountId as SdkAccountId, SafetyNumber};
use crate::profile::Profile;
use crate::{
    contact_card::ContactCard,
    contacts::{IdentityChange, StoredContact},
    device_account::DeviceAccount,
    error::{SdkError, TrustError},
};

/// The trust state of one contact, as the user sees it (ADR 0025 section 10,
/// "Verification"). `Verified` and `changed` are independent: an identity
/// change keeps the Verified bit (ADR 0011 section 2.8), so the send decides
/// between a block (both) and a warning (changed only). Public data: no key and
/// no account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ContactTrust {
    verified: bool,
    changed: bool,
    send_warns: bool,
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

    /// Whether a send to this contact carries the warning of spec section 3.2:
    /// the gate of `pigeon_core::contacts::trust::send_gate` says `Warn`. A
    /// verified contact marked changed is blocked by the send itself, so it
    /// does not warn.
    #[must_use]
    pub const fn send_warns(self) -> bool {
        self.send_warns
    }

    /// The state the read stands for; no record is the default state. The gate
    /// is read once, here, from the one rule.
    fn of_read(read: &TrustRead) -> Self {
        Self {
            verified: read.verified(),
            changed: read.changed(),
            send_warns: rules::send_gate(read).is_ok_and(SendGate::warns),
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
    pub(crate) fn contact_trust_crypto(&self, peer: &AccountId) -> Result<ContactTrust, SdkError> {
        let read = trust::load(&self.database, peer)?;
        Ok(ContactTrust::of_read(&read))
    }

    /// The trust state of `peer`: no record is unverified and not changed. It
    /// asks for no contact, so a mark written for a held contact reads the same
    /// whatever else the profile holds. Computes no safety number.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `TrustMalformed` for a stored record that is not
    /// canonical (never read as unverified), `Sqlite`.
    pub fn contact_trust(&self, peer: &SdkAccountId) -> Result<ContactTrust, SdkError> {
        self.contact_trust_crypto(peer.as_crypto())
    }

    /// The account of the contact this profile holds for the account `card`
    /// claims, or `None`: the id that `verify_contact`, `reconfirm_contact` and
    /// `contact_trust` take. It comes from the stored contact, never from the
    /// claim alone (spec section 3.13.7). Writes nothing and reads no node.
    ///
    /// # Errors
    /// `SdkError::Store`: `ContactMalformed` for a stored contact that gives no
    /// account.
    pub(crate) fn held_contact_account_crypto(
        &self,
        card: &ContactCard,
    ) -> Result<Option<AccountId>, SdkError> {
        self.held_account_of_claim_crypto(card.account_bytes())
    }

    /// The account of the contact this profile holds for the account bytes `claim`, or `None`:
    /// the stored id, never the claim (as [`Profile::held_contact_account`]). Writes nothing and
    /// reads no node.
    ///
    /// # Errors
    /// `SdkError::Store`: `ContactMalformed` for a stored contact that gives no account.
    pub(crate) fn held_account_of_claim_crypto(
        &self,
        claim: &[u8; 32],
    ) -> Result<Option<AccountId>, SdkError> {
        Ok(held_account_of_claim(&self.database, claim)?)
    }

    /// The account of the contact this profile holds for the account `card`
    /// claims, or `None`: the id that `verify_contact`, `reconfirm_contact` and
    /// `contact_trust` take. It comes from the stored contact, never from the
    /// claim alone (spec section 3.13.7). Writes nothing and reads no node.
    ///
    /// # Errors
    /// `SdkError::Store`: `ContactMalformed` for a stored contact that gives no
    /// account.
    pub fn held_contact_account(
        &self,
        card: &ContactCard,
    ) -> Result<Option<SdkAccountId>, SdkError> {
        Ok(self
            .held_contact_account_crypto(card)?
            .map(SdkAccountId::from_crypto))
    }

    /// The account of the contact this profile holds for the account bytes `claim`, or `None`, as
    /// [`Profile::held_contact_account`] gives it for a card: the stored id, never the claim.
    /// Writes nothing and reads no node.
    ///
    /// # Errors
    /// `SdkError::Store`: `ContactMalformed` for a stored contact that gives no account.
    pub fn held_account_of_claim(
        &self,
        claim: &[u8; 32],
    ) -> Result<Option<SdkAccountId>, SdkError> {
        Ok(self
            .held_account_of_claim_crypto(claim)?
            .map(SdkAccountId::from_crypto))
    }

    /// The safety number of the own account and the contact `peer`, from the
    /// identity keys the profile holds for it: the string both users compare.
    /// It covers the post-quantum identity key of the contact through its
    /// account id. Call it on a user action only: it costs about 1 MB of
    /// SHA-512, so never per message and never per list. Reads the store and
    /// writes nothing.
    ///
    /// # Errors
    /// [`TrustError::NotAContact`] when the profile holds no contact for `peer`;
    /// [`TrustError::Sdk`] for a contact that cannot be read and a number that
    /// cannot be derived.
    pub fn contact_safety_number(
        &self,
        account: &DeviceAccount,
        peer: &SdkAccountId,
    ) -> Result<SafetyNumber, TrustError> {
        let contact = self
            .contact_crypto(peer.as_crypto())?
            .ok_or(TrustError::NotAContact)?;
        let (own, held) = held_keys(account, &contact)?;
        SafetyNumber::between(own, held).map_err(|error| TrustError::Sdk(SdkError::from(error)))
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
    pub(crate) fn verify_contact_crypto(
        &self,
        account: &DeviceAccount,
        peer: &AccountId,
        typed: &str,
    ) -> Result<(), TrustError> {
        let contact = self.contact_crypto(peer)?.ok_or(TrustError::NotAContact)?;
        let read = trust::load(&self.database, peer).map_err(SdkError::from)?;
        let check = number_check(account, &contact, typed)?;
        let verdict = rules::decide(&read, TrustStep::Verify(check)).map_err(trust_error)?;
        self.write_trust(verdict)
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
        peer: &SdkAccountId,
        typed: &str,
    ) -> Result<(), TrustError> {
        self.verify_contact_crypto(account, peer.as_crypto(), typed)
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
    pub(crate) fn reconfirm_contact_crypto(
        &self,
        account: &DeviceAccount,
        peer: &AccountId,
        typed: &str,
    ) -> Result<(), TrustError> {
        let contact = self.contact_crypto(peer)?.ok_or(TrustError::NotAContact)?;
        let read = trust::load(&self.database, peer).map_err(SdkError::from)?;
        let check = number_check(account, &contact, typed)?;
        let verdict = rules::decide(&read, TrustStep::Reconfirm(check)).map_err(trust_error)?;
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
        peer: &SdkAccountId,
        typed: &str,
    ) -> Result<(), TrustError> {
        self.reconfirm_contact_crypto(account, peer.as_crypto(), typed)
    }

    /// The gate of a send to `peer` (`rules::send_gate`): one read of the
    /// store, no hash and no safety number. Errors:
    /// [`SdkError::VerifiedIdentityChanged`] for a verified contact marked
    /// changed; [`SdkError::Store`] with `TrustMalformed` (the send is refused,
    /// never let through) or `Sqlite`.
    pub(crate) fn send_gate(&self, peer: &AccountId) -> Result<SendGate, SdkError> {
        gate_of(&trust::load(&self.database, peer)?)
    }

    /// The trust read of `account_id`, made before an acceptance of its records
    /// decides on the contact `held`: the state the mark is decided on and
    /// written against. A first sight (`held` is `None`) has no pin, so nothing
    /// can be marked and nothing is read. Errors: [`SdkError::Store`] with
    /// `TrustMalformed` (the acceptance is refused) or `Sqlite`.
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
    /// Errors: [`ContactError::TrustChanged`] when the record moved since
    /// `read` (nothing was written; read again and decide again);
    /// [`StoreError::BackendFault`].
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
/// stored with what the same answer taught, or not at all. Errors: As
/// [`Profile::mark_identity_change`].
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
/// drops the blob. Errors: The outer error is the store's (`TrustMalformed`,
/// `Sqlite`), which rolls the transaction back; the inner one is the gate's
/// block.
pub(in crate::profile) fn send_gate_in(
    transaction: &Transaction<'_>,
    peer: &AccountId,
) -> Result<Result<SendGate, SdkError>, StoreError> {
    Ok(gate_of(&trust::load_in(transaction, peer)?))
}

/// The own keys and the keys of the stored contact: what the safety number is computed from. The
/// own keys come from the seed and the contact's from its verified `IdentityDoc`.
fn held_keys<'a>(
    account: &'a DeviceAccount,
    contact: &'a StoredContact,
) -> Result<(&'a AccountKeys, &'a AccountKeys), TrustError> {
    let own = account.account().keys().map_err(SdkError::from)?;
    Ok((own, contact.identity_doc_crypto().keys()))
}

/// The keys of [`held_keys`] and the number the user typed: what the rules compare.
fn number_check<'a>(
    account: &'a DeviceAccount,
    contact: &'a StoredContact,
    typed: &'a str,
) -> Result<NumberCheck<'a>, TrustError> {
    let (own, contact) = held_keys(account, contact)?;
    Ok(NumberCheck {
        own,
        contact,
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
