// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the handle that read and write the trust of a contact: each queues the read or the
//! command of the same name and gives what the call of the [`Profile`](crate::Profile) gives.

use std::future::Future;

use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;

use super::{
    Handle, HandleError, TypedSafetyNumber, command::Command, local_read::LocalRead, wire::Slot,
};
use crate::{
    ContactTrust, Profile, SafetyNumber,
    device_account::DeviceAccount,
    error::{SdkError, TrustError},
    identifiers::AccountId,
};

/// The account bytes that a card or an entry of a username lookup claims, on their way to the
/// owner thread. Whoever wrote the card or the entry chose them, so they are not an account: only
/// the lookup of a held contact makes an [`AccountId`] of them. They say whom the user is about to
/// add, so they cross as a `wire_secret` type: no `Debug` and no `Display`.
pub(super) struct ClaimedAccount([u8; ACCOUNT_ID_BYTES]);

impl ClaimedAccount {
    /// The bytes `claim`, as the card or the entry gives them.
    pub(super) const fn new(claim: &[u8; ACCOUNT_ID_BYTES]) -> Self {
        Self(*claim)
    }

    /// The claimed bytes.
    pub(super) const fn as_bytes(&self) -> &[u8; ACCOUNT_ID_BYTES] {
        &self.0
    }
}

/// The account of this device, unsealed for one read or command: as the messenger opens it.
pub(super) fn own_account(profile: &Profile) -> Result<DeviceAccount, TrustError> {
    profile
        .device_account()
        .map_err(|_| TrustError::Sdk(SdkError::SeedUnreadable))
}

impl Handle {
    /// The account of the contact this profile holds for the account bytes `claim`, or `None` when
    /// it holds none. `claim` is what a card
    /// ([`ContactCard::account_bytes`](crate::ContactCard::account_bytes)), an entry of a username
    /// lookup or a withdrawn entry
    /// ([`AccountHandle::account_id`](crate::profile::username::AccountHandle::account_id)) says.
    ///
    /// It is the way to the safety number after an add refused with `ChangedIdentityNotAccepted`:
    /// such an account may be in no list of this handle. Show the number of the account given here
    /// ([`Handle::contact_safety_number`]) and reconfirm it with the number the user typed
    /// ([`Handle::reconfirm_contact`]); the same add then goes on.
    ///
    /// The account comes from the stored contact, never from the claim. A held account is not by
    /// that accepted, verified or free of a mark: [`Handle::contact_trust`] and
    /// [`Handle::contact_list`] say that. The call reads one record, asks no node and writes
    /// nothing.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] with `Store` (`ContactMalformed`) for a stored contact
    /// that does not give its own account: never `None`, and never the claim given back.
    pub fn held_account_of_claim(
        &self,
        claim: &[u8; ACCOUNT_ID_BYTES],
    ) -> impl Future<Output = Result<Option<AccountId>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::HeldAccountOfClaim {
            claim: Slot::new(ClaimedAccount::new(claim)),
            reply,
        })
    }

    /// The trust state of the contact `account`: [`Profile::contact_trust`]. It computes no safety
    /// number.
    ///
    /// [`Profile::contact_trust`]: crate::Profile::contact_trust
    pub fn contact_trust(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<ContactTrust, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::ContactTrust {
            peer: Slot::new(*account),
            reply,
        })
    }

    /// The safety number of the own account and the held contact `account`:
    /// [`Profile::contact_safety_number`]. It costs about 1 MB of SHA-512, so call it when the
    /// user opens the verification screen, never per message or per list.
    ///
    /// [`Profile::contact_safety_number`]: crate::Profile::contact_safety_number
    pub fn contact_safety_number(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<SafetyNumber, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::ContactSafetyNumber {
            peer: Slot::new(*account),
            reply,
        })
    }

    /// Records the contact `account` as verified when `typed` is its safety number:
    /// [`Profile::verify_contact`]. A refusal is [`HandleError::Trust`]; a wrong number writes
    /// nothing and the error carries no digit.
    ///
    /// [`Profile::verify_contact`]: crate::Profile::verify_contact
    pub fn verify_contact(
        &self,
        account: &AccountId,
        typed: TypedSafetyNumber,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::VerifyContact {
            peer: Slot::new(*account),
            typed: Slot::new(typed),
            reply,
        })
    }

    /// Reconfirms the contact `account`, marked changed, when `typed` is its safety number:
    /// [`Profile::reconfirm_contact`]. A refusal is [`HandleError::Trust`] and keeps the mark.
    ///
    /// [`Profile::reconfirm_contact`]: crate::Profile::reconfirm_contact
    pub fn reconfirm_contact(
        &self,
        account: &AccountId,
        typed: TypedSafetyNumber,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::ReconfirmContact {
            peer: Slot::new(*account),
            typed: Slot::new(typed),
            reply,
        })
    }
}
