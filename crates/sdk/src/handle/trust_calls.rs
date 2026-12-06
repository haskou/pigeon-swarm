// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the handle that read and write the trust of a contact: each queues the command of
//! the same name and gives what the call of the [`Profile`](crate::Profile) gives.

use std::future::Future;

use super::{Handle, HandleError, TypedSafetyNumber, command::Command, wire::Slot};
use crate::{ContactTrust, SafetyNumber, identifiers::AccountId};

impl Handle {
    /// The trust state of the contact `account`: [`Profile::contact_trust`]. It computes no safety
    /// number.
    ///
    /// [`Profile::contact_trust`]: crate::Profile::contact_trust
    pub fn contact_trust(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<ContactTrust, HandleError>> + Send + use<> {
        self.call(|reply| Command::ContactTrust {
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
        self.call(|reply| Command::ContactSafetyNumber {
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
