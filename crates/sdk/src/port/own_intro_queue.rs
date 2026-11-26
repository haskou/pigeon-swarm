// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queue of this device, as one value that only a [`Profile`] makes
//! (ADR 0021 section 2.7, "Reading", and section 2.13).
//!
//! A read of the own intro queue is proved by the device authentication key
//! over the account, the device id and a node nonce. Passing those three as
//! separate arguments would let a caller read the queue of another device, or
//! sign for an account this profile is not bound to. [`OwnIntroQueue::of`]
//! takes all three from the profile instead: the account id the profile derived
//! when it opened, its device id and a borrow of its device key. There is no
//! constructor from raw parts, so an `OwnIntroQueue` of a stranger's queue
//! cannot be built.
//!
//! The value borrows the device key and holds a secret reference, so it has no
//! `Debug`, `Display`, `Serialize` or `Clone`.
//!
//! The proofs of a read and of a confirm are made by an [`IntroSigner`], which
//! the queue hands to the crate only: it signs the two typed statements and
//! nothing else, so no caller can sign bytes of its own with the device key
//! (ADR 0028 section 2.4).

use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthKey,
    intro_confirm_proof::IntroConfirmProof, intro_read_proof::IntroReadProof,
    mailbox_proof::MailboxProofError,
};
use pigeon_proto::{challenge::ChallengeNonce, mailbox_v1::IntroBlobNames};

use crate::profile::Profile;

#[cfg(test)]
mod tests;

/// The intro queue of the device a [`Profile`] holds: its account, its device
/// id and its device authentication key, borrowed.
pub struct OwnIntroQueue<'profile> {
    account_id: AccountId,
    device_id: DeviceId,
    auth_key: &'profile DeviceAuthKey,
}

impl<'profile> OwnIntroQueue<'profile> {
    /// The intro queue of the device `profile` holds.
    ///
    /// The account id is the one the profile derived at open, not one unsealed
    /// from the seed for this call (a read would otherwise unseal the seed
    /// every time). It cannot fail.
    #[must_use]
    pub fn of(profile: &'profile Profile) -> Self {
        Self {
            account_id: *profile.account_id(),
            device_id: profile.device_id(),
            auth_key: profile.device().auth_key(),
        }
    }

    /// The account of the queue. Public data.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The device id of the queue, `1..=127`. Public data.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The device key that proves the read. Never leaves the crate.
    pub(crate) const fn auth_key(&self) -> &'profile DeviceAuthKey {
        self.auth_key
    }

    /// The signer of the intro proofs of this queue: its account and device id
    /// are the ones the proofs name, so a statement is always about this own
    /// queue and never a caller's. Not `pub`: a public getter would give any
    /// composition root intro proofs over a peer id of its choice.
    #[must_use]
    pub(crate) const fn intro_signer(&self) -> IntroSigner<'profile> {
        IntroSigner {
            account_id: self.account_id,
            device_id: self.device_id,
            device_key: self.auth_key(),
        }
    }

    /// A queue of the given parts, for unit tests that have no profile (a
    /// profile runs the production Argon2id). Not in the product build.
    #[cfg(test)]
    pub(crate) const fn for_test(
        account_id: AccountId,
        device_id: DeviceId,
        auth_key: &'profile DeviceAuthKey,
    ) -> Self {
        Self {
            account_id,
            device_id,
            auth_key,
        }
    }
}

/// Signs the two statements that prove a read and a confirm of the own intro
/// queue (ADR 0021 section 2.7), with the device authentication key of the
/// [`OwnIntroQueue`] it was made from.
///
/// The fields are private and there is no getter, so the key stays inside; the
/// signer borrows it and owns no key bytes. Each method takes `self`, so one
/// signer makes one proof. The input is the typed statement (a peer id, a
/// nonce, the names to confirm), never bytes to sign, and the output is the
/// typed proof. It has no `Debug`, `Display`, `Serialize` or `Clone`.
pub struct IntroSigner<'a> {
    account_id: AccountId,
    device_id: DeviceId,
    device_key: &'a DeviceAuthKey,
}

impl IntroSigner<'_> {
    /// The proof of a read of the own intro queue over the peer id the
    /// handshake proved and the nonce of the node.
    ///
    /// # Errors
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    pub fn sign_intro_read(
        self,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
    ) -> Result<IntroReadProof, MailboxProofError> {
        IntroReadProof::sign(
            self.device_key,
            node_peer_id,
            &self.account_id,
            self.device_id,
            nonce,
        )
    }

    /// The proof of a confirm of `names` of the own intro queue over the peer
    /// id the handshake proved and the nonce of the node.
    ///
    /// # Errors
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    pub fn sign_intro_confirm(
        self,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
    ) -> Result<IntroConfirmProof, MailboxProofError> {
        IntroConfirmProof::sign(
            self.device_key,
            node_peer_id,
            &self.account_id,
            self.device_id,
            nonce,
            names,
        )
    }
}
