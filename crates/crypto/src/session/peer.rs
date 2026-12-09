// SPDX-License-Identifier: AGPL-3.0-only
//! The two verified parties of a session: the remote device with its account's
//! classical identity key ([`SessionPeer`]), and this account (`own_account`).
//!
//! Under `AccountId` v2 one classical key belongs to many accounts (spec
//! section 3.13.7), so no session entry takes a classical key and an account
//! that a caller paired. The remote key comes with its device only from
//! verified state: an [`AccountKeys`] of the device's own account (a verified
//! `IdentityDoc`, or the account's own seed), or a received claim that names
//! the account of a device the caller holds. The own account comes only from
//! the own [`AccountKeys`], checked against the own private key.

use crate::account::AccountId;
use crate::account::claim::ClaimedPqKeyHash;
use crate::address::device_address;
use crate::error::CryptoError;
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::identity_records::AccountKeys;
use crate::identity_records::device_list::RemoteDevice;
use crate::keys::session_store::SignalAddress;

/// A remote device and the classical identity key of its account, paired by
/// verified state. Public data.
///
/// Its fields are private and it has no `Default` or conversion: the only
/// public constructor is [`Self::new`], which takes the account's
/// [`AccountKeys`] (compile-fail tests `tests/ui/fail/session_peer_from_parts.rs`
/// and `session_peer_struct_literal.rs`).
/// [`RemoteDevice`] stays without the key, because the node's fetch path builds
/// it from stored state and must hash or look up nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionPeer {
    device: RemoteDevice,
    identity: IdentityPublicKey,
}

impl SessionPeer {
    /// The peer `device`, with the classical identity key of `keys`, the
    /// verified keys of the device's account.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UntrustedIdentity`] when `keys` is another account than
    /// the one of `device`.
    pub fn new(keys: &AccountKeys, device: &RemoteDevice) -> Result<Self, CryptoError> {
        if keys.account_id() != device.account_id() {
            return Err(CryptoError::UntrustedIdentity);
        }
        Ok(Self {
            device: *device,
            identity: *keys.identity_public_key(),
        })
    }

    /// The peer `device`, with the `identity` that a received `claim` pairs
    /// with the device's account: the claimed account must be the account of
    /// `device`, which came from verified state. Equality with that account
    /// proves the pair by SHA-256 second-preimage resistance (`account::claim`).
    ///
    /// # Errors
    ///
    /// [`CryptoError::UntrustedIdentity`] when `identity` and `claim` name
    /// another account.
    pub(crate) fn of_claim(
        device: &RemoteDevice,
        identity: &IdentityPublicKey,
        claim: &ClaimedPqKeyHash,
    ) -> Result<Self, CryptoError> {
        if claim.claimed_account(identity) != *device.account_id() {
            return Err(CryptoError::UntrustedIdentity);
        }
        Ok(Self {
            device: *device,
            identity: *identity,
        })
    }

    /// The remote device.
    #[must_use]
    pub const fn device(&self) -> &RemoteDevice {
        &self.device
    }

    /// The classical identity key of the device's account.
    #[must_use]
    pub const fn identity_key(&self) -> &IdentityPublicKey {
        &self.identity
    }

    /// The libsignal address of the device (decision S2).
    pub(crate) fn address(&self) -> Result<SignalAddress, CryptoError> {
        device_address(
            self.device.account_id(),
            self.device.key(),
            self.device.device_id(),
        )
        .map(SignalAddress::from)
    }
}

/// This account, from `own_keys`, once they are proven to be the keys of
/// `own`: the one check of every session entry that names the own account
/// (`own_keys` comes from `RecordSigner::new` over the own seed pair).
///
/// # Errors
///
/// [`CryptoError::UnpairedIdentityKeys`] when `own_keys` holds another
/// classical key than the public half of `own`; [`CryptoError::Internal`] if
/// that public half cannot be derived.
pub(crate) fn own_account(
    own: &IdentityPrivateKey,
    own_keys: &AccountKeys,
) -> Result<AccountId, CryptoError> {
    if *own_keys.identity_public_key() != own.public_key()? {
        return Err(CryptoError::UnpairedIdentityKeys);
    }
    Ok(*own_keys.account_id())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mothers;
    use crate::session::fixture::Party;

    fn alice() -> Party {
        Party::of(mothers::provisioning_a(), 1)
    }

    fn bob() -> Party {
        Party::of(mothers::provisioning_b(), 1)
    }

    #[test]
    fn a_session_peer_of_another_accounts_keys_is_refused() {
        let (alice, bob) = (alice(), bob());
        assert_eq!(
            SessionPeer::new(&alice.keys, &bob.contact),
            Err(CryptoError::UntrustedIdentity)
        );
        let peer = SessionPeer::new(&bob.keys, &bob.contact).expect("same account");
        assert_eq!(peer.identity_key(), bob.keys.identity_public_key());
        assert_eq!(peer.device(), &bob.contact);
    }

    #[test]
    fn a_claim_that_names_another_account_gives_no_session_peer() {
        let (alice, bob) = (alice(), bob());
        // Alice's classical key with Bob's claim names a third account.
        assert_eq!(
            SessionPeer::of_claim(&bob.contact, alice.keys.identity_public_key(), &bob.claim()),
            Err(CryptoError::UntrustedIdentity)
        );
        let peer =
            SessionPeer::of_claim(&bob.contact, bob.keys.identity_public_key(), &bob.claim())
                .expect("the claim names the device's account");
        assert_eq!(peer, bob.peer());
    }

    #[test]
    fn own_keys_of_another_account_give_no_own_account() {
        let (alice, bob) = (alice(), bob());
        assert_eq!(
            own_account(&alice.identity, &bob.keys),
            Err(CryptoError::UnpairedIdentityKeys)
        );
        assert_eq!(
            own_account(&alice.identity, &alice.keys),
            Ok(*alice.keys.account_id())
        );
    }
}
