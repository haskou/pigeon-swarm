// SPDX-License-Identifier: AGPL-3.0-only
//! The libsignal `IdentityKeyStore` of one session (crate-private, adapter
//! file: the trait signatures spell `IdentityKey`).
//!
//! This is the one place where libsignal's trait forces `IdentityKeyPair` out
//! by value (ADR 0001 section 2.7 rule 1): `get_identity_key_pair` builds the
//! pair from the 32-byte private key on each call and never stores it. The
//! store itself owns a heap copy of that 32-byte [`IdentityPrivateKey`] for the
//! life of the session: the named exception to "re-derive, do not store" that
//! ADR 0001 section 2.7 rule 3 allows as a cache of the `Zeroizing` key (see
//! `Session`), wiped when the store is dropped.
//!
//! # Where a remote identity key reaches this store (ADR 0001 section 2.9 point 4)
//!
//! libsignal calls `is_trusted_identity` and then `save_identity` with the
//! peer's key (a) from the bundle in `process_prekey_bundle` (we initiate) and
//! (b) from the `PreKeySignalMessage` in `process_prekey` (we accept), and
//! `is_trusted_identity`/`get_identity` again for every later message. All
//! three convert the key with [`CurvePublicKey::from_libsignal_key`] before
//! comparing or saving, so a non-canonical key is never trusted, stored or used
//! as a map value. A peer address is the hex of the `AccountId` of its identity
//! key (see `address`), so a key is trusted only at the address it hashes to:
//! a key cannot claim another account's address, and a changed identity is a
//! different address, never a silent replacement (spec §3.2 verification of
//! contacts is a later card).
//!
//! On the initiator side that address is built from the `AccountId` the caller
//! passed to `Session::initiate_with_registration_id` (the account it means to talk to), not from
//! the bundle. A bundle of another identity, even an honest and correctly
//! signed one, is therefore refused twice: `Session::initiate_with_registration_id` compares the
//! bundle's identity with that `AccountId` before libsignal runs, and this
//! store refuses the key again when libsignal saves it at that address.

use std::collections::HashMap;

use async_trait::async_trait;
use libsignal_protocol::{
    Direction, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore, ProtocolAddress,
    SignalProtocolError,
};

use super::{CurvePrivateKey, CurvePublicKey};
use crate::address::names_identity;
use crate::error::{CryptoError, internal};
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::ready::run_ready;

type Result<T> = std::result::Result<T, SignalProtocolError>;

/// libsignal's pair of the identity scalar, for the length of one store
/// callback (the pair is `Copy` and never wiped).
fn identity_key_pair(
    private: &CurvePrivateKey,
) -> std::result::Result<IdentityKeyPair, CryptoError> {
    IdentityKeyPair::try_from(private.to_libsignal_key()?).map_err(|_| CryptoError::Internal)
}

/// The local identity plus the first-use record of peer identities.
pub(crate) struct LocalIdentityStore {
    private_key: IdentityPrivateKey,
    registration_id: u32,
    known: HashMap<ProtocolAddress, IdentityPublicKey>,
}

impl LocalIdentityStore {
    pub(crate) fn new(private_key: IdentityPrivateKey, registration_id: u32) -> Self {
        Self {
            private_key,
            registration_id,
            known: HashMap::new(),
        }
    }

    /// Pins at `to` the identity `other` holds for `from`, if it holds one (the first
    /// use of that identity at the new address, as `save_identity` records it).
    pub(crate) fn copy_identity_from(
        &mut self,
        other: &Self,
        from: &ProtocolAddress,
        to: &ProtocolAddress,
    ) -> std::result::Result<(), CryptoError> {
        let held = run_ready(other.get_identity(from))?.map_err(internal)?;
        if let Some(identity) = held {
            run_ready(self.save_identity(to, &identity))?.map_err(internal)?;
        }
        Ok(())
    }

    /// Pins at `to` the identity this store holds for `from`, if it holds one.
    pub(crate) fn move_identity(
        &mut self,
        from: &ProtocolAddress,
        to: &ProtocolAddress,
    ) -> std::result::Result<(), CryptoError> {
        let held = run_ready(self.get_identity(from))?.map_err(internal)?;
        if let Some(identity) = held {
            run_ready(self.save_identity(to, &identity))?.map_err(internal)?;
        }
        Ok(())
    }

    /// Validates a key libsignal hands over, or reports the peer as untrusted:
    /// the key must be canonical and must be the identity `address` names.
    fn canonical(address: &ProtocolAddress, identity: &IdentityKey) -> Result<IdentityPublicKey> {
        let key = CurvePublicKey::from_libsignal_key(identity.public_key())
            .map(IdentityPublicKey::from_curve_key)
            .map_err(|_| SignalProtocolError::UntrustedIdentity(address.clone()))?;
        if names_identity(address, &key) {
            Ok(key)
        } else {
            Err(SignalProtocolError::UntrustedIdentity(address.clone()))
        }
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for LocalIdentityStore {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
        identity_key_pair(self.private_key.curve_key())
            .map_err(|_| SignalProtocolError::InvalidState("identity", "key pair".to_owned()))
    }

    async fn get_local_registration_id(&self) -> Result<u32> {
        Ok(self.registration_id)
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange> {
        let key = Self::canonical(address, identity)?;
        let previous = self.known.insert(address.clone(), key);
        Ok(IdentityChange::from_changed(
            previous.is_some_and(|known| known != key),
        ))
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        _direction: Direction,
    ) -> Result<bool> {
        let Ok(key) = Self::canonical(address, identity) else {
            return Ok(false);
        };
        Ok(self.known.get(address).is_none_or(|known| *known == key))
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> Result<Option<IdentityKey>> {
        let Some(key) = self.known.get(address) else {
            return Ok(None);
        };
        let public = key
            .curve_key()
            .to_libsignal_key()
            .map_err(|_| SignalProtocolError::UntrustedIdentity(address.clone()))?;
        Ok(Some(IdentityKey::new(public)))
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use super::*;
    use crate::account::AccountId;
    use crate::address::protocol_address;
    use crate::device::DeviceId;
    use crate::ready::run_ready;
    use crate::seed::Seed;

    const SEED_A: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    const SEED_B: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
    /// Vector 1's public key with bit 255 set (ADR 0001 section 2.9 test data).
    const NON_CANONICAL_ALIAS: &str =
        "051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d95476e2";

    /// Unwraps the "ready on first poll" layer; the in-memory store never yields.
    fn ready<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
        run_ready(future).expect("in-memory store is ready on the first poll")
    }

    fn identity_for(seed: &[u8; 64]) -> IdentityPrivateKey {
        Seed::from_provisioning(seed)
            .expect("canonical seed")
            .identity()
            .expect("identity")
    }

    fn public_identity_key(seed: &[u8; 64]) -> IdentityKey {
        let public = identity_for(seed).public_key().expect("public key");
        IdentityKey::new(
            public
                .curve_key()
                .to_libsignal_key()
                .expect("libsignal key"),
        )
    }

    fn store_for(seed: &[u8; 64]) -> LocalIdentityStore {
        LocalIdentityStore::new(identity_for(seed), 7)
    }

    /// The address `seed`'s identity owns (device 1).
    fn address_of(seed: &[u8; 64]) -> ProtocolAddress {
        let public = identity_for(seed).public_key().expect("public key");
        protocol_address(&AccountId::of(&public), DeviceId::new(1).expect("valid")).expect("ok")
    }

    fn from_hex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| {
                let digits = std::str::from_utf8(pair).expect("ascii");
                u8::from_str_radix(digits, 16).expect("hex")
            })
            .collect()
    }

    #[test]
    fn an_identity_is_trusted_at_its_own_address_and_not_at_anothers() {
        let mut store = store_for(SEED_A);
        let (first, other) = (public_identity_key(SEED_B), public_identity_key(SEED_A));
        let (first_address, other_address) = (address_of(SEED_B), address_of(SEED_A));

        assert!(
            ready(store.is_trusted_identity(&first_address, &first, Direction::Sending))
                .expect("ok")
        );
        ready(store.save_identity(&first_address, &first)).expect("saved");
        assert!(
            ready(store.is_trusted_identity(&first_address, &first, Direction::Receiving))
                .expect("ok")
        );
        // The same address presented with another identity key: a forgery.
        assert!(
            !ready(store.is_trusted_identity(&first_address, &other, Direction::Receiving))
                .expect("ok")
        );
        assert!(matches!(
            ready(store.save_identity(&other_address, &first)),
            Err(SignalProtocolError::UntrustedIdentity(_))
        ));
    }

    #[test]
    fn a_non_canonical_remote_identity_is_untrusted_and_not_saved() {
        let mut store = store_for(SEED_A);
        let alias = libsignal_protocol::PublicKey::deserialize(&from_hex(NON_CANONICAL_ALIAS))
            .expect("libsignal alone accepts the alias");
        let alias = IdentityKey::new(alias);
        let peer = address_of(SEED_B);

        assert!(!ready(store.is_trusted_identity(&peer, &alias, Direction::Sending)).expect("ok"));
        assert!(matches!(
            ready(store.save_identity(&peer, &alias)),
            Err(SignalProtocolError::UntrustedIdentity(_))
        ));
        assert!(ready(store.get_identity(&peer)).expect("ok").is_none());
    }

    #[test]
    fn a_saved_identity_is_returned_for_its_address() {
        let mut store = store_for(SEED_A);
        let peer_key = public_identity_key(SEED_B);
        let peer = address_of(SEED_B);

        assert!(ready(store.get_identity(&peer)).expect("ok").is_none());
        let change = ready(store.save_identity(&peer, &peer_key)).expect("saved");
        assert!(matches!(change, IdentityChange::NewOrUnchanged));
        assert_eq!(
            ready(store.get_identity(&peer)).expect("ok"),
            Some(peer_key)
        );
    }

    #[test]
    fn the_key_pair_is_rebuilt_from_the_private_key_on_each_call() {
        let store = store_for(SEED_A);
        let pair = ready(store.get_identity_key_pair()).expect("pair");
        assert_eq!(pair.identity_key(), &public_identity_key(SEED_A));
        assert_eq!(ready(store.get_local_registration_id()).expect("id"), 7);
    }
}
