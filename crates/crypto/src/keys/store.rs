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
//! # Which remote identity key this store trusts (ADR 0001 section 2.9 point 4)
//!
//! libsignal calls `is_trusted_identity` and then `save_identity` with the
//! peer's key (a) from the bundle in `process_prekey_bundle` (we initiate) and
//! (b) from the `PreKeySignalMessage` in `process_prekey` (we accept), and
//! `is_trusted_identity`/`get_identity` again for every later message. All
//! three convert the key with [`CurvePublicKey::from_libsignal_key`] before
//! comparing, so a non-canonical key is never trusted or used as a map value.
//!
//! Under `AccountId` v2 one classical key belongs to many accounts (the
//! account commits to the PQ key too, spec section 3.13.7), so an address and a
//! classical key never decide trust together. The store holds, per address,
//! the **expected** key that the session constructor took from verified state
//! before libsignal runs: the identity key of a `VerifiedDeviceBundle`, of an
//! `AccountKeys` (through `SessionPeer`) or of a verified linking target, or,
//! on the first-message open, the envelope's key with the address computed
//! inside the crate from that key and the received claim (the claim is
//! confirmed at `bind`). A key is trusted only at an address that expects
//! exactly it: an address with no expected key trusts nothing, and nothing is
//! learned on first use. A verified key moves only between addresses of one
//! account (`crate::address::same_account`).

use std::collections::HashMap;

use async_trait::async_trait;
use libsignal_protocol::{
    Direction, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore, ProtocolAddress,
    SignalProtocolError,
};

use super::{CurvePrivateKey, CurvePublicKey};
use crate::address::same_account;
use crate::error::CryptoError;
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};

type Result<T> = std::result::Result<T, SignalProtocolError>;

/// libsignal's pair of the identity scalar, for the length of one store
/// callback (the pair is `Copy` and never wiped).
fn identity_key_pair(
    private: &CurvePrivateKey,
) -> std::result::Result<IdentityKeyPair, CryptoError> {
    IdentityKeyPair::try_from(private.to_libsignal_key()?).map_err(|_| CryptoError::Internal)
}

/// The local identity plus the expected identity key of each remote address.
pub(crate) struct LocalIdentityStore {
    private_key: IdentityPrivateKey,
    registration_id: u32,
    expected: HashMap<ProtocolAddress, IdentityPublicKey>,
}

impl LocalIdentityStore {
    /// The store of a session with `remote`, whose identity key is `expected`:
    /// a key from verified state (module documentation), set before libsignal
    /// runs.
    pub(crate) fn new(
        private_key: IdentityPrivateKey,
        registration_id: u32,
        remote: ProtocolAddress,
        expected: IdentityPublicKey,
    ) -> Self {
        Self {
            private_key,
            registration_id,
            expected: HashMap::from([(remote, expected)]),
        }
    }

    /// Expects at `to` the key `other` expects at `from`, if it expects one.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UntrustedIdentity`] when `to` is not an address of the
    /// account of `from`, or already expects another key.
    pub(crate) fn copy_identity_from(
        &mut self,
        other: &Self,
        from: &ProtocolAddress,
        to: &ProtocolAddress,
    ) -> std::result::Result<(), CryptoError> {
        match other.expected.get(from) {
            Some(key) => self.carry(*key, from, to),
            None => Ok(()),
        }
    }

    /// Expects at `to` the key this store expects at `from`, if it expects one.
    ///
    /// # Errors
    ///
    /// As [`Self::copy_identity_from`].
    pub(crate) fn move_identity(
        &mut self,
        from: &ProtocolAddress,
        to: &ProtocolAddress,
    ) -> std::result::Result<(), CryptoError> {
        match self.expected.get(from) {
            Some(key) => self.carry(*key, from, to),
            None => Ok(()),
        }
    }

    /// The one rule of a copy or a move: a verified key goes only to an address
    /// of the same account, and never replaces another expected key there.
    fn carry(
        &mut self,
        key: IdentityPublicKey,
        from: &ProtocolAddress,
        to: &ProtocolAddress,
    ) -> std::result::Result<(), CryptoError> {
        if !same_account(from, to) {
            return Err(CryptoError::UntrustedIdentity);
        }
        if self.expected.get(to).is_some_and(|held| *held != key) {
            return Err(CryptoError::UntrustedIdentity);
        }
        self.expected.insert(to.clone(), key);
        Ok(())
    }

    /// The identity key `address` expects, if any.
    pub(crate) fn expected_key(&self, address: &ProtocolAddress) -> Option<&IdentityPublicKey> {
        self.expected.get(address)
    }

    /// The public half of the local identity key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if it cannot be derived.
    pub(crate) fn local_public_key(&self) -> std::result::Result<IdentityPublicKey, CryptoError> {
        self.private_key.public_key()
    }

    /// Whether `key` is the key `address` expects. An address with no expected
    /// key trusts nothing.
    fn trusts(&self, address: &ProtocolAddress, key: &IdentityPublicKey) -> bool {
        self.expected
            .get(address)
            .is_some_and(|expected| expected == key)
    }

    /// Validates a key libsignal hands over, or reports the peer as untrusted.
    fn canonical(address: &ProtocolAddress, identity: &IdentityKey) -> Result<IdentityPublicKey> {
        CurvePublicKey::from_libsignal_key(identity.public_key())
            .map(IdentityPublicKey::from_curve_key)
            .map_err(|_| SignalProtocolError::UntrustedIdentity(address.clone()))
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

    /// Saves nothing: the expected key is already the record. A key that is
    /// not the expected one is refused.
    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange> {
        let key = Self::canonical(address, identity)?;
        if !self.trusts(address, &key) {
            return Err(SignalProtocolError::UntrustedIdentity(address.clone()));
        }
        Ok(IdentityChange::NewOrUnchanged)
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
        Ok(self.trusts(address, &key))
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> Result<Option<IdentityKey>> {
        let Some(key) = self.expected.get(address) else {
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
    use crate::address::{device_address, protocol_address};
    use crate::device::DeviceId;
    use crate::device_auth::DeviceAuthPublicKey;
    use crate::mothers;
    use crate::ready::run_ready;
    use crate::seed::Seed;

    /// Vector 1's public key with bit 255 set (ADR 0001 section 2.9 test data).
    const NON_CANONICAL_ALIAS: &str =
        "051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d95476e2";

    /// Unwraps the "ready on first poll" layer; the in-memory store never yields.
    fn ready<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
        run_ready(future).expect("in-memory store is ready on the first poll")
    }

    fn identity_for(seed: &Seed) -> IdentityPrivateKey {
        seed.identity().expect("identity")
    }

    fn seed_a() -> Seed {
        mothers::seed_a().expect("seed")
    }

    fn seed_b() -> Seed {
        mothers::seed_b().expect("seed")
    }

    fn public_key(seed: &Seed) -> IdentityPublicKey {
        identity_for(seed).public_key().expect("public key")
    }

    fn libsignal_key(key: &IdentityPublicKey) -> IdentityKey {
        IdentityKey::new(key.curve_key().to_libsignal_key().expect("libsignal key"))
    }

    fn account_a() -> AccountId {
        *mothers::account_keys_a().expect("keys").account_id()
    }

    fn account_b() -> AccountId {
        *mothers::account_keys_b().expect("keys").account_id()
    }

    fn device_key() -> DeviceAuthPublicKey {
        DeviceAuthPublicKey::from_serialized(&public_key(&seed_a()).serialize()).expect("key")
    }

    /// Device 1 of `account`, under the device form.
    fn address_of(account: &AccountId) -> ProtocolAddress {
        device_address(account, &device_key(), DeviceId::new(1).expect("valid")).expect("ok")
    }

    /// A store of account A whose session is with B's device, expecting B's key.
    fn store_expecting_b() -> LocalIdentityStore {
        LocalIdentityStore::new(
            identity_for(&seed_a()),
            7,
            address_of(&account_b()),
            public_key(&seed_b()),
        )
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
    fn the_expected_key_is_trusted_and_saved_at_its_address() {
        let mut store = store_expecting_b();
        let (address, key) = (
            address_of(&account_b()),
            libsignal_key(&public_key(&seed_b())),
        );
        assert!(ready(store.is_trusted_identity(&address, &key, Direction::Sending)).expect("ok"));
        let change = ready(store.save_identity(&address, &key)).expect("saved");
        assert!(matches!(change, IdentityChange::NewOrUnchanged));
        assert_eq!(ready(store.get_identity(&address)).expect("ok"), Some(key));
    }

    /// `expected_key` names the one key the store trusts at an address (the
    /// session record import checks a stored record against it): B's key at
    /// B's address, carried to another address of B's account, and nothing at
    /// an address the store expects no key for, which trusts nothing.
    #[test]
    fn the_expected_key_of_an_address_is_the_one_key_trusted_there() {
        let from = protocol_address(&account_b(), DeviceId::new(1).expect("valid")).expect("ok");
        let mut store = LocalIdentityStore::new(
            identity_for(&seed_a()),
            7,
            from.clone(),
            public_key(&seed_b()),
        );
        let (to, untrusted) = (address_of(&account_b()), address_of(&account_a()));
        store.move_identity(&from, &to).expect("same account");
        for address in [&from, &to] {
            let expected = store.expected_key(address).expect("an expected key");
            assert_eq!(expected, &public_key(&seed_b()));
            let key = libsignal_key(expected);
            assert!(
                ready(store.is_trusted_identity(address, &key, Direction::Sending)).expect("ok")
            );
        }
        assert_eq!(store.expected_key(&untrusted), None);
        let own = libsignal_key(&public_key(&seed_a()));
        assert!(
            !ready(store.is_trusted_identity(&untrusted, &own, Direction::Sending)).expect("ok")
        );
    }

    #[test]
    fn an_address_the_store_holds_no_verified_key_for_is_untrusted() {
        let mut store = store_expecting_b();
        // A's own key at A's address: well formed, self-consistent, and not
        // expected by this store.
        let (address, key) = (
            address_of(&account_a()),
            libsignal_key(&public_key(&seed_a())),
        );
        assert!(
            !ready(store.is_trusted_identity(&address, &key, Direction::Receiving)).expect("ok")
        );
        assert!(matches!(
            ready(store.save_identity(&address, &key)),
            Err(SignalProtocolError::UntrustedIdentity(_))
        ));
        assert!(ready(store.get_identity(&address)).expect("ok").is_none());
    }

    #[test]
    fn a_foreign_classical_key_at_an_expected_address_is_untrusted() {
        let mut store = store_expecting_b();
        // A's classical key presented under B's AccountId.
        let (address, foreign) = (
            address_of(&account_b()),
            libsignal_key(&public_key(&seed_a())),
        );
        assert!(
            !ready(store.is_trusted_identity(&address, &foreign, Direction::Receiving))
                .expect("ok")
        );
        assert!(matches!(
            ready(store.save_identity(&address, &foreign)),
            Err(SignalProtocolError::UntrustedIdentity(_))
        ));
        assert_eq!(
            ready(store.get_identity(&address)).expect("ok"),
            Some(libsignal_key(&public_key(&seed_b())))
        );
    }

    #[test]
    fn moving_an_expected_identity_to_another_accounts_address_is_refused() {
        let mut store = store_expecting_b();
        let (from, to) = (address_of(&account_b()), address_of(&account_a()));
        assert_eq!(
            store.move_identity(&from, &to),
            Err(CryptoError::UntrustedIdentity)
        );
        let key = libsignal_key(&public_key(&seed_b()));
        assert!(!ready(store.is_trusted_identity(&to, &key, Direction::Receiving)).expect("ok"));
        let mut copy = LocalIdentityStore::new(
            identity_for(&seed_a()),
            7,
            protocol_address(&account_a(), DeviceId::new(2).expect("valid")).expect("ok"),
            public_key(&seed_a()),
        );
        assert_eq!(
            copy.copy_identity_from(&store, &from, &to),
            Err(CryptoError::UntrustedIdentity)
        );
        assert!(!ready(copy.is_trusted_identity(&to, &key, Direction::Receiving)).expect("ok"));
    }

    #[test]
    fn moving_an_expected_identity_to_an_address_of_the_same_account_carries_it() {
        let mut store = store_expecting_b();
        let from = protocol_address(&account_b(), DeviceId::new(1).expect("valid")).expect("ok");
        let mut account_only = LocalIdentityStore::new(
            identity_for(&seed_a()),
            7,
            from.clone(),
            public_key(&seed_b()),
        );
        let to = address_of(&account_b());
        account_only
            .move_identity(&from, &to)
            .expect("same account");
        let key = libsignal_key(&public_key(&seed_b()));
        assert!(
            ready(account_only.is_trusted_identity(&to, &key, Direction::Receiving)).expect("ok")
        );
        // A copy never replaces another key the destination already expects.
        store.expected.insert(to.clone(), public_key(&seed_a()));
        assert_eq!(
            account_only.copy_identity_from(&store, &to, &to),
            Err(CryptoError::UntrustedIdentity)
        );
    }

    #[test]
    fn a_non_canonical_remote_identity_is_untrusted_and_not_saved() {
        let mut store = LocalIdentityStore::new(
            identity_for(&seed_a()),
            7,
            address_of(&account_a()),
            public_key(&seed_a()),
        );
        let alias = libsignal_protocol::PublicKey::deserialize(&from_hex(NON_CANONICAL_ALIAS))
            .expect("libsignal alone accepts the alias");
        let alias = IdentityKey::new(alias);
        let peer = address_of(&account_a());

        assert!(!ready(store.is_trusted_identity(&peer, &alias, Direction::Sending)).expect("ok"));
        assert!(matches!(
            ready(store.save_identity(&peer, &alias)),
            Err(SignalProtocolError::UntrustedIdentity(_))
        ));
    }

    #[test]
    fn the_key_pair_is_rebuilt_from_the_private_key_on_each_call() {
        let store = store_expecting_b();
        let pair = ready(store.get_identity_key_pair()).expect("pair");
        assert_eq!(pair.identity_key(), &libsignal_key(&public_key(&seed_a())));
        assert_eq!(ready(store.get_local_registration_id()).expect("id"), 7);
    }
}
