// SPDX-License-Identifier: AGPL-3.0-only
//! The identity store of one session: the local identity key and the expected
//! identity key of each remote address.
//!
//! The one place where libsignal forces its identity key pair out by value
//! (ADR 0001 section 2.7 rule 1): built per call, never stored; the
//! [`CurvePrivateKey`] locked copy is the cache rule 3 allows, wiped on drop.
//! Trust (ADR 0001 section 2.9 point 4): every key libsignal hands in is read
//! with the canonical parser first, so a non-canonical key is never trusted.
//! An address and a classical key never decide trust together (spec section
//! 3.13.7): a key is trusted only at an address whose expected key, set from
//! verified state before libsignal runs, is exactly it; nothing is learned on
//! first use; a verified key moves only between addresses of one account, by
//! [`SignalAddress::same_account_as`], a rule no caller replaces.
//!
//! The public [`LocalIdentityStore`] wraps a private type that implements
//! libsignal's `IdentityKeyStore`, so no public type names the trait.

use std::collections::HashMap;

use async_trait::async_trait;
use libsignal_protocol::{
    Direction, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore, ProtocolAddress,
    SignalProtocolError,
};

use crate::curve::{CurvePrivateKey, CurvePublicKey};
use crate::error::KeysError;
use crate::session_store::SignalAddress;

type Signal<T> = Result<T, SignalProtocolError>;

/// The local identity plus the expected identity key of each remote address.
/// No `Clone`: a store belongs to one session.
pub struct LocalIdentityStore(IdentityRecords);

/// The libsignal side of [`LocalIdentityStore`]. Keyed by libsignal's address,
/// the key libsignal looks it up with.
struct IdentityRecords {
    private_key: CurvePrivateKey,
    registration_id: u32,
    expected: HashMap<ProtocolAddress, CurvePublicKey>,
}

impl LocalIdentityStore {
    /// The store of a session with `remote`, whose identity key is `expected`:
    /// a key from verified state (module documentation), set before libsignal
    /// runs. `private_key` is the local identity key, moved in.
    #[must_use]
    pub fn new(
        private_key: CurvePrivateKey,
        registration_id: u32,
        remote: &SignalAddress,
        expected: CurvePublicKey,
    ) -> Self {
        Self(IdentityRecords {
            private_key,
            registration_id,
            expected: HashMap::from([(remote.as_libsignal().clone(), expected)]),
        })
    }

    /// Expects at `to` the key `other` expects at `from`, if it expects one.
    ///
    /// # Errors
    ///
    /// [`KeysError::UntrustedIdentity`] when `to` is not an address of the
    /// account of `from`, or already expects another key.
    pub fn copy_identity_from(
        &mut self,
        other: &Self,
        from: &SignalAddress,
        to: &SignalAddress,
    ) -> Result<(), KeysError> {
        match other.expected_key(from) {
            Some(key) => self.carry(key, from, to),
            None => Ok(()),
        }
    }

    /// Expects at `to` the key this store expects at `from`, if it expects one.
    ///
    /// # Errors
    ///
    /// As [`Self::copy_identity_from`].
    pub fn move_identity(
        &mut self,
        from: &SignalAddress,
        to: &SignalAddress,
    ) -> Result<(), KeysError> {
        match self.expected_key(from) {
            Some(key) => self.carry(key, from, to),
            None => Ok(()),
        }
    }

    /// The one rule of a copy or a move: a verified key goes only to an address
    /// of the same account, and never replaces another expected key there.
    fn carry(
        &mut self,
        key: CurvePublicKey,
        from: &SignalAddress,
        to: &SignalAddress,
    ) -> Result<(), KeysError> {
        if !from.same_account_as(to) {
            return Err(KeysError::UntrustedIdentity);
        }
        if self.expected_key(to).is_some_and(|held| held != key) {
            return Err(KeysError::UntrustedIdentity);
        }
        self.0.expected.insert(to.as_libsignal().clone(), key);
        Ok(())
    }

    /// The identity key `address` expects, if any.
    #[must_use]
    pub fn expected_key(&self, address: &SignalAddress) -> Option<CurvePublicKey> {
        self.0.expected.get(address.as_libsignal()).copied()
    }

    /// The public half of the local identity key.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if it cannot be derived.
    pub fn local_public_key(&self) -> Result<CurvePublicKey, KeysError> {
        self.0.private_key.public_key()
    }

    /// libsignal's store, for the libsignal calls of the adapter.
    pub(crate) fn as_libsignal(&mut self) -> &mut dyn IdentityKeyStore {
        &mut self.0
    }
}

impl IdentityRecords {
    /// Whether `key` is the key `address` expects. An address with no expected
    /// key trusts nothing.
    fn trusts(&self, address: &ProtocolAddress, key: CurvePublicKey) -> bool {
        self.expected
            .get(address)
            .is_some_and(|expected| *expected == key)
    }

    /// Validates a key libsignal hands over, or reports the peer as untrusted.
    fn canonical(address: &ProtocolAddress, identity: &IdentityKey) -> Signal<CurvePublicKey> {
        CurvePublicKey::from_libsignal_key(identity.public_key())
            .map_err(|_| SignalProtocolError::UntrustedIdentity(address.clone()))
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for IdentityRecords {
    /// libsignal's pair of the identity scalar, for the length of one store
    /// callback (the pair is `Copy` and never wiped).
    async fn get_identity_key_pair(&self) -> Signal<IdentityKeyPair> {
        self.private_key
            .to_libsignal_key()
            .ok()
            .and_then(|private| IdentityKeyPair::try_from(private).ok())
            .ok_or_else(|| SignalProtocolError::InvalidState("identity", "key pair".to_owned()))
    }

    async fn get_local_registration_id(&self) -> Signal<u32> {
        Ok(self.registration_id)
    }

    /// Saves nothing: the expected key is already the record. A key that is
    /// not the expected one is refused.
    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Signal<IdentityChange> {
        let key = Self::canonical(address, identity)?;
        if !self.trusts(address, key) {
            return Err(SignalProtocolError::UntrustedIdentity(address.clone()));
        }
        Ok(IdentityChange::NewOrUnchanged)
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        _direction: Direction,
    ) -> Signal<bool> {
        let Ok(key) = Self::canonical(address, identity) else {
            return Ok(false);
        };
        Ok(self.trusts(address, key))
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> Signal<Option<IdentityKey>> {
        let Some(key) = self.expected.get(address) else {
            return Ok(None);
        };
        let public = key
            .to_libsignal_key()
            .map_err(|_| SignalProtocolError::UntrustedIdentity(address.clone()))?;
        Ok(Some(IdentityKey::new(public)))
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use pigeon_crypto_base::device::DeviceId;

    use super::*;
    use crate::curve::generate_pair;
    use crate::ready::run_ready;
    use pigeon_crypto_primitives::random::AbortingRng;

    /// Vector 1's public key with bit 255 set (ADR 0001 section 2.9 test data).
    const NON_CANONICAL_ALIAS: &str =
        "051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d95476e2";

    /// Unwraps the "ready on first poll" layer; the in-memory store never yields.
    fn ready<T>(future: impl Future<Output = Signal<T>>) -> Signal<T> {
        run_ready(future).expect("in-memory store is ready on the first poll")
    }

    /// Two real identity pairs, A (local) and B (remote).
    struct Pairs {
        a: (CurvePublicKey, CurvePrivateKey),
        b: (CurvePublicKey, CurvePrivateKey),
    }

    fn pairs() -> Pairs {
        let mut rng = AbortingRng;
        Pairs {
            a: generate_pair(&mut rng).expect("pair"),
            b: generate_pair(&mut rng).expect("pair"),
        }
    }

    fn libsignal_key(key: CurvePublicKey) -> IdentityKey {
        IdentityKey::new(key.to_libsignal_key().expect("libsignal key"))
    }

    /// Device 1 of account `account` (one repeated hex digit), under the
    /// device form when `device_part` is set, else under the account form.
    fn address(account: char, device_part: Option<char>) -> SignalAddress {
        let mut name: String = std::iter::repeat_n(account, 64).collect();
        if let Some(part) = device_part {
            name.push('.');
            name.extend(std::iter::repeat_n(part, 64));
        }
        SignalAddress::new(name, DeviceId::new(1).expect("valid")).expect("address")
    }

    /// A store of A whose session is with B's device, expecting B's key.
    fn store_expecting_b(pairs: &Pairs) -> LocalIdentityStore {
        LocalIdentityStore::new(
            pairs.a.1.duplicate(),
            7,
            &address('b', Some('d')),
            pairs.b.0,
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
        let pairs = pairs();
        let mut store = store_expecting_b(&pairs);
        let (address, key) = (address('b', Some('d')), libsignal_key(pairs.b.0));
        let inner = store.as_libsignal();
        let trusted =
            ready(inner.is_trusted_identity(address.as_libsignal(), &key, Direction::Sending));
        assert!(trusted.expect("ok"));
        let change = ready(inner.save_identity(address.as_libsignal(), &key)).expect("saved");
        assert!(matches!(change, IdentityChange::NewOrUnchanged));
        let held = ready(inner.get_identity(address.as_libsignal())).expect("ok");
        assert_eq!(held, Some(key));
    }

    /// `expected_key` names the one key the store trusts at an address: B's
    /// key at B's address, carried to another address of B's account, and
    /// nothing at an address the store expects no key for, which trusts
    /// nothing.
    #[test]
    fn the_expected_key_of_an_address_is_the_one_key_trusted_there() {
        let pairs = pairs();
        let from = address('b', None);
        let mut store = LocalIdentityStore::new(pairs.a.1.duplicate(), 7, &from, pairs.b.0);
        let (to, untrusted) = (address('b', Some('d')), address('a', Some('d')));
        store.move_identity(&from, &to).expect("same account");
        for address in [&from, &to] {
            let expected = store.expected_key(address).expect("an expected key");
            assert_eq!(expected, pairs.b.0);
            let key = libsignal_key(expected);
            let trusted = ready(store.as_libsignal().is_trusted_identity(
                address.as_libsignal(),
                &key,
                Direction::Sending,
            ));
            assert!(trusted.expect("ok"));
        }
        assert_eq!(store.expected_key(&untrusted), None);
        let own = libsignal_key(pairs.a.0);
        let trusted = ready(store.as_libsignal().is_trusted_identity(
            untrusted.as_libsignal(),
            &own,
            Direction::Sending,
        ));
        assert!(!trusted.expect("ok"));
    }

    #[test]
    fn an_address_the_store_holds_no_verified_key_for_is_untrusted() {
        let pairs = pairs();
        let mut store = store_expecting_b(&pairs);
        // A's own key at A's address: well formed and not expected by this store.
        let (address, key) = (address('a', Some('d')), libsignal_key(pairs.a.0));
        let inner = store.as_libsignal();
        let trusted =
            ready(inner.is_trusted_identity(address.as_libsignal(), &key, Direction::Receiving));
        assert!(!trusted.expect("ok"));
        assert!(matches!(
            ready(inner.save_identity(address.as_libsignal(), &key)),
            Err(SignalProtocolError::UntrustedIdentity(_))
        ));
        assert!(
            ready(inner.get_identity(address.as_libsignal()))
                .expect("ok")
                .is_none()
        );
    }

    #[test]
    fn a_foreign_classical_key_at_an_expected_address_is_untrusted() {
        let pairs = pairs();
        let mut store = store_expecting_b(&pairs);
        // A's classical key presented at B's address.
        let (address, foreign) = (address('b', Some('d')), libsignal_key(pairs.a.0));
        let inner = store.as_libsignal();
        let trusted = ready(inner.is_trusted_identity(
            address.as_libsignal(),
            &foreign,
            Direction::Receiving,
        ));
        assert!(!trusted.expect("ok"));
        assert!(matches!(
            ready(inner.save_identity(address.as_libsignal(), &foreign)),
            Err(SignalProtocolError::UntrustedIdentity(_))
        ));
        let held = ready(inner.get_identity(address.as_libsignal())).expect("ok");
        assert_eq!(held, Some(libsignal_key(pairs.b.0)));
    }

    #[test]
    fn moving_an_expected_identity_to_another_accounts_address_is_refused() {
        let pairs = pairs();
        let mut store = store_expecting_b(&pairs);
        let (from, to) = (address('b', Some('d')), address('a', Some('d')));
        assert_eq!(
            store.move_identity(&from, &to),
            Err(KeysError::UntrustedIdentity)
        );
        assert_eq!(store.expected_key(&to), None);
        let mut copy =
            LocalIdentityStore::new(pairs.a.1.duplicate(), 7, &address('a', None), pairs.a.0);
        assert_eq!(
            copy.copy_identity_from(&store, &from, &to),
            Err(KeysError::UntrustedIdentity)
        );
        assert_eq!(copy.expected_key(&to), None);
    }

    #[test]
    fn a_malformed_address_name_carries_no_key() {
        let pairs = pairs();
        let from = address('b', Some('d'));
        let mut store = LocalIdentityStore::new(pairs.a.1.duplicate(), 7, &from, pairs.b.0);
        let upper =
            SignalAddress::new("B".repeat(64), DeviceId::new(1).expect("valid")).expect("address");
        let short =
            SignalAddress::new("b".repeat(63), DeviceId::new(1).expect("valid")).expect("address");
        for to in [&upper, &short] {
            assert_eq!(
                store.move_identity(&from, to),
                Err(KeysError::UntrustedIdentity)
            );
        }
    }

    #[test]
    fn moving_an_expected_identity_to_an_address_of_the_same_account_carries_it() {
        let pairs = pairs();
        let mut store = store_expecting_b(&pairs);
        let from = address('b', None);
        let mut account_only = LocalIdentityStore::new(pairs.a.1.duplicate(), 7, &from, pairs.b.0);
        let to = address('b', Some('d'));
        account_only
            .move_identity(&from, &to)
            .expect("same account");
        assert_eq!(account_only.expected_key(&to), Some(pairs.b.0));
        // A copy never replaces another key the destination already expects.
        store
            .0
            .expected
            .insert(to.as_libsignal().clone(), pairs.a.0);
        let other = address('b', Some('e'));
        account_only
            .move_identity(&to, &other)
            .expect("same account");
        assert_eq!(
            account_only.copy_identity_from(&store, &to, &to),
            Err(KeysError::UntrustedIdentity)
        );
        assert_eq!(account_only.expected_key(&to), Some(pairs.b.0));
    }

    #[test]
    fn a_non_canonical_remote_identity_is_untrusted_and_not_saved() {
        let pairs = pairs();
        let peer = address('a', Some('d'));
        let mut store = LocalIdentityStore::new(pairs.a.1.duplicate(), 7, &peer, pairs.a.0);
        let alias = libsignal_protocol::PublicKey::deserialize(&from_hex(NON_CANONICAL_ALIAS))
            .expect("libsignal alone accepts the alias");
        let alias = IdentityKey::new(alias);
        let inner = store.as_libsignal();
        let trusted =
            ready(inner.is_trusted_identity(peer.as_libsignal(), &alias, Direction::Sending));
        assert!(!trusted.expect("ok"));
        assert!(matches!(
            ready(inner.save_identity(peer.as_libsignal(), &alias)),
            Err(SignalProtocolError::UntrustedIdentity(_))
        ));
    }

    #[test]
    fn the_key_pair_is_rebuilt_from_the_private_key_on_each_call() {
        let pairs = pairs();
        let mut store = store_expecting_b(&pairs);
        assert_eq!(store.local_public_key().expect("public"), pairs.a.0);
        let inner = store.as_libsignal();
        let pair = ready(inner.get_identity_key_pair()).expect("pair");
        assert_eq!(pair.identity_key(), &libsignal_key(pairs.a.0));
        assert_eq!(ready(inner.get_local_registration_id()).expect("id"), 7);
    }
}
