// SPDX-License-Identifier: AGPL-3.0-only
//! A real session between two parties for the unit tests of the crate: Alice
//! and Bob with real identity keys and prekeys, Bob's published bundle, and
//! the first message. Compiled for tests only.

use std::time::{Duration, SystemTime};

use pigeon_crypto_base::device::DeviceId;
use rand09::CryptoRng;

use crate::bundle::{self, BundleParts, KyberPart, OneTimePart, SignedPart};
use crate::curve::{CurvePrivateKey, CurvePublicKey, generate_pair};
use crate::ids::PrekeyTimestamp;
use crate::message::SignalCiphertext;
use crate::session_cipher;
use crate::session_store::{
    GuardedSessionStore, SHA256_HEX_LEN, SessionKyberPreKeys, SessionPreKeys, SessionSignedPreKeys,
    SessionStores, SignalAddress,
};
use crate::store::LocalIdentityStore;
use crate::test_rng::test_rng;

/// The address of device `device` of the account whose name part is `account`
/// repeated.
pub(crate) fn address(account: char, device: u8) -> SignalAddress {
    let name: String = std::iter::repeat_n(account, SHA256_HEX_LEN).collect();
    SignalAddress::new(name, DeviceId::new(device).expect("valid id")).expect("address")
}

pub(crate) fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

/// One side of a session: its addresses and stores, and its draw path.
pub(crate) struct Side {
    pub(crate) local: SignalAddress,
    pub(crate) remote: SignalAddress,
    pub(crate) sessions: GuardedSessionStore,
    pub(crate) identity: LocalIdentityStore,
    pub(crate) pre_keys: SessionPreKeys,
    pub(crate) signed_pre_keys: SessionSignedPreKeys,
    pub(crate) kyber_pre_keys: SessionKyberPreKeys,
    pub(crate) rng: Box<dyn CryptoRng>,
}

impl Side {
    pub(crate) fn stores(&mut self) -> SessionStores<'_> {
        SessionStores {
            local: &self.local,
            remote: &self.remote,
            sessions: &mut self.sessions,
            identity: &mut self.identity,
            pre_keys: &mut self.pre_keys,
            signed_pre_keys: &self.signed_pre_keys,
            kyber_pre_keys: &mut self.kyber_pre_keys,
            rng: &mut *self.rng,
        }
    }
}

/// Alice (account `a`, device 1) and Bob (account `b`, device 2), and Bob's
/// published bundle; Bob holds the private halves of its prekeys.
pub(crate) struct Pair {
    pub(crate) alice: Side,
    pub(crate) bob: Side,
    pub(crate) bundle: BundleParts,
    /// A copy of Bob's identity key, to sign a replacement prekey.
    pub(crate) bob_identity: CurvePrivateKey,
}

pub(crate) fn identity(rng: &mut impl CryptoRng) -> (CurvePublicKey, CurvePrivateKey) {
    generate_pair(rng).expect("identity pair")
}

pub(crate) fn pair() -> Pair {
    let mut rng = test_rng();
    let (alice_public, alice_private) = identity(&mut rng);
    let (bob_public, bob_private) = identity(&mut rng);
    let (alice_address, bob_address) = (address('a', 1), address('b', 2));
    let created = PrekeyTimestamp::from_epoch_millis(1_700_000_000_000);
    let (one_time_public, one_time_private) = generate_pair(&mut rng).expect("pair");
    let (signed_public, signed_private) = generate_pair(&mut rng).expect("pair");
    let signed_signature = bob_private
        .sign(signed_public.as_bytes(), &mut rng)
        .expect("signed");
    let (kyber_public, kyber_secret) = crate::kem::generate_pair(&mut rng).expect("kem pair");
    let kyber_signature = bob_private
        .sign(kyber_public.as_bytes(), &mut rng)
        .expect("signed");
    let bob_identity = bob_private.duplicate();
    let mut bob = Side {
        local: bob_address.clone(),
        remote: alice_address.clone(),
        sessions: GuardedSessionStore::new(),
        identity: LocalIdentityStore::new(bob_private, 22, &alice_address, alice_public),
        pre_keys: SessionPreKeys::default(),
        signed_pre_keys: SessionSignedPreKeys::default(),
        kyber_pre_keys: SessionKyberPreKeys::default(),
        rng: Box::new(test_rng()),
    };
    bob.pre_keys
        .save(3.into(), &one_time_public, &one_time_private)
        .expect("saved");
    bob.signed_pre_keys
        .save(
            4.into(),
            created,
            &signed_public,
            &signed_private,
            &signed_signature,
        )
        .expect("saved");
    bob.kyber_pre_keys
        .save(
            5.into(),
            created,
            &kyber_public,
            &kyber_secret,
            &kyber_signature,
        )
        .expect("saved");
    let bundle = BundleParts {
        registration_id: 22,
        device_id: DeviceId::new(2).expect("valid"),
        one_time: Some(OneTimePart {
            id: 3,
            key: one_time_public,
        }),
        signed: SignedPart {
            id: 4,
            key: signed_public,
            signature: signed_signature,
        },
        kyber: KyberPart {
            id: 5,
            key: kyber_public,
            signature: kyber_signature,
        },
        identity: bob_public,
    };
    let alice = Side {
        local: alice_address,
        remote: bob_address.clone(),
        sessions: GuardedSessionStore::new(),
        identity: LocalIdentityStore::new(alice_private, 11, &bob_address, bob_public),
        pre_keys: SessionPreKeys::default(),
        signed_pre_keys: SessionSignedPreKeys::default(),
        kyber_pre_keys: SessionKyberPreKeys::default(),
        rng: Box::new(test_rng()),
    };
    Pair {
        alice,
        bob,
        bundle,
        bob_identity,
    }
}

/// Alice starts from Bob's bundle and seals `plaintext`: the first message.
pub(crate) fn first_message(pair: &mut Pair, plaintext: &[u8]) -> SignalCiphertext {
    let bundle = bundle::build(&pair.bundle).expect("bundle");
    session_cipher::start_from_bundle(&mut pair.alice.stores(), &bundle, now()).expect("started");
    session_cipher::encrypt(plaintext, &mut pair.alice.stores(), now()).expect("sealed")
}
