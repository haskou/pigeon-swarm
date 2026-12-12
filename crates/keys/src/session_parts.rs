// SPDX-License-Identifier: AGPL-3.0-only
//! The parts of a real session that the public API alone builds, for the tests
//! of the crate: the addresses, the clock, a side's stores, Bob's published
//! bundle with the private halves of its prekeys, and Alice's first message.
//! Compiled for tests only: a module of the unit tests (`session_pair` adds
//! Bob's stores, which need the `test-support` saves) and, through a `#[path]`
//! module, of the integration tests (`tests/it/`). So it names the crate as
//! `pigeon_keys` (the crate root aliases itself under `cfg(test)`) and draws
//! through the aborting generator of the primitive layer.

use std::time::{Duration, SystemTime};

use pigeon_crypto_base::device::DeviceId;
use rand09::CryptoRng;

use pigeon_crypto_primitives::random::AbortingRng;
use pigeon_keys::bundle::{self, BundleParts, KyberPart, OneTimePart, SignedPart};
use pigeon_keys::curve::{CurvePrivateKey, CurvePublicKey, generate_pair};
use pigeon_keys::ids::PrekeyTimestamp;
use pigeon_keys::kem::KemSecretKey;
use pigeon_keys::message::SignalCiphertext;
use pigeon_keys::session_cipher;
use pigeon_keys::session_store::{
    GuardedSessionStore, SHA256_HEX_LEN, SessionKyberPreKeys, SessionPreKeys, SessionSignedPreKeys,
    SessionStores, SignalAddress,
};
use pigeon_keys::store::LocalIdentityStore;

/// The address of device `device` of the account whose name part is `account`
/// repeated.
pub(crate) fn address(account: char, device: u8) -> SignalAddress {
    let name: String = std::iter::repeat_n(account, SHA256_HEX_LEN).collect();
    SignalAddress::new(name, DeviceId::new(device).expect("valid id")).expect("address")
}

pub(crate) fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

pub(crate) fn identity(rng: &mut impl CryptoRng) -> (CurvePublicKey, CurvePrivateKey) {
    generate_pair(rng).expect("identity pair")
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
    /// A side with empty stores: `local` holds `private` as its identity with
    /// `registration`, and trusts `remote_identity` for `remote`.
    pub(crate) fn new(
        local: SignalAddress,
        remote: SignalAddress,
        private: CurvePrivateKey,
        registration: u32,
        remote_identity: CurvePublicKey,
    ) -> Self {
        let identity = LocalIdentityStore::new(private, registration, &remote, remote_identity);
        Self {
            local,
            remote,
            sessions: GuardedSessionStore::new(),
            identity,
            pre_keys: SessionPreKeys::default(),
            signed_pre_keys: SessionSignedPreKeys::default(),
            kyber_pre_keys: SessionKyberPreKeys::default(),
            rng: Box::new(AbortingRng),
        }
    }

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

/// Bob's published bundle (registration 22, device 2, prekeys 3, 4 and 5) and
/// the private halves that its stores hold.
pub(crate) struct BobKeys {
    pub(crate) bundle: BundleParts,
    pub(crate) identity: CurvePrivateKey,
    pub(crate) created: PrekeyTimestamp,
    pub(crate) one_time: CurvePrivateKey,
    pub(crate) signed: CurvePrivateKey,
    pub(crate) kyber: KemSecretKey,
}

/// Bob's keys, drawn fresh from `rng`; the prekeys are signed by his identity.
pub(crate) fn bob_keys(rng: &mut impl CryptoRng) -> BobKeys {
    let (identity_public, identity_private) = identity(rng);
    let created = PrekeyTimestamp::from_epoch_millis(1_700_000_000_000);
    let (one_time_public, one_time_private) = generate_pair(rng).expect("pair");
    let (signed_public, signed_private) = generate_pair(rng).expect("pair");
    let signed_signature = identity_private
        .sign(signed_public.as_bytes(), rng)
        .expect("signed");
    let (kyber_public, kyber_secret) = pigeon_keys::kem::generate_pair(rng).expect("kem pair");
    let kyber_signature = identity_private
        .sign(kyber_public.as_bytes(), rng)
        .expect("signed");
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
        identity: identity_public,
    };
    BobKeys {
        bundle,
        identity: identity_private,
        created,
        one_time: one_time_private,
        signed: signed_private,
        kyber: kyber_secret,
    }
}

/// Alice starts from Bob's bundle `parts` and seals `plaintext`: the first
/// message.
pub(crate) fn first_message(
    alice: &mut Side,
    parts: &BundleParts,
    plaintext: &[u8],
) -> SignalCiphertext {
    let bundle = bundle::build(parts).expect("bundle");
    session_cipher::start_from_bundle(&mut alice.stores(), &bundle, now()).expect("started");
    session_cipher::encrypt(plaintext, &mut alice.stores(), now()).expect("sealed")
}
