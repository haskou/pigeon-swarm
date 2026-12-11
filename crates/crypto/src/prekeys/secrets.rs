// SPDX-License-Identifier: AGPL-3.0-only
//! The private prekey keys while they wait for the open of a first message:
//! one-time, signed and Kyber, each in a wiped locked block (ADR 0001 section 3
//! `[A15]`).
//!
//! libsignal's prekey records keep the private key in a plain `Vec<u8>`, so
//! the prekey stores of the key adapter build them from these types at accept
//! only, and the records never leave the adapter.

use zeroize::ZeroizeOnDrop;

use crate::error::{CryptoError, keys_error};
use pigeon_keys::bundle::{KyberPart, SignedPart};
use pigeon_keys::curve::CurvePrivateKey;
use pigeon_keys::curve::CurvePublicKey;
use pigeon_keys::curve::PRIVATE_KEY_LEN;
use pigeon_keys::curve::SIGNATURE_LEN;
use pigeon_keys::ids::{KyberPrekeyId, OneTimePrekeyId, PrekeyTimestamp, SignedPrekeyId};
use pigeon_keys::kem::KEM_SECRET_KEY_LEN;
use pigeon_keys::kem::KemPublicKey;
use pigeon_keys::kem::KemSecretKey;
use pigeon_keys::kyber_store::HeldKyberPreKeys;
#[cfg(test)]
use pigeon_keys::session_store::SessionKyberPreKeys;
use pigeon_keys::session_store::{SessionPreKeys, SessionSignedPreKeys};

pub(super) mod codec;

/// One one-time prekey's private key and id, wiped on drop.
///
/// libsignal's `PreKeyRecord` keeps the private key in a plain `Vec<u8>` that
/// is not wiped on drop and is `Clone` and `Debug`, and its `KeyPair` and
/// `PrivateKey` are `Copy`. So this crate builds the record only at the moment
/// a first message is opened (`Session::accept_at`, `save_to`); until then
/// the secret exists only here. What libsignal holds from that point on is a
/// residual risk (ADR 0001 section 3).
pub(crate) struct OneTimePrekeySecret {
    id: OneTimePrekeyId,
    /// Not secret; kept so the record can be rebuilt without a derivation.
    public_key: CurvePublicKey,
    private_key: CurvePrivateKey,
}

/// Length of a serialized Curve25519 private key.
const ONE_TIME_PRIVATE_KEY_LEN: usize = PRIVATE_KEY_LEN;

impl OneTimePrekeySecret {
    /// Moves a generated pair into a wiped block under `id`.
    pub(crate) const fn new(
        id: OneTimePrekeyId,
        public_key: CurvePublicKey,
        private_key: CurvePrivateKey,
    ) -> Self {
        Self {
            id,
            public_key,
            private_key,
        }
    }

    /// The prekey id.
    pub(crate) const fn id(&self) -> OneTimePrekeyId {
        self.id
    }

    /// The public half, which is not secret.
    pub(crate) const fn public_key(&self) -> &CurvePublicKey {
        &self.public_key
    }

    /// Hands the key to the session's prekey store, which builds the libsignal
    /// record.
    ///
    /// Called at accept only: the record is a plain, unwiped copy.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses the key.
    pub(crate) fn save_to(&self, store: &mut SessionPreKeys) -> Result<(), CryptoError> {
        store
            .save(self.id, &self.public_key, &self.private_key)
            .map_err(keys_error)
    }
}

impl ZeroizeOnDrop for OneTimePrekeySecret {}

/// The signed prekey's private key, creation time and signature, wiped on
/// drop.
///
/// As [`OneTimePrekeySecret`]: libsignal's `SignedPreKeyRecord` keeps the
/// private key in a plain `Vec<u8>`, so the record is built only at accept
/// (`save_to`).
pub(crate) struct SignedPrekeySecret {
    id: SignedPrekeyId,
    created: PrekeyTimestamp,
    /// Not secret; kept so the record can be rebuilt without a derivation.
    public_key: CurvePublicKey,
    /// Not secret: the identity key's signature over `public_key`.
    signature: [u8; SIGNATURE_LEN],
    private_key: CurvePrivateKey,
}

/// Length of a serialized Curve25519 private key.
const SIGNED_PRIVATE_KEY_LEN: usize = PRIVATE_KEY_LEN;

impl SignedPrekeySecret {
    /// Moves a generated pair into a wiped block under `id`.
    pub(crate) const fn new(
        id: SignedPrekeyId,
        created: PrekeyTimestamp,
        public_key: CurvePublicKey,
        private_key: CurvePrivateKey,
        signature: [u8; SIGNATURE_LEN],
    ) -> Self {
        Self {
            id,
            created,
            public_key,
            signature,
            private_key,
        }
    }

    /// The prekey id.
    pub(crate) const fn id(&self) -> SignedPrekeyId {
        self.id
    }

    /// The creation time in milliseconds since the epoch. Public data: it is in
    /// the sealed layout and in the libsignal record, never a key byte.
    pub(super) const fn created_millis(&self) -> u64 {
        self.created.epoch_millis()
    }

    /// The public half as a bundle carries it: id, public key, signature.
    pub(crate) fn bundle_part(&self) -> SignedPart {
        SignedPart {
            id: u32::from(self.id),
            key: self.public_key,
            signature: self.signature,
        }
    }

    /// Hands the key to the session's signed prekey store, which builds the
    /// libsignal record.
    ///
    /// Called at accept only: the record is a plain, unwiped copy.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses the key.
    pub(crate) fn save_to(&self, store: &mut SessionSignedPreKeys) -> Result<(), CryptoError> {
        store
            .save(
                self.id,
                self.created,
                &self.public_key,
                &self.private_key,
                &self.signature,
            )
            .map_err(keys_error)
    }
}

impl ZeroizeOnDrop for SignedPrekeySecret {}

/// The Kyber prekey's private key, creation time and signature, wiped on
/// drop.
///
/// As [`OneTimePrekeySecret`]: libsignal's `KyberPreKeyRecord` keeps the
/// secret key in a plain `Vec<u8>`, so the record is built only at accept.
pub(crate) struct KyberPrekeySecret {
    id: KyberPrekeyId,
    created: PrekeyTimestamp,
    /// Not secret; kept so the record can be rebuilt without a derivation.
    public_key: KemPublicKey,
    /// Not secret: the identity key's signature over `public_key`.
    signature: [u8; SIGNATURE_LEN],
    private_key: KemSecretKey,
}

/// Length of a serialized ML-KEM-1024 secret key in libsignal.
const KYBER_SERIALIZED_SECRET_KEY_LEN: usize = KEM_SECRET_KEY_LEN;

impl KyberPrekeySecret {
    /// Moves a generated pair into a wiped block under `id`.
    pub(crate) const fn new(
        id: KyberPrekeyId,
        created: PrekeyTimestamp,
        public_key: KemPublicKey,
        private_key: KemSecretKey,
        signature: [u8; SIGNATURE_LEN],
    ) -> Self {
        Self {
            id,
            created,
            public_key,
            signature,
            private_key,
        }
    }

    /// The prekey id.
    pub(crate) const fn id(&self) -> KyberPrekeyId {
        self.id
    }

    /// The public half as a bundle carries it: id, public key, signature.
    pub(crate) fn bundle_part(&self) -> KyberPart {
        KyberPart {
            id: u32::from(self.id),
            key: self.public_key.clone(),
            signature: self.signature,
        }
    }

    /// Hands the key to the Kyber prekey store of a first-message open, which
    /// builds the libsignal record.
    ///
    /// Called at accept only: the record is a plain, unwiped copy.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses the key.
    pub(crate) fn hold_in<C>(&self, store: &mut HeldKyberPreKeys<C>) -> Result<(), CryptoError> {
        store
            .hold(
                self.id,
                self.created,
                &self.public_key,
                &self.private_key,
                &self.signature,
            )
            .map_err(keys_error)
    }

    /// Hands the key to the session's own Kyber store, for the test sessions
    /// that open a first message without the checked store.
    #[cfg(test)]
    pub(crate) fn save_to(&self, store: &mut SessionKyberPreKeys) -> Result<(), CryptoError> {
        store
            .save(
                self.id,
                self.created,
                &self.public_key,
                &self.private_key,
                &self.signature,
            )
            .map_err(keys_error)
    }
}

impl ZeroizeOnDrop for KyberPrekeySecret {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::tests::clock_at_millis;
    use crate::device::DeviceId;
    use crate::prekeys::{
        PrivateOneTimePrekeys, PrivatePrekeys, generate_prekeys_with_registration_id,
    };
    use crate::random::AbortingRng;
    use crate::registration_id::RegistrationId;
    use crate::seed::Seed;
    use crate::test_support::assert_zeroize_on_drop;
    use crate::test_support::{kyber_record, one_time_record, signed_record};
    use pigeon_keys::curve::generate_pair;
    use pigeon_keys::kem::generate_pair as generate_kem_pair;
    use pigeon_keys::test_support::RecordView;

    /// The `ZeroizeOnDrop` marker on `OneTimePrekeySecret` is hand-written, so
    /// this binds every holder of a one-time private key, from generation to
    /// accept, to the wiped block: if one of them goes back to a libsignal
    /// `PreKeyRecord` (a plain `Vec<u8>`), this does not compile.
    #[test]
    fn one_time_private_keys_stay_in_wiped_blocks_until_accept() {
        const _: fn(OneTimePrekeySecret) -> CurvePrivateKey =
            |OneTimePrekeySecret {
                 id: _,
                 public_key: _,
                 private_key,
             }| private_key;
        const _: fn(PrivateOneTimePrekeys) -> Vec<OneTimePrekeySecret> =
            |PrivateOneTimePrekeys(secrets)| secrets;
        const _: fn(PrivatePrekeys) -> Vec<OneTimePrekeySecret> =
            |PrivatePrekeys {
                 registration_id: _,
                 device_id: _,
                 one_time,
                 signed: _,
                 kyber: _,
                 retired: _,
             }| one_time;
        assert_zeroize_on_drop::<CurvePrivateKey>();
        assert_zeroize_on_drop::<OneTimePrekeySecret>();
    }

    /// As the one-time test: the signed and Kyber private keys are in wiped
    /// blocks in the generated `PrivatePrekeys`, not in libsignal records.
    #[test]
    fn signed_and_kyber_private_keys_stay_in_wiped_blocks_until_accept() {
        const _: fn(SignedPrekeySecret) -> CurvePrivateKey =
            |SignedPrekeySecret {
                 id: _,
                 created: _,
                 public_key: _,
                 signature: _,
                 private_key,
             }| private_key;
        const _: fn(KyberPrekeySecret) -> KemSecretKey =
            |KyberPrekeySecret {
                 id: _,
                 created: _,
                 public_key: _,
                 signature: _,
                 private_key,
             }| private_key;
        const _: fn(PrivatePrekeys) -> (SignedPrekeySecret, KyberPrekeySecret) =
            |PrivatePrekeys {
                 registration_id: _,
                 device_id: _,
                 one_time: _,
                 signed,
                 kyber,
                 retired: _,
             }| (signed, kyber);
        assert_zeroize_on_drop::<CurvePrivateKey>();
        assert_zeroize_on_drop::<KemSecretKey>();
        assert_zeroize_on_drop::<SignedPrekeySecret>();
        assert_zeroize_on_drop::<KyberPrekeySecret>();
    }

    #[test]
    fn the_signed_record_built_at_accept_holds_the_generated_key_pair() {
        let (public, private) = generate_pair(&mut AbortingRng).expect("pair");
        let signature = [7_u8; 64];
        let secret = SignedPrekeySecret::new(
            SignedPrekeyId::from(5),
            PrekeyTimestamp::from_epoch_millis(42),
            public,
            generate_pair_with(&private),
            signature,
        );
        assert_eq!(secret.id(), SignedPrekeyId::from(5));
        assert_eq!(
            signed_record(&secret),
            RecordView {
                id: 5,
                created_millis: 42,
                signature: signature.to_vec(),
                public: public.serialize().to_vec(),
                private: private.expose().to_vec(),
            }
        );
    }

    /// A second block with the bytes of `private`, so the test keeps one to
    /// compare with after the holder takes the other.
    fn generate_pair_with(private: &CurvePrivateKey) -> CurvePrivateKey {
        private.duplicate()
    }

    #[test]
    fn the_kyber_record_built_at_accept_holds_the_generated_key_pair() {
        let (public, secret) = generate_kem_pair(&mut AbortingRng).expect("pair");
        let secret_bytes = *secret.expose();
        let public_bytes = *public.as_bytes();
        let created = PrekeyTimestamp::from_epoch_millis(43);
        let signature = [9_u8; 64];
        let holder =
            KyberPrekeySecret::new(KyberPrekeyId::from(6), created, public, secret, signature);
        assert_eq!(holder.id(), KyberPrekeyId::from(6));
        assert_eq!(
            kyber_record(&holder),
            RecordView {
                id: 6,
                created_millis: 43,
                signature: signature.to_vec(),
                public: public_bytes.to_vec(),
                private: secret_bytes.to_vec(),
            }
        );
    }

    #[test]
    fn the_signatures_held_privately_are_the_ones_in_the_published_bundle() {
        let (public, private) = generate_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock_at_millis(1),
        )
        .expect("prekeys");
        let parts = pigeon_keys::bundle::read(&public.bundle).expect("parts");
        assert_eq!(parts.signed.signature, private.signed.signature);
        assert_eq!(parts.kyber.signature, private.kyber.signature);
    }

    #[test]
    fn generated_one_time_prekeys_are_held_as_secrets_not_records() {
        let clock = clock_at_millis(1);
        let (public, private) = generate_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
        assert_eq!(private.one_time.len(), 1);
        let parts = pigeon_keys::bundle::read(&public.bundle).expect("parts");
        assert_eq!(
            parts.one_time.map(|part| part.id),
            Some(u32::from(private.one_time[0].id()))
        );
    }

    #[test]
    fn the_record_built_at_accept_holds_the_generated_key_pair() {
        let (public, private) = generate_pair(&mut AbortingRng).expect("pair");
        let private_bytes = *private.expose();
        let secret = OneTimePrekeySecret::new(OneTimePrekeyId::from(9), public, private);
        assert_eq!(secret.id(), OneTimePrekeyId::from(9));
        assert_eq!(
            one_time_record(&secret),
            RecordView {
                id: 9,
                created_millis: 0,
                signature: Vec::new(),
                public: public.serialize().to_vec(),
                private: private_bytes.to_vec(),
            }
        );
    }

    fn identity() -> crate::identity::IdentityPrivateKey {
        Seed::from_provisioning(b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01")
            .expect("seed")
            .identity()
            .expect("identity")
    }

    fn device() -> DeviceId {
        DeviceId::new(1).expect("valid")
    }
}
