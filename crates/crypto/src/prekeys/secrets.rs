// SPDX-License-Identifier: AGPL-3.0-only
//! The private prekey keys while they wait for `Session::accept`: one-time,
//! signed and Kyber, each in a wiped heap block (ADR 0001 section 3 `[A15]`).
//!
//! libsignal's prekey records keep the private key in a plain `Vec<u8>`, so
//! the records are built from these types at accept only.

use libsignal_protocol::{
    GenericSignedPreKey, KeyPair, KyberPreKeyId, KyberPreKeyRecord, PreKeyId, PreKeyRecord,
    PublicKey, SignedPreKeyId, SignedPreKeyRecord, Timestamp, kem,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, internal};
use crate::secret::Secret;

pub(super) mod codec;

/// One one-time prekey's private key and id, wiped on drop.
///
/// libsignal's `PreKeyRecord` keeps the private key in a plain `Vec<u8>` that
/// is not wiped on drop and is `Clone` and `Debug`, and its `KeyPair` and
/// `PrivateKey` are `Copy`. So this crate builds the record only at the moment
/// of [`crate::session::Session::accept`] (`to_record`); until then the
/// secret exists only here. What libsignal holds from that point on is a
/// residual risk (ADR 0001 section 3).
pub(crate) struct OneTimePrekeySecret {
    id: PreKeyId,
    /// Not secret; kept so the record can be rebuilt without a derivation.
    public_key: PublicKey,
    private_key: Secret<[u8; ONE_TIME_PRIVATE_KEY_LEN]>,
}

/// Length of a serialized Curve25519 private key.
const ONE_TIME_PRIVATE_KEY_LEN: usize = 32;

impl OneTimePrekeySecret {
    /// Moves the private key of `pair` into a wiped block under `id`.
    ///
    /// The `KeyPair` the caller holds is `Copy` and stays outside our control.
    pub(crate) fn new(id: PreKeyId, pair: &KeyPair) -> Result<Self, CryptoError> {
        Ok(Self {
            id,
            public_key: pair.public_key,
            private_key: wiped_copy(&Zeroizing::new(pair.private_key.serialize()))?,
        })
    }

    /// The prekey id.
    pub(crate) const fn id(&self) -> PreKeyId {
        self.id
    }

    /// The public half, which is not secret.
    #[cfg(test)]
    pub(crate) const fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// The libsignal record to hand to the session's prekey store.
    ///
    /// Called at accept only: the record is a plain, unwiped copy.
    pub(crate) fn to_record(&self) -> Result<PreKeyRecord, CryptoError> {
        let pair = KeyPair::from_public_and_private(
            &self.public_key.serialize(),
            self.private_key.expose(),
        )
        .map_err(internal)?;
        Ok(PreKeyRecord::new(self.id, &pair))
    }
}

impl ZeroizeOnDrop for OneTimePrekeySecret {}

/// Copies `bytes` into a new wiped heap block of exactly `N` bytes.
///
/// The caller's `bytes` are a libsignal serialization of a private key; it
/// wraps them in `Zeroizing` so the copy it made is wiped too.
fn wiped_copy<const N: usize>(bytes: &[u8]) -> Result<Secret<[u8; N]>, CryptoError> {
    let exact: &[u8; N] = bytes.try_into().map_err(internal)?;
    let mut block = Secret::<[u8; N]>::zeroed();
    *block.fill_in_place() = *exact;
    Ok(block)
}

/// The signed prekey's private key, creation time and signature, wiped on
/// drop.
///
/// As [`OneTimePrekeySecret`]: libsignal's `SignedPreKeyRecord` keeps the
/// private key in a plain `Vec<u8>`, so the record is built only at accept
/// (`to_record`).
pub(crate) struct SignedPrekeySecret {
    id: SignedPreKeyId,
    created: Timestamp,
    /// Not secret; kept so the record can be rebuilt without a derivation.
    public_key: PublicKey,
    /// Not secret: the identity key's signature over `public_key`.
    signature: [u8; SIGNATURE_LEN],
    private_key: Secret<[u8; SIGNED_PRIVATE_KEY_LEN]>,
}

/// Length of a serialized Curve25519 private key.
const SIGNED_PRIVATE_KEY_LEN: usize = 32;

/// Length of the `XEdDSA` signature of the identity key over a prekey's public
/// key: libsignal's `calculate_signature` returns exactly this many bytes.
const SIGNATURE_LEN: usize = 64;

/// The prekey signature `bytes` as the fixed-size array the holders keep, so a
/// signature of another length cannot be stored (PS-425).
pub(crate) fn fixed_signature(bytes: &[u8]) -> Result<[u8; SIGNATURE_LEN], CryptoError> {
    bytes.try_into().map_err(internal)
}

impl SignedPrekeySecret {
    /// Moves the private key of `pair` into a wiped block under `id`.
    pub(crate) fn new(
        id: SignedPreKeyId,
        created: Timestamp,
        pair: &KeyPair,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            id,
            created,
            public_key: pair.public_key,
            signature: *signature,
            private_key: wiped_copy(&Zeroizing::new(pair.private_key.serialize()))?,
        })
    }

    /// The prekey id.
    pub(crate) const fn id(&self) -> SignedPreKeyId {
        self.id
    }

    /// The libsignal record to hand to the session's signed prekey store.
    ///
    /// Called at accept only: the record is a plain, unwiped copy.
    pub(crate) fn to_record(&self) -> Result<SignedPreKeyRecord, CryptoError> {
        let pair = KeyPair::from_public_and_private(
            &self.public_key.serialize(),
            self.private_key.expose(),
        )
        .map_err(internal)?;
        Ok(SignedPreKeyRecord::new(
            self.id,
            self.created,
            &pair,
            &self.signature,
        ))
    }
}

impl ZeroizeOnDrop for SignedPrekeySecret {}

/// The Kyber prekey's private key, creation time and signature, wiped on
/// drop.
///
/// As [`OneTimePrekeySecret`]: libsignal's `KyberPreKeyRecord` keeps the
/// secret key in a plain `Vec<u8>`, so the record is built only at accept.
pub(crate) struct KyberPrekeySecret {
    id: KyberPreKeyId,
    created: Timestamp,
    /// Not secret; kept so the record can be rebuilt without a derivation.
    public_key: kem::PublicKey,
    /// Not secret: the identity key's signature over `public_key`.
    signature: [u8; SIGNATURE_LEN],
    private_key: Secret<[u8; KYBER_SERIALIZED_SECRET_KEY_LEN]>,
}

/// Length of a serialized Kyber1024 secret key in libsignal (`kem::Key`): one
/// key-type byte and the 3168-byte ML-KEM-1024 decapsulation key (FIPS 203
/// table 3). A test checks it against a freshly generated key.
const KYBER_SERIALIZED_SECRET_KEY_LEN: usize = 1 + 3168;

impl KyberPrekeySecret {
    /// Moves the secret key of `pair` into a wiped block under `id`.
    pub(crate) fn new(
        id: KyberPreKeyId,
        created: Timestamp,
        pair: &kem::KeyPair,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<Self, CryptoError> {
        let serialized = Zeroizing::new(pair.secret_key.serialize());
        Ok(Self {
            id,
            created,
            public_key: pair.public_key.clone(),
            signature: *signature,
            private_key: wiped_copy(&serialized)?,
        })
    }

    /// The prekey id.
    pub(crate) const fn id(&self) -> KyberPreKeyId {
        self.id
    }

    /// The libsignal record to hand to the session's Kyber prekey store.
    ///
    /// Called at accept only: the record is a plain, unwiped copy.
    pub(crate) fn to_record(&self) -> Result<KyberPreKeyRecord, CryptoError> {
        let pair = kem::KeyPair::from_public_and_private(
            &self.public_key.serialize(),
            self.private_key.expose(),
        )
        .map_err(internal)?;
        Ok(KyberPreKeyRecord::new(
            self.id,
            self.created,
            &pair,
            &self.signature,
        ))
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

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    /// The `ZeroizeOnDrop` marker on `OneTimePrekeySecret` is hand-written, so
    /// this binds every holder of a one-time private key, from generation to
    /// accept, to the wiped block: if one of them goes back to a libsignal
    /// `PreKeyRecord` (a plain `Vec<u8>`), this does not compile.
    #[test]
    fn one_time_private_keys_stay_in_wiped_blocks_until_accept() {
        const _: fn(OneTimePrekeySecret) -> Secret<[u8; ONE_TIME_PRIVATE_KEY_LEN]> =
            |secret| secret.private_key;
        const _: fn(PrivateOneTimePrekeys) -> Vec<OneTimePrekeySecret> = |batch| batch.0;
        const _: fn(PrivatePrekeys) -> Vec<OneTimePrekeySecret> = |prekeys| prekeys.one_time;
        assert_zeroize_on_drop::<Secret<[u8; ONE_TIME_PRIVATE_KEY_LEN]>>();
        assert_zeroize_on_drop::<OneTimePrekeySecret>();
    }

    /// As the one-time test: the signed and Kyber private keys are in wiped
    /// blocks in the generated `PrivatePrekeys`, not in libsignal records.
    #[test]
    fn signed_and_kyber_private_keys_stay_in_wiped_blocks_until_accept() {
        const _: fn(SignedPrekeySecret) -> Secret<[u8; SIGNED_PRIVATE_KEY_LEN]> =
            |secret| secret.private_key;
        const _: fn(KyberPrekeySecret) -> Secret<[u8; KYBER_SERIALIZED_SECRET_KEY_LEN]> =
            |secret| secret.private_key;
        const _: fn(PrivatePrekeys) -> SignedPrekeySecret = |prekeys| prekeys.signed;
        const _: fn(PrivatePrekeys) -> KyberPrekeySecret = |prekeys| prekeys.kyber;
        assert_zeroize_on_drop::<Secret<[u8; SIGNED_PRIVATE_KEY_LEN]>>();
        assert_zeroize_on_drop::<Secret<[u8; KYBER_SERIALIZED_SECRET_KEY_LEN]>>();
        assert_zeroize_on_drop::<SignedPrekeySecret>();
        assert_zeroize_on_drop::<KyberPrekeySecret>();
    }

    #[test]
    fn the_kyber_secret_key_length_matches_libsignal() {
        let pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut AbortingRng);
        assert_eq!(
            pair.secret_key.serialize().len(),
            KYBER_SERIALIZED_SECRET_KEY_LEN
        );
    }

    #[test]
    fn the_signed_record_built_at_accept_holds_the_generated_key_pair() {
        let pair = KeyPair::generate(&mut AbortingRng);
        let created = Timestamp::from_epoch_millis(42);
        let signature = [7_u8; 64];
        let secret = SignedPrekeySecret::new(SignedPreKeyId::from(5), created, &pair, &signature)
            .expect("secret");
        assert_eq!(secret.id(), SignedPreKeyId::from(5));
        let record = secret.to_record().expect("record");
        assert_eq!(record.id().expect("id"), SignedPreKeyId::from(5));
        assert_eq!(record.timestamp().expect("timestamp"), created);
        assert_eq!(record.signature().expect("signature"), signature);
        assert_eq!(record.public_key().expect("public"), pair.public_key);
        assert_eq!(
            record.private_key().expect("private").serialize(),
            pair.private_key.serialize()
        );
    }

    #[test]
    fn the_kyber_record_built_at_accept_holds_the_generated_key_pair() {
        let pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut AbortingRng);
        let created = Timestamp::from_epoch_millis(43);
        let signature = [9_u8; 64];
        let secret = KyberPrekeySecret::new(KyberPreKeyId::from(6), created, &pair, &signature)
            .expect("secret");
        assert_eq!(secret.id(), KyberPreKeyId::from(6));
        let record = secret.to_record().expect("record");
        assert_eq!(record.id().expect("id"), KyberPreKeyId::from(6));
        assert_eq!(record.timestamp().expect("timestamp"), created);
        assert_eq!(record.signature().expect("signature"), signature);
        assert_eq!(record.public_key().expect("public"), pair.public_key);
        assert_eq!(
            record.secret_key().expect("secret").serialize(),
            pair.secret_key.serialize()
        );
    }

    #[test]
    fn a_signature_of_another_length_than_sixty_four_is_refused() {
        assert!(fixed_signature(&[1_u8; 63]).is_err());
        assert!(fixed_signature(&[1_u8; 65]).is_err());
        assert!(fixed_signature(&[]).is_err());
        assert_eq!(fixed_signature(&[1_u8; 64]).expect("exact"), [1_u8; 64]);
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
        assert_eq!(
            public.bundle.signed_pre_key_signature().expect("signed"),
            private.signed.signature
        );
        assert_eq!(
            public.bundle.kyber_pre_key_signature().expect("kyber"),
            private.kyber.signature
        );
    }

    #[test]
    fn a_wiped_copy_of_the_wrong_length_is_refused() {
        assert!(wiped_copy::<4>(&[0_u8; 3]).is_err());
        assert!(wiped_copy::<4>(&[0_u8; 5]).is_err());
        assert_eq!(
            wiped_copy::<4>(&[1, 2, 3, 4]).expect("exact").expose(),
            &[1, 2, 3, 4]
        );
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
        assert_eq!(
            public.bundle.pre_key_id().expect("id"),
            Some(private.one_time[0].id())
        );
    }

    #[test]
    fn the_record_built_at_accept_holds_the_generated_key_pair() {
        let pair = KeyPair::generate(&mut AbortingRng);
        let secret = OneTimePrekeySecret::new(PreKeyId::from(9), &pair).expect("secret");
        assert_eq!(secret.id(), PreKeyId::from(9));
        let record = secret.to_record().expect("record");
        assert_eq!(record.id().expect("id"), PreKeyId::from(9));
        let rebuilt = record.key_pair().expect("key pair");
        assert_eq!(rebuilt.public_key, pair.public_key);
        assert_eq!(
            rebuilt.private_key.serialize(),
            pair.private_key.serialize()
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
