// SPDX-License-Identifier: AGPL-3.0-only
//! Prekey bundles: what a device publishes so others can start a session with
//! it, and the private halves it keeps (spec §3.2, ADR 0001).
//!
//! [`generate_static_prekeys`] makes the static part of a bundle: one signed
//! prekey and one Kyber1024 prekey (PQXDH), both signed with the identity
//! key; the device publishes it as a `DeviceBundle` signed by its device key
//! (ADR 0014 section 2.6, `crate::device_bundle`). The one-time prekeys are
//! made in batches by `crate::prekey_batch::generate_one_time_prekeys` and
//! added to the private halves with [`PrivatePrekeys::add_one_time_prekeys`].
//! [`generate_prekeys`] is the skeleton's form: the static part and one
//! one-time prekey in one bundle.
//!
//! A [`PublicBundle`] may carry no one-time prekey: libsignal accepts that
//! (`process_prekey_bundle` at `b2a5c30`), and a node serves one without when
//! the pool is empty or the requester is over its limit (ADR 0014 sections
//! 2.6, 2.7).

use libsignal_protocol::{
    GenericSignedPreKey, IdentityKey, KeyPair, KyberPreKeyId, KyberPreKeyRecord, PreKeyBundle,
    PreKeyId, PreKeyRecord, PublicKey, SignedPreKeyId, SignedPreKeyRecord, Timestamp, kem,
};
use rand09::Rng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::bundle_wire;
use crate::clock::{Clock, epoch_millis};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::{CryptoError, internal};
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::random::AbortingRng;
use crate::secret::Secret;

/// Largest registration id; Signal clients draw a 14-bit value. libsignal itself
/// accepts any `u32`, so this is a convention, not a protocol limit.
pub(crate) const MAX_REGISTRATION_ID: u32 = 0x3FFC;

/// Largest prekey id this crate generates. Ids are random (ADR 0014 section
/// 2.6 rule 4), so 24 bits keep the collision odds negligible for the
/// prekeys of one device.
pub(crate) const MAX_PREKEY_ID: u32 = 0x00FF_FFFF;

/// Generates the static prekeys of one device (a signed prekey and a Kyber
/// prekey, both signed with `identity`) and no one-time prekey.
///
/// Returns the [`PublicBundle`] to publish (as a `DeviceBundle`, ADR 0014
/// section 2.6) and the [`PrivatePrekeys`] to keep. The creation time stored
/// in the signed and Kyber prekey records comes from `clock`; the system clock
/// is never read here, because libsignal's own `KyberPreKeyRecord::generate`
/// would call it (it panics on `wasm32-unknown-unknown`) and `clippy.toml`
/// forbids that call.
///
/// # Errors
///
/// [`CryptoError::ClockBeforeEpoch`] if `clock` is before 1970;
/// [`CryptoError::Internal`] if libsignal refuses to sign.
pub fn generate_static_prekeys(
    identity: &IdentityPrivateKey,
    device_id: DeviceId,
    clock: &dyn Clock,
) -> Result<(PublicBundle, PrivatePrekeys), CryptoError> {
    generate(identity, device_id, clock, false)
}

/// Generates the prekeys of one device with one one-time prekey, the form the
/// skeleton's contact card carries (`pigeon-core`), and signs the signed and
/// Kyber prekeys with `identity`. Otherwise as [`generate_static_prekeys`].
///
/// # Errors
///
/// As [`generate_static_prekeys`].
pub fn generate_prekeys(
    identity: &IdentityPrivateKey,
    device_id: DeviceId,
    clock: &dyn Clock,
) -> Result<(PublicBundle, PrivatePrekeys), CryptoError> {
    generate(identity, device_id, clock, true)
}

/// The two generators' shared steps.
fn generate(
    identity: &IdentityPrivateKey,
    device_id: DeviceId,
    clock: &dyn Clock,
    with_one_time: bool,
) -> Result<(PublicBundle, PrivatePrekeys), CryptoError> {
    let created = Timestamp::from_epoch_millis(epoch_millis(clock)?);
    let mut rng = AbortingRng;
    let identity_pair = identity.libsignal_pair()?;
    let signing_key = identity_pair.private_key();

    let signed_pair = KeyPair::generate(&mut rng);
    let kyber_pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
    let signed_signature = signing_key
        .calculate_signature(&signed_pair.public_key.serialize(), &mut rng)
        .map_err(internal)?;
    let kyber_signature = signing_key
        .calculate_signature(&kyber_pair.public_key.serialize(), &mut rng)
        .map_err(internal)?;

    let one_time = with_one_time.then(|| {
        let id = PreKeyId::from(rng.random_range(1..=MAX_PREKEY_ID));
        (id, KeyPair::generate(&mut rng))
    });
    let signed_id = SignedPreKeyId::from(rng.random_range(1..=MAX_PREKEY_ID));
    let kyber_id = KyberPreKeyId::from(rng.random_range(1..=MAX_PREKEY_ID));
    let registration_id = rng.random_range(1..=MAX_REGISTRATION_ID);

    let bundle = PreKeyBundle::new(
        registration_id,
        device_id.to_libsignal()?,
        one_time.as_ref().map(|(id, pair)| (*id, pair.public_key)),
        signed_id,
        signed_pair.public_key,
        signed_signature.to_vec(),
        kyber_id,
        kyber_pair.public_key.clone(),
        kyber_signature.to_vec(),
        *identity_pair.identity_key(),
    )
    .map_err(internal)?;
    let public = PublicBundle::new(bundle, identity.public_key()?, device_id, None);
    let private = PrivatePrekeys {
        registration_id,
        device_id,
        one_time: one_time
            .iter()
            .map(|(id, pair)| OneTimePrekeySecret::new(*id, pair))
            .collect::<Result<_, _>>()?,
        signed: SignedPreKeyRecord::new(signed_id, created, &signed_pair, &signed_signature),
        kyber: KyberPreKeyRecord::new(kyber_id, created, &kyber_pair, &kyber_signature),
    };
    Ok((public, private))
}

/// The public part of a device's prekeys: safe to publish, and all a peer
/// needs to start a session with [`crate::session::Session::initiate`].
///
/// Carries the device's identity key in canonical form (ADR 0001 section 2.9),
/// at most one one-time prekey, and, when it was assembled from a verified
/// `DeviceBundle` (`crate::device_bundle`), the device key that signed it.
#[derive(Clone)]
pub struct PublicBundle {
    pub(crate) bundle: PreKeyBundle,
    identity: IdentityPublicKey,
    device_id: DeviceId,
    device_key: Option<DeviceAuthPublicKey>,
}

impl PublicBundle {
    /// A bundle from its parts; the identity key is the one inside `bundle`.
    pub(crate) const fn new(
        bundle: PreKeyBundle,
        identity: IdentityPublicKey,
        device_id: DeviceId,
        device_key: Option<DeviceAuthPublicKey>,
    ) -> Self {
        Self {
            bundle,
            identity,
            device_id,
            device_key,
        }
    }

    /// The identity public key that signed this bundle.
    #[must_use]
    pub fn identity_key(&self) -> &IdentityPublicKey {
        &self.identity
    }

    /// The device this bundle belongs to.
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The device authentication key whose `DeviceBundle` signature this
    /// bundle was verified under, or `None` for a bundle that did not come
    /// through `VerifiedDeviceBundle` (generated here, or read with
    /// [`PublicBundle::from_bytes`]). Informational: a device-bound session
    /// is started from the `VerifiedDeviceBundle` itself, not from this
    /// bundle, so a `None` here can never reach it.
    #[must_use]
    pub const fn device_key(&self) -> Option<&DeviceAuthPublicKey> {
        self.device_key.as_ref()
    }

    /// Whether the bundle carries a one-time prekey.
    #[must_use]
    pub fn has_one_time_prekey(&self) -> bool {
        matches!(self.bundle.pre_key_id(), Ok(Some(_)))
    }

    /// The same static part with `one_time` as its one-time prekey (or none).
    pub(crate) fn with_one_time_prekey(
        &self,
        one_time: Option<(u32, PublicKey)>,
    ) -> Result<Self, CryptoError> {
        let bundle = &self.bundle;
        let rebuilt = PreKeyBundle::new(
            bundle.registration_id().map_err(internal)?,
            bundle.device_id().map_err(internal)?,
            one_time.map(|(id, key)| (PreKeyId::from(id), key)),
            bundle.signed_pre_key_id().map_err(internal)?,
            bundle.signed_pre_key_public().map_err(internal)?,
            bundle
                .signed_pre_key_signature()
                .map_err(internal)?
                .to_vec(),
            bundle.kyber_pre_key_id().map_err(internal)?,
            bundle.kyber_pre_key_public().map_err(internal)?.clone(),
            bundle.kyber_pre_key_signature().map_err(internal)?.to_vec(),
            IdentityKey::new(self.identity.to_libsignal().map_err(internal)?),
        )
        .map_err(internal)?;
        Ok(Self::new(
            rebuilt,
            self.identity,
            self.device_id,
            self.device_key,
        ))
    }

    /// The bundle in the fixed layout of `bundle_wire`: 1815 bytes with a
    /// one-time prekey, 1778 without.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] only if libsignal cannot read its own bundle.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        bundle_wire::encode(&self.bundle)
    }

    /// Reads a bundle received from outside, with or without a one-time
    /// prekey.
    ///
    /// Every key must be canonical. The prekey signatures are checked when a
    /// session is started from the bundle, not here.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidBundle`] for any length, version, key or identity
    /// problem; nothing is partially accepted.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let decoded = bundle_wire::decode(bytes)?;
        Ok(Self::new(
            decoded.bundle,
            decoded.identity,
            decoded.device_id,
            None,
        ))
    }
}

/// The private halves of a bundle, kept on the device that generated it: the
/// signed and Kyber prekeys and any number of one-time prekeys.
///
/// The one-time private keys stay in [`OneTimePrekeySecret`] (a wiped heap
/// block) until [`crate::session::Session::accept`] hands them to libsignal.
/// The signed and Kyber prekeys are libsignal records, whose secret bytes
/// libsignal does not wipe on drop, and so are the copies libsignal makes when
/// a session is accepted (residual risks in ADR 0001 section 3; process
/// hardening is the backstop). No `Debug`, `Clone` or `Serialize`. Consumed by
/// [`crate::session::Session::accept`]; persisting them is the store card.
pub struct PrivatePrekeys {
    pub(crate) registration_id: u32,
    pub(crate) device_id: DeviceId,
    pub(crate) one_time: Vec<OneTimePrekeySecret>,
    pub(crate) signed: SignedPreKeyRecord,
    pub(crate) kyber: KyberPreKeyRecord,
}

impl PrivatePrekeys {
    /// Adds the private halves of one-time prekeys made by
    /// `crate::prekey_batch::generate_one_time_prekeys`, so a first message
    /// that names one of them can be accepted.
    pub fn add_one_time_prekeys(&mut self, one_time: PrivateOneTimePrekeys) {
        self.one_time.extend(one_time.0);
    }
}

/// The private halves of a batch of one-time prekeys
/// (`crate::prekey_batch::generate_one_time_prekeys`). Each private key is held
/// in a wiped heap block ([`OneTimePrekeySecret`]) until it is added to a
/// [`PrivatePrekeys`] and accepted; no `Debug`, `Clone` or `Serialize`.
pub struct PrivateOneTimePrekeys(pub(crate) Vec<OneTimePrekeySecret>);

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
        let serialized = Zeroizing::new(pair.private_key.serialize());
        let mut private_key = Secret::<[u8; ONE_TIME_PRIVATE_KEY_LEN]>::zeroed();
        let bytes: &[u8; ONE_TIME_PRIVATE_KEY_LEN] =
            serialized.as_slice().try_into().map_err(internal)?;
        *private_key.fill_in_place() = *bytes;
        Ok(Self {
            id,
            public_key: pair.public_key,
            private_key,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::tests::clock_at_millis;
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

    #[test]
    fn generated_one_time_prekeys_are_held_as_secrets_not_records() {
        let clock = clock_at_millis(1);
        let (public, private) = generate_prekeys(&identity(), device(), &clock).expect("ok");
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

    fn identity() -> IdentityPrivateKey {
        Seed::from_provisioning(b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01")
            .expect("seed")
            .identity()
            .expect("identity")
    }

    fn device() -> DeviceId {
        DeviceId::new(1).expect("valid")
    }

    #[test]
    fn signed_and_kyber_prekey_timestamps_come_from_the_injected_clock() {
        let clock = clock_at_millis(1_700_000_000_123);
        let (_, private) = generate_prekeys(&identity(), device(), &clock).expect("bundle");
        let expected = Timestamp::from_epoch_millis(1_700_000_000_123);
        assert_eq!(private.signed.timestamp().expect("timestamp"), expected);
        assert_eq!(private.kyber.timestamp().expect("timestamp"), expected);
    }

    #[test]
    fn a_clock_before_the_epoch_stops_generation() {
        let clock = crate::clock::tests::FixedClock(
            std::time::UNIX_EPOCH - std::time::Duration::from_secs(1),
        );
        assert_eq!(
            generate_prekeys(&identity(), device(), &clock).err(),
            Some(CryptoError::ClockBeforeEpoch)
        );
    }

    #[test]
    fn the_public_bundle_carries_the_identity_that_signed_it() {
        let clock = clock_at_millis(1);
        let identity = identity();
        let (public, private) = generate_prekeys(&identity, device(), &clock).expect("ok");
        assert_eq!(
            public.identity_key(),
            &identity.public_key().expect("public")
        );
        assert_eq!(public.device_id(), device());
        assert_eq!(private.device_id, device());
    }

    #[test]
    fn the_signed_and_kyber_prekeys_verify_under_the_identity_key() {
        let clock = clock_at_millis(1);
        let identity = identity();
        let (public, _) = generate_prekeys(&identity, device(), &clock).expect("ok");
        let identity_key = public.identity_key().to_libsignal().expect("key");
        let bundle = &public.bundle;
        let signed = bundle
            .signed_pre_key_public()
            .expect("signed key")
            .serialize();
        let kyber = bundle
            .kyber_pre_key_public()
            .expect("kyber key")
            .serialize();
        assert!(identity_key.verify_signature(
            &signed,
            bundle.signed_pre_key_signature().expect("signature")
        ));
        assert!(
            identity_key
                .verify_signature(&kyber, bundle.kyber_pre_key_signature().expect("signature"))
        );
    }

    #[test]
    fn two_generations_use_different_keys() {
        let clock = clock_at_millis(1);
        let identity = identity();
        let (first, _) = generate_prekeys(&identity, device(), &clock).expect("ok");
        let (second, _) = generate_prekeys(&identity, device(), &clock).expect("ok");
        assert_ne!(
            first.to_bytes().expect("bytes"),
            second.to_bytes().expect("bytes")
        );
    }

    #[test]
    fn the_kyber_public_key_has_the_length_the_wire_format_assumes() {
        let clock = clock_at_millis(1);
        let (public, _) = generate_prekeys(&identity(), device(), &clock).expect("ok");
        let kyber = public.bundle.kyber_pre_key_public().expect("kyber key");
        assert_eq!(kyber.serialize().len(), bundle_wire::KYBER_PUBLIC_KEY_LEN);
    }

    #[test]
    fn a_bundle_survives_the_byte_round_trip() {
        let clock = clock_at_millis(1);
        let (public, _) = generate_prekeys(&identity(), device(), &clock).expect("ok");
        let bytes = public.to_bytes().expect("bytes");
        assert_eq!(bytes.len(), bundle_wire::WIRE_LEN_WITH_ONE_TIME);
        let again = PublicBundle::from_bytes(&bytes).expect("parses");
        assert_eq!(again.to_bytes().expect("bytes"), bytes);
        assert_eq!(again.identity_key(), public.identity_key());
        assert_eq!(again.device_id(), public.device_id());
        assert!(again.has_one_time_prekey());
        assert_eq!(again.device_key(), None);
    }

    #[test]
    fn a_static_bundle_has_no_one_time_prekey_and_survives_the_byte_round_trip() {
        let clock = clock_at_millis(1);
        let (public, private) = generate_static_prekeys(&identity(), device(), &clock).expect("ok");
        assert!(!public.has_one_time_prekey());
        assert!(private.one_time.is_empty());
        let bytes = public.to_bytes().expect("bytes");
        assert_eq!(bytes.len(), bundle_wire::WIRE_LEN_WITHOUT_ONE_TIME);
        let again = PublicBundle::from_bytes(&bytes).expect("parses");
        assert!(!again.has_one_time_prekey());
        assert_eq!(again.to_bytes().expect("bytes"), bytes);
    }

    #[test]
    fn a_presence_byte_that_does_not_match_the_length_is_refused() {
        let clock = clock_at_millis(1);
        let (with, _) = generate_prekeys(&identity(), device(), &clock).expect("ok");
        let (without, _) = generate_static_prekeys(&identity(), device(), &clock).expect("ok");
        let presence = 1 + 4 + 1;
        let mut with_bytes = with.to_bytes().expect("bytes");
        let mut without_bytes = without.to_bytes().expect("bytes");
        assert_eq!((with_bytes[presence], without_bytes[presence]), (1, 0));
        with_bytes[presence] = 0;
        without_bytes[presence] = 1;
        let mut unknown = with.to_bytes().expect("bytes");
        unknown[presence] = 2;
        for (name, input) in [
            ("absent, long", with_bytes),
            ("present, short", without_bytes),
            ("presence 2", unknown),
        ] {
            assert_eq!(
                PublicBundle::from_bytes(&input).err(),
                Some(CryptoError::InvalidBundle),
                "{name}"
            );
        }
    }

    #[test]
    fn a_bundle_with_a_non_canonical_one_time_or_signed_prekey_is_refused() {
        let clock = clock_at_millis(1);
        let (public, _) = generate_prekeys(&identity(), device(), &clock).expect("ok");
        let bytes = public.to_bytes().expect("bytes");
        // version reg dev presence | otk id | otk key (33) | signed id | signed key (33)
        let one_time_last = 1 + 4 + 1 + 1 + 4 + 32;
        let signed_last = one_time_last + 1 + 4 + 32;
        for (name, at) in [("one-time", one_time_last), ("signed", signed_last)] {
            let mut changed = bytes.clone();
            changed[at] |= 0x80; // bit 255 of the u coordinate
            assert_eq!(
                PublicBundle::from_bytes(&changed).err(),
                Some(CryptoError::InvalidBundle),
                "{name}"
            );
        }
    }

    #[test]
    fn a_one_time_prekey_can_be_put_in_and_taken_out_of_a_bundle() {
        let clock = clock_at_millis(1);
        let (public, _) = generate_static_prekeys(&identity(), device(), &clock).expect("ok");
        let key = KeyPair::generate(&mut AbortingRng).public_key;
        let with = public
            .with_one_time_prekey(Some((7, key)))
            .expect("rebuilt");
        assert!(with.has_one_time_prekey());
        assert_eq!(
            with.bundle.pre_key_id().expect("id"),
            Some(PreKeyId::from(7))
        );
        let without = with.with_one_time_prekey(None).expect("rebuilt");
        assert_eq!(
            without.to_bytes().expect("bytes"),
            public.to_bytes().expect("bytes")
        );
    }

    #[test]
    fn truncated_padded_and_unversioned_bundles_are_refused() {
        let clock = clock_at_millis(1);
        let (public, _) = generate_prekeys(&identity(), device(), &clock).expect("ok");
        let bytes = public.to_bytes().expect("bytes");

        let mut longer = bytes.clone();
        longer.push(0);
        let mut other_version = bytes.clone();
        other_version[0] = 1;
        let mut device_zero = bytes.clone();
        device_zero[5] = 0;
        for (name, input) in [
            ("empty", Vec::new()),
            ("truncated", bytes[..bytes.len() - 1].to_vec()),
            ("trailing byte", longer),
            ("version 1", other_version),
            ("device id 0", device_zero),
        ] {
            assert_eq!(
                PublicBundle::from_bytes(&input).err(),
                Some(CryptoError::InvalidBundle),
                "{name}"
            );
        }
    }

    #[test]
    fn a_bundle_with_a_non_canonical_identity_key_is_refused() {
        let clock = clock_at_millis(1);
        let (public, _) = generate_prekeys(&identity(), device(), &clock).expect("ok");
        let mut bytes = public.to_bytes().expect("bytes");
        let last = bytes.len() - 1;
        bytes[last] |= 0x80; // bit 255 of the identity key's u coordinate
        assert_eq!(
            PublicBundle::from_bytes(&bytes).err(),
            Some(CryptoError::InvalidBundle)
        );
    }
}
