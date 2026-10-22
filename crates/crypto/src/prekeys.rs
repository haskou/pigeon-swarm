// SPDX-License-Identifier: AGPL-3.0-only
//! Prekey bundles: what a device publishes so others can start a session with
//! it, and the private halves it keeps (spec §3.2, ADR 0001).
//!
//! [`generate_prekeys`] makes one signed prekey, one Kyber1024 prekey
//! (PQXDH) and one one-time prekey, signs the first two with the identity key
//! and returns the public bundle and the private records. Publishing many
//! one-time prekeys and rotating them is the identity-publication card.

use libsignal_protocol::{
    GenericSignedPreKey, KeyPair, KyberPreKeyId, KyberPreKeyRecord, PreKeyBundle, PreKeyId,
    PreKeyRecord, SignedPreKeyId, SignedPreKeyRecord, Timestamp, kem,
};
use rand09::rngs::OsRng;
use rand09::{Rng, TryRngCore as _};

use crate::bundle_wire;
use crate::clock::{Clock, epoch_millis};
use crate::device::DeviceId;
use crate::error::{CryptoError, internal};
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};

/// Largest registration id; Signal clients draw a 14-bit value. libsignal itself
/// accepts any `u32`, so this is a convention, not a protocol limit.
pub(crate) const MAX_REGISTRATION_ID: u32 = 0x3FFC;

/// Largest prekey id this crate generates. Ids are random, so 24 bits keep the
/// collision odds negligible for the handful of prekeys of one device.
const MAX_PREKEY_ID: u32 = 0x00FF_FFFF;

/// Generates the prekeys of one device and signs them with `identity`.
///
/// Returns the [`PublicBundle`] to publish and the [`PrivatePrekeys`] to keep.
/// The creation time stored in the signed and Kyber prekey records comes from
/// `clock`; the system clock is never read here, because libsignal's own
/// `KyberPreKeyRecord::generate` would call it (it panics on
/// `wasm32-unknown-unknown`) and `clippy.toml` forbids that call.
///
/// # Errors
///
/// [`CryptoError::ClockBeforeEpoch`] if `clock` is before 1970;
/// [`CryptoError::Internal`] if libsignal refuses to sign.
pub fn generate_prekeys(
    identity: &IdentityPrivateKey,
    device_id: DeviceId,
    clock: &dyn Clock,
) -> Result<(PublicBundle, PrivatePrekeys), CryptoError> {
    let created = Timestamp::from_epoch_millis(epoch_millis(clock)?);
    let mut rng = OsRng.unwrap_err();
    let identity_pair = identity.libsignal_pair()?;
    let signing_key = identity_pair.private_key();

    let one_time_pair = KeyPair::generate(&mut rng);
    let signed_pair = KeyPair::generate(&mut rng);
    let kyber_pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
    let signed_signature = signing_key
        .calculate_signature(&signed_pair.public_key.serialize(), &mut rng)
        .map_err(internal)?;
    let kyber_signature = signing_key
        .calculate_signature(&kyber_pair.public_key.serialize(), &mut rng)
        .map_err(internal)?;

    let one_time_id = PreKeyId::from(rng.random_range(1..=MAX_PREKEY_ID));
    let signed_id = SignedPreKeyId::from(rng.random_range(1..=MAX_PREKEY_ID));
    let kyber_id = KyberPreKeyId::from(rng.random_range(1..=MAX_PREKEY_ID));
    let registration_id = rng.random_range(1..=MAX_REGISTRATION_ID);

    let bundle = PreKeyBundle::new(
        registration_id,
        device_id.to_libsignal()?,
        Some((one_time_id, one_time_pair.public_key)),
        signed_id,
        signed_pair.public_key,
        signed_signature.to_vec(),
        kyber_id,
        kyber_pair.public_key.clone(),
        kyber_signature.to_vec(),
        *identity_pair.identity_key(),
    )
    .map_err(internal)?;
    let public = PublicBundle {
        bundle,
        identity: identity.public_key()?,
        device_id,
    };
    let private = PrivatePrekeys {
        registration_id,
        device_id,
        one_time: PreKeyRecord::new(one_time_id, &one_time_pair),
        signed: SignedPreKeyRecord::new(signed_id, created, &signed_pair, &signed_signature),
        kyber: KyberPreKeyRecord::new(kyber_id, created, &kyber_pair, &kyber_signature),
    };
    Ok((public, private))
}

/// The public part of a device's prekeys: safe to publish, and all a peer
/// needs to start a session with [`crate::session::Session::initiate`].
///
/// Carries the device's identity key in canonical form (ADR 0001 section 2.9).
#[derive(Clone)]
pub struct PublicBundle {
    pub(crate) bundle: PreKeyBundle,
    identity: IdentityPublicKey,
    device_id: DeviceId,
}

impl PublicBundle {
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

    /// The bundle in a fixed 1814-byte layout (see `bundle_wire`).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] only if libsignal cannot read its own bundle.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        bundle_wire::encode(&self.bundle)
    }

    /// Reads a bundle received from outside.
    ///
    /// The identity key must be canonical. The prekey signatures are checked
    /// when a session is started from the bundle, not here.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidBundle`] for any length, version, key or identity
    /// problem; nothing is partially accepted.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let decoded = bundle_wire::decode(bytes)?;
        Ok(Self {
            bundle: decoded.bundle,
            identity: decoded.identity,
            device_id: decoded.device_id,
        })
    }
}

/// The private halves of a bundle, kept on the device that generated it.
///
/// Holds libsignal's prekey records, whose secret bytes libsignal does not
/// wipe on drop (a residual risk next to ADR 0001 section 3; process hardening
/// is the backstop). No `Debug`, `Clone` or `Serialize`. Consumed by
/// [`crate::session::Session::accept`]; persisting them is the store card.
pub struct PrivatePrekeys {
    pub(crate) registration_id: u32,
    pub(crate) device_id: DeviceId,
    pub(crate) one_time: PreKeyRecord,
    pub(crate) signed: SignedPreKeyRecord,
    pub(crate) kyber: KyberPreKeyRecord,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::tests::clock_at_millis;
    use crate::seed::Seed;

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
        assert_eq!(bytes.len(), bundle_wire::WIRE_LEN);
        let again = PublicBundle::from_bytes(&bytes).expect("parses");
        assert_eq!(again.to_bytes().expect("bytes"), bytes);
        assert_eq!(again.identity_key(), public.identity_key());
        assert_eq!(again.device_id(), public.device_id());
    }

    #[test]
    fn truncated_padded_and_unversioned_bundles_are_refused() {
        let clock = clock_at_millis(1);
        let (public, _) = generate_prekeys(&identity(), device(), &clock).expect("ok");
        let bytes = public.to_bytes().expect("bytes");

        let mut longer = bytes.clone();
        longer.push(0);
        let mut other_version = bytes.clone();
        other_version[0] = 2;
        let mut device_zero = bytes.clone();
        device_zero[5] = 0;
        for (name, input) in [
            ("empty", Vec::new()),
            ("truncated", bytes[..bytes.len() - 1].to_vec()),
            ("trailing byte", longer),
            ("version 2", other_version),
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
