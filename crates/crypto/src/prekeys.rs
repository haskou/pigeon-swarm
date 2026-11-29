// SPDX-License-Identifier: AGPL-3.0-only
//! Prekey bundles: what a device publishes so others can start a session with
//! it, and the private halves it keeps (spec §3.2, ADR 0001).
//!
//! [`generate_static_prekeys_with_registration_id`] makes the static part of a bundle: one signed
//! prekey and one Kyber prekey (ML-KEM-1024, PQXDH), both signed with the identity
//! key; the device publishes it as a `DeviceBundle` signed by its device key
//! (ADR 0014 section 2.6, `crate::device_bundle`). The one-time prekeys are
//! made in batches by `crate::prekey_batch::generate_one_time_prekeys` and
//! added to the private halves with [`PrivatePrekeys::add_one_time_prekeys`].
//! [`generate_prekeys_with_registration_id`] makes the static part and one
//! one-time prekey in one bundle. [`PrivatePrekeys::rotate_static_prekeys`]
//! replaces the static part and keeps the old pair as the retired pair for
//! [`RETIRED_STATIC_PREKEY_GRACE`] (ADR 0014 section 2.6.1).
//!
//! **The registration id is the device's, drawn once** (spec §3.2,
//! [`RegistrationId`]): the generators take it, so every bundle a device makes
//! carries the same value. There is no generator that draws a fresh one per
//! call.
//!
//! A [`PublicBundle`] may carry no one-time prekey: libsignal accepts that
//! (`process_prekey_bundle` at `b2a5c30`), and a node serves one without when
//! the pool is empty or the requester is over its limit (ADR 0014 sections
//! 2.6, 2.7).

use std::time::Duration;

use libsignal_protocol::{KyberPreKeyId, PreKeyBundle, PreKeyId, SignedPreKeyId, Timestamp};
use pigeon_proto::directory::OneTimePrekey;
use rand09::Rng;

use crate::bundle_wire;
use crate::clock::{Clock, epoch_millis};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::CryptoError;
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::keys::bundle::{self as bundle_keys, BundleParts, OneTimePart};
use crate::keys::{generate_kem_pair, generate_pair};
use crate::random::AbortingRng;
use crate::registration_id::RegistrationId;

mod plaintext;
pub mod retired;
mod secrets;

pub(crate) use plaintext::{FIXED_PLAINTEXT_LEN, MAX_PLAINTEXT_LEN, NotEncodable, plaintext_shape};
use retired::RetiredPrekeys;
pub(crate) use secrets::{KyberPrekeySecret, OneTimePrekeySecret, SignedPrekeySecret};

/// Largest prekey id: `0xFF_FFFF`, the 24-bit range of ADR 0014 section 2.6
/// rule 4. The valid ids are `1..=MAX_PREKEY_ID`. Ids are random, so 24 bits
/// keep the collision odds negligible for the prekeys of one device. The device
/// draws from this range, [`sign_prekey_batch`](crate::prekey_batch::sign_prekey_batch)
/// and [`SignedPrekeyBatch::check_key_forms`](crate::prekey_batch::SignedPrekeyBatch::check_key_forms)
/// refuse a one-time prekey id outside it, and the node uses this same value
/// as its second guard.
pub const MAX_PREKEY_ID: u32 = 0x00FF_FFFF;

/// Most one-time prekeys one device holds the private halves of: 100, the
/// per-device cap of spec section 4.5 and ADR 0014 section 2.8
/// (`max_one_time_prekeys_per_device`, default and maximum 100), the same value
/// as one published batch. [`PrivatePrekeys::add_one_time_prekeys`] and
/// [`PrivatePrekeys::seal`] refuse more.
pub const MAX_HELD_ONE_TIME_PREKEYS: usize =
    pigeon_proto::directory::limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;

/// How long the retired signed and Kyber prekey pair keeps opening first
/// messages after its stamp: 30 days of 24 hours (2 592 000 s), ADR 0014
/// section 2.6.1.
/// It is libsignal's `MAX_UNACKNOWLEDGED_SESSION_AGE` (spec section 3.11.4), so
/// a sender of the old bundle has fetched the new one by the time the pair goes.
pub const RETIRED_STATIC_PREKEY_GRACE: Duration = Duration::from_hours(30 * 24);

/// How old the current signed and Kyber prekey pair is when the app open
/// rotates it: 30 days of 24 hours (2 592 000 s), spec section 3.2 "Prekey
/// refresh" and ADR 0014 section 2.6.1. A protocol value, not a setting.
/// A set rotates only while it holds no retired pair, so rotations are at
/// least [`RETIRED_STATIC_PREKEY_GRACE`] apart whatever this value is; a longer
/// one would only widen the forward-secrecy window.
pub const STATIC_PREKEY_ROTATION_PERIOD: Duration = Duration::from_hours(30 * 24);

/// The ids of one signed and Kyber prekey pair. Public data: both ids are in
/// the published bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticPrekeyIds {
    signed_prekey_id: u32,
    kyber_prekey_id: u32,
}

impl StaticPrekeyIds {
    /// The id of the signed prekey.
    #[must_use]
    pub const fn signed_prekey_id(&self) -> u32 {
        self.signed_prekey_id
    }

    /// The id of the Kyber prekey.
    #[must_use]
    pub const fn kyber_prekey_id(&self) -> u32 {
        self.kyber_prekey_id
    }
}

/// Generates the static prekeys of one device (a signed prekey and a Kyber
/// prekey, both signed with `identity`) and no one-time prekey, for the
/// device's own `registration_id` (spec §3.2): the value the device drew once
/// and keeps with its state, so that every bundle and session of the device
/// carries the same one.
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
pub fn generate_static_prekeys_with_registration_id(
    identity: &IdentityPrivateKey,
    device_id: DeviceId,
    registration_id: RegistrationId,
    clock: &dyn Clock,
) -> Result<(PublicBundle, PrivatePrekeys), CryptoError> {
    generate(identity, device_id, registration_id, clock, false)
}

/// Generates the prekeys of one device with one one-time prekey in one bundle,
/// for the device's own `registration_id`; otherwise as
/// [`generate_static_prekeys_with_registration_id`].
///
/// # Errors
///
/// As [`generate_static_prekeys_with_registration_id`].
pub fn generate_prekeys_with_registration_id(
    identity: &IdentityPrivateKey,
    device_id: DeviceId,
    registration_id: RegistrationId,
    clock: &dyn Clock,
) -> Result<(PublicBundle, PrivatePrekeys), CryptoError> {
    generate(identity, device_id, registration_id, clock, true)
}

/// The two generators' shared steps.
fn generate(
    identity: &IdentityPrivateKey,
    device_id: DeviceId,
    registration_id: RegistrationId,
    clock: &dyn Clock,
    with_one_time: bool,
) -> Result<(PublicBundle, PrivatePrekeys), CryptoError> {
    let created = Timestamp::from_epoch_millis(epoch_millis(clock)?);
    let mut rng = AbortingRng;
    let one_time = with_one_time
        .then(|| {
            let id = PreKeyId::from(rng.random_range(1..=MAX_PREKEY_ID));
            generate_pair().map(|(public, private)| (id, public, private))
        })
        .transpose()?;
    let (signed, kyber) = new_static_pair(identity, created, None)?;
    let public = static_bundle(
        identity,
        registration_id.get(),
        device_id,
        (&signed, &kyber),
        one_time.as_ref().map(|(id, public, _)| OneTimePart {
            id: u32::from(*id),
            key: *public,
        }),
    )?;
    let private = PrivatePrekeys {
        registration_id: registration_id.get(),
        device_id,
        one_time: one_time
            .into_iter()
            .map(|(id, public, private)| OneTimePrekeySecret::new(id, public, private))
            .collect(),
        signed,
        kyber,
        retired: None,
    };
    Ok((public, private))
}

/// A new signed prekey and Kyber prekey, both signed with `identity` and
/// created at `created`, with random ids in `1..=MAX_PREKEY_ID`. When
/// `replaced` names the pair a rotation replaces, each new id differs from
/// the replaced id of its kind (ADR 0014 section 2.6.1).
fn new_static_pair(
    identity: &IdentityPrivateKey,
    created: Timestamp,
    replaced: Option<StaticPrekeyIds>,
) -> Result<(SignedPrekeySecret, KyberPrekeySecret), CryptoError> {
    let mut rng = AbortingRng;
    let signing_key = identity.curve_key();
    let (signed_public, signed_private) = generate_pair()?;
    let (kyber_public, kyber_private) = generate_kem_pair()?;
    let signed_signature = signing_key.sign(signed_public.as_bytes())?;
    let kyber_signature = signing_key.sign(kyber_public.as_bytes())?;
    let signed_id = draw_prekey_id(&mut rng, replaced.map(|ids| ids.signed_prekey_id));
    let kyber_id = draw_prekey_id(&mut rng, replaced.map(|ids| ids.kyber_prekey_id));
    let signed = SignedPrekeySecret::new(
        SignedPreKeyId::from(signed_id),
        created,
        signed_public,
        signed_private,
        signed_signature,
    );
    let kyber = KyberPrekeySecret::new(
        KyberPreKeyId::from(kyber_id),
        created,
        kyber_public,
        kyber_private,
        kyber_signature,
    );
    Ok((signed, kyber))
}

/// A random prekey id in `1..=MAX_PREKEY_ID`, uniform over the ids other
/// than `avoided` when one is given.
fn draw_prekey_id(rng: &mut AbortingRng, avoided: Option<u32>) -> u32 {
    match avoided {
        None => rng.random_range(1..=MAX_PREKEY_ID),
        Some(avoided) => id_other_than(rng.random_range(1..MAX_PREKEY_ID), avoided),
    }
}

/// Maps `drawn`, from `1..MAX_PREKEY_ID`, one to one onto the ids of
/// `1..=MAX_PREKEY_ID` other than `avoided`: the ids from `avoided` up move
/// one step, so no id is drawn twice as often and `avoided` never comes out.
const fn id_other_than(drawn: u32, avoided: u32) -> u32 {
    if drawn >= avoided { drawn + 1 } else { drawn }
}

/// The bundle that publishes the static pair `pair` of the device, signed by
/// `identity`, with `one_time` as its one-time prekey (or none).
fn static_bundle(
    identity: &IdentityPrivateKey,
    registration_id: u32,
    device_id: DeviceId,
    pair: (&SignedPrekeySecret, &KyberPrekeySecret),
    one_time: Option<OneTimePart>,
) -> Result<PublicBundle, CryptoError> {
    let identity_public = identity.public_key()?;
    let bundle = bundle_keys::build(&BundleParts {
        registration_id,
        device_id,
        one_time,
        signed: pair.0.bundle_part(),
        kyber: pair.1.bundle_part(),
        identity: identity_public,
    })?;
    Ok(PublicBundle::new(bundle, identity_public, device_id, None))
}

/// The public part of a device's prekeys: safe to publish, and all a peer
/// needs to start a session with [`crate::session::Session::initiate_to_device_with_registration_id`].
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
        one_time: Option<OneTimePart>,
    ) -> Result<Self, CryptoError> {
        let mut parts = bundle_keys::read(&self.bundle)?;
        parts.one_time = one_time;
        let rebuilt = bundle_keys::build(&parts)?;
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
/// signed and Kyber prekeys, at most one retired pair (ADR 0014 section 2.6.1),
/// and at most [`MAX_HELD_ONE_TIME_PREKEYS`] one-time prekeys, no id twice
/// (every constructor and the merge keep that).
///
/// The one-time, signed and Kyber private keys stay in wiped heap blocks
/// (`OneTimePrekeySecret`, `SignedPrekeySecret`, `KyberPrekeySecret`)
/// until [`crate::session::Session::accept_from_device`] builds the libsignal records from
/// them. The records libsignal holds from then on are not wiped on drop
/// (residual risks in ADR 0001 section 3; process hardening is the backstop).
/// No `Debug`, `Clone` or `Serialize`. Borrowed by
/// [`crate::session::Session::accept_from_device`], which leaves the set whole whatever
/// becomes of the first message. The store keeps them only sealed under
/// the root key: `PrivatePrekeys::seal` and `PrivatePrekeys::open` in
/// `crate::local_protection::prekey_wrap`, which hold at most
/// [`MAX_HELD_ONE_TIME_PREKEYS`] one-time prekeys.
pub struct PrivatePrekeys {
    pub(crate) registration_id: u32,
    pub(crate) device_id: DeviceId,
    pub(crate) one_time: Vec<OneTimePrekeySecret>,
    pub(crate) signed: SignedPrekeySecret,
    pub(crate) kyber: KyberPrekeySecret,
    /// The pair the last rotation replaced, until it is wiped; boxed, so the
    /// set stays small when none is held.
    pub(crate) retired: Option<Box<RetiredPrekeys>>,
}

impl PrivatePrekeys {
    /// Merges the private halves of a batch made by
    /// `crate::prekey_batch::generate_one_time_prekeys` after the held ones,
    /// so a first message that names one of them can be accepted.
    ///
    /// The held keys stay, in their order. All or nothing: a refused batch
    /// leaves the set as it was and is dropped here (each secret is wiped).
    ///
    /// # Errors
    ///
    /// [`CryptoError::TooManyOneTimePrekeys`] when the set would hold more
    /// than [`MAX_HELD_ONE_TIME_PREKEYS`]; [`CryptoError::DuplicateOneTimePrekeyId`]
    /// when the batch repeats a held id or one of its own.
    pub fn add_one_time_prekeys(
        &mut self,
        one_time: PrivateOneTimePrekeys,
    ) -> Result<(), CryptoError> {
        let PrivateOneTimePrekeys(mut batch) = one_time;
        plaintext::check_holdable(self.one_time.iter().chain(&batch))
            .map_err(NotEncodable::crypto_error)?;
        self.one_time.append(&mut batch);
        Ok(())
    }

    /// Drops the private half of the one-time prekey `id` and returns whether
    /// one was held.
    ///
    /// A one-time prekey starts one session, so the receive flow calls this
    /// once a first message that named `id` was opened (read the id first with
    /// [`crate::session::first_message_one_time_prekey_id`]), then seals the
    /// set again with `PrivatePrekeys::seal` and stores the new record. The
    /// removed secret is dropped here and wiped (`OneTimePrekeySecret` zeroizes
    /// on drop); the other prekeys keep their order. `false` means `id` was not
    /// held, which a caller can tell from a replayed first message.
    pub fn remove_one_time_prekey(&mut self, id: u32) -> bool {
        let held = self.one_time.len();
        self.one_time.retain(|secret| u32::from(secret.id()) != id);
        self.one_time.len() != held
    }

    /// The ids of the current signed and Kyber prekeys, the ones the latest
    /// bundle publishes.
    #[must_use]
    pub fn static_prekey_ids(&self) -> StaticPrekeyIds {
        StaticPrekeyIds {
            signed_prekey_id: u32::from(self.signed.id()),
            kyber_prekey_id: u32::from(self.kyber.id()),
        }
    }

    /// The public halves of the held one-time prekeys `ids`, in the order of
    /// `ids`, for a batch that offers keys this device already holds again
    /// (ADR 0014 section 2.6.1). `None` when any id is not held; the private
    /// halves are not read or moved.
    #[must_use]
    pub fn one_time_public_halves(&self, ids: &[u32]) -> Option<Vec<OneTimePrekey>> {
        ids.iter()
            .map(|id| {
                let secret = self
                    .one_time
                    .iter()
                    .find(|secret| u32::from(secret.id()) == *id)?;
                Some(OneTimePrekey {
                    id: *id,
                    public_key: secret.public_key().serialize(),
                })
            })
            .collect()
    }

    /// The ids of the one-time prekeys whose private halves are held, in the
    /// order they were added. Ids are public (each is in a published batch),
    /// so a caller can use them to avoid drawing an id twice.
    #[must_use]
    pub fn one_time_prekey_ids(&self) -> Vec<u32> {
        self.one_time
            .iter()
            .map(|secret| u32::from(secret.id()))
            .collect()
    }
}

/// The private halves of a batch of one-time prekeys
/// (`crate::prekey_batch::generate_one_time_prekeys`). Each private key is held
/// in a wiped heap block (`OneTimePrekeySecret`) until it is added to a
/// [`PrivatePrekeys`] and accepted; no `Debug`, `Clone` or `Serialize`.
pub struct PrivateOneTimePrekeys(pub(crate) Vec<OneTimePrekeySecret>);

#[cfg(test)]
mod merge_tests;
#[cfg(test)]
mod public_halves_tests;
#[cfg(test)]
mod removal_tests;
#[cfg(test)]
mod rotation_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::tests::clock_at_millis;
    use crate::seed::Seed;
    use libsignal_protocol::GenericSignedPreKey;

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
        let (_, private) = generate_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("bundle");
        let expected = Timestamp::from_epoch_millis(1_700_000_000_123);
        let signed = private.signed.to_record().expect("signed record");
        let kyber = private.kyber.to_record().expect("kyber record");
        assert_eq!(signed.timestamp().expect("timestamp"), expected);
        assert_eq!(kyber.timestamp().expect("timestamp"), expected);
    }

    #[test]
    fn a_clock_before_the_epoch_stops_generation() {
        let clock = crate::clock::tests::FixedClock(
            std::time::UNIX_EPOCH - std::time::Duration::from_secs(1),
        );
        assert_eq!(
            generate_prekeys_with_registration_id(
                &identity(),
                device(),
                RegistrationId::generate(),
                &clock
            )
            .err(),
            Some(CryptoError::ClockBeforeEpoch)
        );
    }

    #[test]
    fn the_public_bundle_carries_the_identity_that_signed_it() {
        let clock = clock_at_millis(1);
        let identity = identity();
        let (public, private) = generate_prekeys_with_registration_id(
            &identity,
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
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
        let (public, _) = generate_prekeys_with_registration_id(
            &identity,
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
        let parts = bundle_keys::read(&public.bundle).expect("parts");
        assert!(
            public
                .identity_key()
                .verify_xeddsa(parts.signed.key.as_bytes(), &parts.signed.signature)
        );
        assert!(
            public
                .identity_key()
                .verify_xeddsa(parts.kyber.key.as_bytes(), &parts.kyber.signature)
        );
    }

    #[test]
    fn two_generations_use_different_keys() {
        let clock = clock_at_millis(1);
        let identity = identity();
        let (first, _) = generate_prekeys_with_registration_id(
            &identity,
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
        let (second, _) = generate_prekeys_with_registration_id(
            &identity,
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
        assert_ne!(
            first.to_bytes().expect("bytes"),
            second.to_bytes().expect("bytes")
        );
    }

    #[test]
    fn the_kyber_public_key_has_the_length_the_wire_format_assumes() {
        let clock = clock_at_millis(1);
        let (public, _) = generate_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
        let parts = bundle_keys::read(&public.bundle).expect("parts");
        assert_eq!(
            parts.kyber.key.as_bytes().len(),
            bundle_wire::KYBER_PUBLIC_KEY_LEN
        );
    }

    #[test]
    fn a_bundle_survives_the_byte_round_trip() {
        let clock = clock_at_millis(1);
        let (public, _) = generate_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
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
        let (public, private) = generate_static_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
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
        let (with, _) = generate_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
        let (without, _) = generate_static_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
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
        let (public, _) = generate_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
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
        let (public, _) = generate_static_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
        let key = crate::keys::test_support::real_curve_public_key();
        let with = public
            .with_one_time_prekey(Some(OneTimePart { id: 7, key }))
            .expect("rebuilt");
        assert!(with.has_one_time_prekey());
        assert_eq!(
            bundle_keys::read(&with.bundle).expect("parts").one_time,
            Some(OneTimePart { id: 7, key })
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
        let (public, _) = generate_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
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
        let (public, _) = generate_prekeys_with_registration_id(
            &identity(),
            device(),
            RegistrationId::generate(),
            &clock,
        )
        .expect("ok");
        let mut bytes = public.to_bytes().expect("bytes");
        let last = bytes.len() - 1;
        bytes[last] |= 0x80; // bit 255 of the identity key's u coordinate
        assert_eq!(
            PublicBundle::from_bytes(&bytes).err(),
            Some(CryptoError::InvalidBundle)
        );
    }
}
