// SPDX-License-Identifier: AGPL-3.0-only
//! The device authentication key (spec section 3.2): a Curve25519 pair per
//! device, separate from the account identity, that signs mailbox challenges
//! with `XEdDSA`. The public half travels in the `DeviceList`; the private half
//! never leaves the device, is not derived from the seed, and is persisted only
//! sealed (`crate::local_protection::device_key_wrap`).
//!
//! Two constructors (ADR 0013 row 9): [`DeviceAuthKey::generate_hedged`] hedges
//! with `HK` while the profile is unlocked, and [`DeviceAuthKey::open_sealed`]
//! decrypts into the key block of this file; the field is private to this file.
//! OS-only keys are other types, never converted into this one: the
//! `TemporaryDeviceAuthKey` of linking (ADR 0025 section 2.1, row 16) and
//! [`DeviceAuthPublicKey::stand_in`]. Tests elsewhere use `generate_for_tests`
//! (`test-support`). Notes: ADR 0013 section 3.9, `device_auth.rs`.

use pigeon_platform::clock::Clock;
use pigeon_proto::signing_domain::{DeviceAuth, SigningDomain};
use zeroize::ZeroizeOnDrop;

use crate::error::keys_error;
use crate::error::public_key_error;
use crate::error::{CryptoError, IdentityKeyError, LocalProtectionError};
use crate::local_protection::RootKey;
use crate::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use crate::local_protection::hedge_key::HedgeKey;
use crate::local_protection::seal::open_device_key_into;
use crate::random;
use crate::random::AbortingRng;
use crate::random::HedgeDomain;
use crate::random::process_context::{PROCESS, ProcessState};
use crate::registration_id::RegistrationId;
use crate::secret::Secret;
use pigeon_keys::curve::CurvePrivateKey;
use pigeon_keys::curve::CurvePublicKey;
use pigeon_keys::curve::PRIVATE_KEY_LEN;
use pigeon_keys::curve::PUBLIC_KEY_LEN;

/// Length of the device private scalar.
pub(crate) const DEVICE_KEY_LEN: usize = PRIVATE_KEY_LEN;

/// Length of an `XEdDSA` signature in bytes.
pub const SIGNATURE_LEN: usize = 64;

/// Length of [`DeviceAuthPublicKey::device_address_hash`]: a full SHA-256
/// output, never truncated (ADR 0011 section 2.6, S2).
pub const DEVICE_ADDRESS_HASH_LEN: usize = 32;

/// The permission to open a key sealed under the root key straight into a key
/// block (`local_protection::seal::open_device_key_into`). Its field is private
/// to this file, so only [`DeviceAuthKey::open_sealed`] can use that opener:
/// no other module of the crate decrypts a record sealed under the root key
/// outside `local_protection`.
pub(crate) struct SealedKeyOpening(());

/// The private half of a device authentication key pair.
///
/// Built only by [`Self::generate_hedged`] (hedged with `HK`) and
/// [`Self::open_sealed`] (the stored key, decrypted in place), each straight
/// into the locked block of a `Secret`; 32 bytes, clamped when read, as libsignal's
/// own `KeyPair::generate` makes them. No `Debug`, `Display`, `Clone`,
/// `PartialEq`, `Serialize` or `From`.
pub struct DeviceAuthKey(CurvePrivateKey);

impl ZeroizeOnDrop for DeviceAuthKey {}

impl DeviceAuthKey {
    /// A new device authentication key for the unlocked profile of
    /// `root_key`, hedged with its client hedge key `HK` (ADR 0013 row 9,
    /// section 3.2): `S = HK`, `X` empty, domain
    /// `pigeon.random.device-auth-key.v1`, `context` = `u64` BE process start
    /// time (milliseconds, read once from `clock`) ‖ `u64` BE counter of this
    /// domain, the context of rows 26 and 27. The key stays unpredictable if
    /// either the operating system generator or `HK` is good; `HK` is derived
    /// here and wiped when the call returns.
    ///
    /// The context is what keeps a second key of the same profile and a
    /// second profile of the same account distinct when the generator repeats
    /// `R`: the same seed gives the same root key and the same `HK`, and a
    /// device list refuses a key it ever listed, so a repeated key would make
    /// a linking retry, a re-link after removal and a recovery after a wipe
    /// fail every time. A virtual
    /// machine resumed twice repeats the context too (residual risk R4, ADR
    /// 0013 section 6).
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] when the clock reads before 1970 on
    /// the first hedged value of the process, and [`CryptoError::Internal`] if
    /// `HK` cannot be derived, which a 32-byte output never causes. A
    /// generator failure aborts the process instead (ADR 0013 section 3.6).
    pub fn generate_hedged(root_key: &RootKey, clock: &dyn Clock) -> Result<Self, CryptoError> {
        let mut secret = Secret::zeroed();
        fill_hedged(&PROCESS, root_key, clock, secret.fill_in_place())?;
        Ok(Self(CurvePrivateKey::new(secret)))
    }

    /// The public half, validated like any key from outside.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub fn public_key(&self) -> Result<DeviceAuthPublicKey, CryptoError> {
        self.0
            .public_key()
            .map(DeviceAuthPublicKey)
            .map_err(keys_error)
    }

    /// Signs `domain || fields` with `XEdDSA`. Signatures are randomized, so two
    /// signatures over the same fields differ; verify them, never compare. The
    /// type of `domain` admits only a registered domain of this key kind.
    /// Crate-private: the typed signers of this crate are the only ways to sign
    /// with the device key (ADR 0028 section 2.5.5).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    pub(crate) fn sign(
        &self,
        domain: SigningDomain<DeviceAuth>,
        fields: &[u8],
    ) -> Result<DeviceAuthSignature, CryptoError> {
        self.0
            .sign(&[domain.as_bytes(), fields].concat(), &mut AbortingRng)
            .map(DeviceAuthSignature)
            .map_err(keys_error)
    }

    /// [`Self::sign`] for the tests of other crates, which sign fields of their
    /// own to forge or check a record. Test-only.
    ///
    /// # Errors
    ///
    /// As [`Self::sign`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn sign_for_tests(
        &self,
        domain: SigningDomain<DeviceAuth>,
        fields: &[u8],
    ) -> Result<DeviceAuthSignature, CryptoError> {
        self.sign(domain, fields)
    }

    /// Opens a key sealed by [`Self::wrap`] with the root key just unlocked,
    /// for the device's `registration_id`. The bytes are decrypted straight
    /// into the key block of the new value, inside this file
    /// (`local_protection::seal`), and the value is returned only when the
    /// AES-256-GCM tag verifies; on a bad tag the block is dropped, and so
    /// wiped, before the error leaves. No caller ever gets a writable key
    /// block.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not
    /// verify (another profile's root key, an edited record, or another
    /// `registration_id` than the one the key was wrapped for).
    pub fn open_sealed(
        root_key: &RootKey,
        wrapped: &WrappedDeviceAuthKey,
        registration_id: RegistrationId,
    ) -> Result<Self, LocalProtectionError> {
        let mut secret = Secret::zeroed();
        open_device_key_into(
            SealedKeyOpening(()),
            root_key,
            wrapped,
            registration_id,
            secret.fill_in_place(),
        )?;
        Ok(Self(CurvePrivateKey::new(secret)))
    }

    /// A key from the operating system generator alone, for tests only:
    /// compiled for the unit tests of this crate and with the `test-support`
    /// feature, which a product build never enables (`tools/guards` rule
    /// `crypto-test-support`, `tools/dev/product-member-check.sh` and
    /// `tools/dev/product-artifact-check.sh`).
    ///
    /// # Errors
    ///
    /// None in practice: a generator failure aborts the process (ADR 0013
    /// section 3.6). The `Result` keeps the signature of
    /// [`Self::generate_hedged`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn generate_for_tests() -> Result<Self, CryptoError> {
        let mut secret = Secret::zeroed();
        random::fill(secret.fill_in_place());
        Ok(Self(CurvePrivateKey::new(secret)))
    }

    /// Read access for sealing the key under the root key
    /// (`local_protection::device_key_wrap`), the one way the bytes leave
    /// this type, and only encrypted.
    pub(crate) fn expose(&self) -> &[u8; DEVICE_KEY_LEN] {
        self.0.expose()
    }
}

/// Writes the hedged device key block of ADR 0013 row 9 (`S = HK`, `X` empty,
/// `context` = process start time ‖ counter of the device-key domain) into
/// `block`, with the process state given so a test can use its own start time
/// and counter. A free function on purpose: it writes only a plain block and
/// builds no key, so [`DeviceAuthKey::generate_hedged`] stays the only
/// constructor of a hedged key (the type's field is private to this
/// file, whose content is held by its reviewed digest in
/// `tests/capability_files.txt`).
///
/// # Errors
///
/// As [`DeviceAuthKey::generate_hedged`].
pub(crate) fn fill_hedged(
    state: &ProcessState,
    root_key: &RootKey,
    clock: &dyn Clock,
    block: &mut [u8; DEVICE_KEY_LEN],
) -> Result<(), CryptoError> {
    let hedge_key = HedgeKey::derive(root_key).map_err(|_| CryptoError::Internal)?;
    state.hedged(HedgeDomain::DeviceAuthKey, hedge_key.inner(), clock, block)
}

/// The public half of a device authentication key, in canonical form.
///
/// The same rules as [`crate::identity::IdentityPublicKey`] apply (ADR 0001
/// section 2.9 point 4: the `DeviceList` device keys get the same check).
/// Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeviceAuthPublicKey(CurvePublicKey);

impl DeviceAuthPublicKey {
    /// Reads a serialized device public key from outside the crate.
    ///
    /// # Errors
    ///
    /// [`IdentityKeyError`] under the same checks as an identity key.
    pub fn from_serialized(bytes: &[u8]) -> Result<Self, IdentityKeyError> {
        CurvePublicKey::from_serialized(bytes)
            .map(Self)
            .map_err(public_key_error)
    }

    /// The public half of a fresh key that nobody holds, for the constant-work
    /// stand-ins (the stand-in read key of the node's intro service and the
    /// stand-in joins of `identity_records::device_join`): the private scalar
    /// is drawn from the operating system generator alone (ADR 0013 row 9, no
    /// profile is unlocked) into a wiped block and dropped before this
    /// returns, so the stand-in can never sign.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces. A generator failure aborts the process
    /// (ADR 0013 section 3.6).
    pub fn stand_in() -> Result<Self, CryptoError> {
        let mut secret = Secret::zeroed();
        random::fill(secret.fill_in_place());
        let private = CurvePrivateKey::new(secret);
        private.public_key().map(Self).map_err(keys_error)
    }

    /// The 33-byte serialization: `0x05` followed by the X25519 `u` coordinate.
    #[must_use]
    pub fn serialize(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.serialize()
    }

    /// `SHA-256("pigeon.device-address.v1" || key)`: the device part of the
    /// libsignal address of the device that holds this key (ADR 0011 section
    /// 2.6, S2) and the `sender_device_key_hash` of a provisioning entry (ADR
    /// 0025 section 2.8.2). The same derivation the sessions use, so a caller
    /// that knows the key never rebuilds the address from text.
    ///
    /// The key is in canonical form by construction (ADR 0001 section 2.9
    /// point 4), so one device key has exactly one hash.
    #[must_use]
    pub fn device_address_hash(&self) -> [u8; DEVICE_ADDRESS_HASH_LEN] {
        crate::address::device_key_hash(self)
    }

    /// Checks an `XEdDSA` signature over `domain || fields`. A signature whose scalar
    /// is not reduced (`s >= L`) is refused, so a signature has one encoding.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidSignature`] when the signature does not verify.
    pub fn verify(
        &self,
        domain: SigningDomain<DeviceAuth>,
        fields: &[u8],
        signature: &DeviceAuthSignature,
    ) -> Result<(), CryptoError> {
        // `s < L` first: libsignal alone also accepts `s + L` (`keys::curve`).
        let message = [domain.as_bytes(), fields].concat();
        if self.0.verify_xeddsa(&message, &signature.0) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}

/// An `XEdDSA` signature: exactly 64 bytes. Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceAuthSignature([u8; SIGNATURE_LEN]);

impl DeviceAuthSignature {
    /// Reads a signature received from outside.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidSignature`] unless the input is exactly 64 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        <[u8; SIGNATURE_LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    /// The 64 signature bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use pigeon_proto::session_binding::SESSION_BINDING_DOMAIN;

    use super::*;
    use crate::random::HedgeDomain;
    use crate::random::process_context::ProcessContext;
    use crate::random::tests::{counting, derive_with, kat, with_planted_r};
    use crate::test_support::assert_zeroize_on_drop;

    /// Binds the hand-written marker to the real field type, like the other
    /// secret types.
    #[test]
    fn device_auth_key_is_zeroize_on_drop_locked_block() {
        const _: fn(DeviceAuthKey) -> CurvePrivateKey = |DeviceAuthKey(private_key)| private_key;
        assert_zeroize_on_drop::<CurvePrivateKey>();
        assert_zeroize_on_drop::<DeviceAuthKey>();
    }

    #[test]
    fn test_keys_are_not_all_zero_and_differ() {
        let first = DeviceAuthKey::generate_for_tests().expect("random");
        let second = DeviceAuthKey::generate_for_tests().expect("random");
        assert!(first.0.expose().iter().any(|byte| *byte != 0));
        assert_ne!(first.0.expose(), second.0.expose());
    }

    /// ADR 0013 rule 3.8.2: the row 9 derivation against the OpenSSL known
    /// answer (`tests/vectors/hedge_kat_openssl.sh`, `R` = a0.., `HK` = 60..,
    /// no `X`, context = start time 1792800000123 ms ‖ counter 5, each `u64`
    /// BE), also checked with Python `hmac`.
    #[test]
    fn the_hedged_derivation_matches_its_openssl_known_answer() {
        let context = ProcessContext::from_parts(1_792_800_000_123, 5);
        let key: [u8; DEVICE_KEY_LEN] = derive_with(
            &counting::<32>(0xa0),
            HedgeDomain::DeviceAuthKey,
            &counting::<32>(0x60),
            &[],
            &[&context.to_bytes()],
        );
        assert_eq!(key, kat::<DEVICE_KEY_LEN>("device-auth-key"));
    }

    /// A stand-in is a canonical public key, a fresh one each time, drawn
    /// from the operating system generator: a planted hedged `R` does not
    /// reach it (ADR 0013 row 9, no profile is unlocked).
    #[test]
    fn stand_ins_are_canonical_fresh_and_do_not_use_the_hedged_draw() {
        let r = [0x77_u8; 32];
        let (first, second) = with_planted_r(r, || {
            (
                DeviceAuthPublicKey::stand_in().expect("stand-in"),
                DeviceAuthPublicKey::stand_in().expect("stand-in"),
            )
        });
        assert_ne!(first, second);
        assert_eq!(
            DeviceAuthPublicKey::from_serialized(&first.serialize()),
            Ok(first)
        );
    }

    /// The same rule as for identity signatures: `s + L` verifies in
    /// libsignal but is refused here.
    #[test]
    fn a_signature_with_the_group_order_added_is_refused() {
        let key = DeviceAuthKey::generate_for_tests().expect("random");
        let public = key.public_key().expect("public");
        let signature = key
            .sign(SESSION_BINDING_DOMAIN, b"challenge")
            .expect("sign");
        assert_eq!(
            public.verify(SESSION_BINDING_DOMAIN, b"challenge", &signature),
            Ok(())
        );
        let malleated =
            pigeon_keys::test_support::with_group_order_added(signature.as_bytes()).expect("s < L");
        assert!(pigeon_keys::test_support::libsignal_accepts(
            &public.serialize(),
            &[SESSION_BINDING_DOMAIN.as_bytes(), b"challenge"].concat(),
            &malleated
        ));
        assert_eq!(
            public.verify(
                SESSION_BINDING_DOMAIN,
                b"challenge",
                &DeviceAuthSignature(malleated)
            ),
            Err(CryptoError::InvalidSignature)
        );
    }
}
