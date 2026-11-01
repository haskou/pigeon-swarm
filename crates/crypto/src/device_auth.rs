// SPDX-License-Identifier: AGPL-3.0-only
//! The device authentication key (spec §3.2, consumed by PS-082).
//!
//! Each device owns a Curve25519 key pair, separate from the account identity,
//! that signs mailbox challenges with `XEdDSA`. The public half travels in the
//! `DeviceList`; any node can verify with it. The private half never leaves
//! the device and is not derived from the seed. It is persisted only sealed
//! under the root key (`crate::local_protection::device_key_wrap`).
//!
//! **Two constructors (ADR 0013 row 9, card PS-750).** A profile's own key is
//! made while the profile is unlocked, so the root key is in hand:
//! [`DeviceAuthKey::generate_hedged`] hedges the 32 bytes with the client hedge
//! key `HK` (ADR 0013 section 3.2), and the key stays unpredictable if either
//! the operating system generator or `HK` is good. A stored key comes back
//! through [`DeviceAuthKey::open_sealed`], which decrypts straight into the
//! key block inside this file, so no writable key block ever leaves it. There
//! is no other way to build the type: its field is private to this file.
//!
//! **OS-only keys are other types.** A key made when no profile is unlocked is
//! never a device's key: the temporary device key of a linking bundle is a
//! [`TemporaryDeviceAuthKey`] (ADR 0025 section 2.1, ADR 0013 row 16), with no
//! conversion into this type and no sealing, and a constant-work stand-in is
//! only a public key, [`DeviceAuthPublicKey::stand_in`], whose private half is
//! dropped here. Tests outside this crate draw keys through
//! `DeviceAuthKey::generate_for_tests`, compiled only with the `test-support`
//! feature.
//!
//! [`TemporaryDeviceAuthKey`]: crate::identity_records::linking_bundle::temporary_device_key::TemporaryDeviceAuthKey

use pigeon_platform::clock::Clock;
use zeroize::ZeroizeOnDrop;

use crate::error::{CryptoError, IdentityKeyError, LocalProtectionError};
use crate::keys::{CurvePrivateKey, CurvePublicKey, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN};
use crate::local_protection::RootKey;
use crate::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use crate::local_protection::hedge_key::HedgeKey;
use crate::local_protection::seal::open_under_root_key;
use crate::random;
use crate::random::process_context::{PROCESS, ProcessState};
use crate::registration_id::RegistrationId;

/// Length of the device private scalar.
pub(crate) const DEVICE_KEY_LEN: usize = PRIVATE_KEY_LEN;

/// Length of an `XEdDSA` signature in bytes.
pub const SIGNATURE_LEN: usize = 64;

/// Length of [`DeviceAuthPublicKey::device_address_hash`]: a full SHA-256
/// output, never truncated (ADR 0011 section 2.6, S2).
pub const DEVICE_ADDRESS_HASH_LEN: usize = 32;

/// The permission to open a key sealed under the root key straight into a key
/// block (`local_protection::seal::open_under_root_key`). Its field is private
/// to this file, so only [`DeviceAuthKey::open_sealed`] can use that opener:
/// no other module of the crate decrypts a record sealed under the root key
/// outside `local_protection` (card PS-750).
pub(crate) struct SealedKeyOpening(());

/// The private half of a device authentication key pair.
///
/// Built only by [`Self::generate_hedged`] (hedged with `HK`) and
/// [`Self::open_sealed`] (the stored key, decrypted in place), each straight
/// into a zeroizing heap block; 32 bytes, clamped when read, as libsignal's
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
    /// fail every time (audit finding AUD-CRY L5, card PS-746). A virtual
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
        let mut key = Self(CurvePrivateKey::zeroed());
        fill_hedged(&PROCESS, root_key, clock, key.0.fill_in_place())?;
        Ok(key)
    }

    /// The public half, validated like any key from outside.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub fn public_key(&self) -> Result<DeviceAuthPublicKey, CryptoError> {
        self.0.public_key().map(DeviceAuthPublicKey)
    }

    /// Signs `message` with `XEdDSA`. Signatures are randomized, so two
    /// signatures over the same message differ; verify them, never compare.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    pub fn sign(&self, message: &[u8]) -> Result<DeviceAuthSignature, CryptoError> {
        self.0.sign(message).map(DeviceAuthSignature)
    }

    /// Opens a key sealed by [`Self::wrap`] with the root key just unlocked,
    /// for the device's `registration_id`. The bytes are decrypted straight
    /// into the key block of the new value, inside this file
    /// (`local_protection::seal`), and the value is returned only when the
    /// AES-256-GCM tag verifies; on a bad tag the block is dropped, and so
    /// wiped, before the error leaves. No caller ever gets a writable key
    /// block (security-lead finding R1 on PS-743).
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
        let mut key = Self(CurvePrivateKey::zeroed());
        open_under_root_key(
            SealedKeyOpening(()),
            root_key,
            &wrapped.nonce(),
            &wrapped.associated_data(registration_id),
            &wrapped.sealed(),
            key.0.fill_in_place(),
        )?;
        Ok(key)
    }

    /// A key from the operating system generator alone, for tests only:
    /// compiled for the unit tests of this crate and with the `test-support`
    /// feature, which a product build never enables (`tools/guards` rule
    /// `crypto-test-support`, the standalone member check of PS-782 and
    /// `tools/dev/product-artifact-check.sh`).
    ///
    /// # Errors
    ///
    /// None in practice: a generator failure aborts the process (ADR 0013
    /// section 3.6). The `Result` keeps the signature of
    /// [`Self::generate_hedged`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn generate_for_tests() -> Result<Self, CryptoError> {
        let mut key = Self(CurvePrivateKey::zeroed());
        random::fill(key.0.fill_in_place());
        Ok(key)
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
/// constructor of a hedged key (PS-750: the type's field is private to this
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
    state.hedged(
        random::DEVICE_AUTH_KEY_DOMAIN,
        hedge_key.expose(),
        clock,
        block,
    )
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
        CurvePublicKey::from_serialized(bytes).map(Self)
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
        let mut private = CurvePrivateKey::zeroed();
        random::fill(private.fill_in_place());
        private.public_key().map(Self)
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

    /// Checks an `XEdDSA` signature over `message`. A signature whose scalar
    /// is not reduced (`s >= L`) is refused, so a signature has one encoding.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidSignature`] when the signature does not verify.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &DeviceAuthSignature,
    ) -> Result<(), CryptoError> {
        // `s < L` first: libsignal alone also accepts `s + L` (`keys::curve`).
        if self.0.verify_xeddsa(message, &signature.0) {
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
    use super::*;
    use crate::random::process_context::ProcessContext;
    use crate::random::tests::{counting, derive_with, kat, with_planted_r};

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    /// Binds the hand-written marker to the real field type, like the other
    /// secret types.
    #[test]
    fn device_auth_key_is_zeroize_on_drop_heap_storage() {
        const _: fn(DeviceAuthKey) -> CurvePrivateKey = |key| key.0;
        assert_zeroize_on_drop::<CurvePrivateKey>();
        assert_zeroize_on_drop::<DeviceAuthKey>();
        assert_eq!(size_of::<DeviceAuthKey>(), size_of::<usize>());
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
            random::DEVICE_AUTH_KEY_DOMAIN,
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
    /// libsignal but is refused here (security-lead finding on PS-020).
    #[test]
    fn a_signature_with_the_group_order_added_is_refused() {
        let key = DeviceAuthKey::generate_for_tests().expect("random");
        let public = key.public_key().expect("public");
        let signature = key.sign(b"challenge").expect("sign");
        assert_eq!(public.verify(b"challenge", &signature), Ok(()));
        let malleated = crate::keys::test_support::with_group_order_added(signature.as_bytes());
        assert!(crate::keys::test_support::libsignal_accepts(
            &public.serialize(),
            b"challenge",
            &malleated
        ));
        assert_eq!(
            public.verify(b"challenge", &DeviceAuthSignature(malleated)),
            Err(CryptoError::InvalidSignature)
        );
    }
}
