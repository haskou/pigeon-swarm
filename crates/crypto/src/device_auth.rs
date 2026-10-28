// SPDX-License-Identifier: AGPL-3.0-only
//! The device authentication key (spec §3.2, consumed by PS-082).
//!
//! Each device owns a Curve25519 key pair, separate from the account identity,
//! that signs mailbox challenges with `XEdDSA`. The public half travels in the
//! `DeviceList`; any node can verify with it. The private half never leaves
//! the device and is not derived from the seed. It is persisted only sealed
//! under the root key (`crate::local_protection::device_key_wrap`).

use zeroize::ZeroizeOnDrop;

use crate::curve_key::{self, PUBLIC_KEY_LEN, PublicKeyBytes};
use crate::error::{CryptoError, IdentityKeyError};
use crate::random::{self, AbortingRng};
use crate::secret::Secret;
use libsignal_protocol::PrivateKey;

/// Length of the device private scalar.
pub(crate) const DEVICE_KEY_LEN: usize = 32;

/// Length of an `XEdDSA` signature in bytes.
pub const SIGNATURE_LEN: usize = 64;

/// Length of [`DeviceAuthPublicKey::device_address_hash`]: a full SHA-256
/// output, never truncated (ADR 0011 section 2.6, S2).
pub const DEVICE_ADDRESS_HASH_LEN: usize = 32;

/// The private half of a device authentication key pair.
///
/// Generated from the operating system random source straight into a zeroizing
/// heap block, which is what libsignal's own `KeyPair::generate` does (32 random
/// bytes, clamped when read). No `Debug`, `Display`, `Clone`, `PartialEq` or
/// `Serialize`.
pub struct DeviceAuthKey(Secret<[u8; DEVICE_KEY_LEN]>);

impl ZeroizeOnDrop for DeviceAuthKey {}

impl DeviceAuthKey {
    /// A new random device authentication key, 32 bytes from the crate's
    /// aborting draw path (ADR 0013 row 9; the hedge with `HK` is card PS-238).
    ///
    /// # Errors
    ///
    /// None today: a generator failure aborts the process (ADR 0013 section
    /// 3.6). The `Result` stays for the hedged form of PS-238.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut key = Self(Secret::zeroed());
        random::fill(key.0.fill_in_place());
        Ok(key)
    }

    /// The public half, validated like any key from outside.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub fn public_key(&self) -> Result<DeviceAuthPublicKey, CryptoError> {
        let public = self
            .scalar()?
            .public_key()
            .map_err(|_| CryptoError::Internal)?;
        let bytes = curve_key::from_libsignal(&public).map_err(|_| CryptoError::Internal)?;
        Ok(DeviceAuthPublicKey(bytes))
    }

    /// Signs `message` with `XEdDSA`. Signatures are randomized, so two
    /// signatures over the same message differ; verify them, never compare.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    pub fn sign(&self, message: &[u8]) -> Result<DeviceAuthSignature, CryptoError> {
        let mut rng = AbortingRng;
        let signature = self
            .scalar()?
            .calculate_signature(message, &mut rng)
            .map_err(|_| CryptoError::Internal)?;
        let bytes =
            <[u8; SIGNATURE_LEN]>::try_from(&*signature).map_err(|_| CryptoError::Internal)?;
        Ok(DeviceAuthSignature(bytes))
    }

    /// An all-zero key block, for the in-place fill of
    /// `local_protection::device_key_wrap`; never a usable key by itself.
    pub(crate) fn zeroed() -> Self {
        Self(Secret::zeroed())
    }

    /// Write access to the key block, so the wrap opens straight into it
    /// (no stack copy; the same rule as `Secret::fill_in_place`).
    pub(crate) fn fill_in_place(&mut self) -> &mut [u8; DEVICE_KEY_LEN] {
        self.0.fill_in_place()
    }

    /// Read access for sealing the key under the root key
    /// (`local_protection::device_key_wrap`), the one way the bytes leave
    /// this type, and only encrypted.
    pub(crate) fn expose(&self) -> &[u8; DEVICE_KEY_LEN] {
        self.0.expose()
    }

    fn scalar(&self) -> Result<PrivateKey, CryptoError> {
        PrivateKey::deserialize(self.0.expose()).map_err(|_| CryptoError::Internal)
    }
}

/// The public half of a device authentication key, in canonical form.
///
/// The same rules as [`crate::identity::IdentityPublicKey`] apply (ADR 0001
/// section 2.9 point 4: the `DeviceList` device keys get the same check).
/// Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeviceAuthPublicKey(PublicKeyBytes);

impl DeviceAuthPublicKey {
    /// Reads a serialized device public key from outside the crate.
    ///
    /// # Errors
    ///
    /// [`IdentityKeyError`] under the same checks as an identity key.
    pub fn from_serialized(bytes: &[u8]) -> Result<Self, IdentityKeyError> {
        curve_key::validate_public_key(bytes).map(Self)
    }

    /// The 33-byte serialization: `0x05` followed by the X25519 `u` coordinate.
    #[must_use]
    pub fn serialize(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0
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
        let key = curve_key::to_libsignal(&self.0).map_err(|_| CryptoError::Internal)?;
        // `s < L` first: libsignal alone also accepts `s + L` (`curve_key`).
        let verified = curve_key::signature_scalar_is_canonical(&signature.0) && {
            #[cfg(feature = "test-support")]
            crate::work_count::record_classical_signature_check();
            key.verify_signature(message, &signature.0)
        };
        if verified {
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

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    /// Binds the hand-written marker to the real field type, like the other
    /// secret types.
    #[test]
    fn device_auth_key_is_zeroize_on_drop_heap_storage() {
        const _: fn(DeviceAuthKey) -> Secret<[u8; DEVICE_KEY_LEN]> = |key| key.0;
        assert_zeroize_on_drop::<Secret<[u8; DEVICE_KEY_LEN]>>();
        assert_zeroize_on_drop::<DeviceAuthKey>();
        assert_eq!(size_of::<DeviceAuthKey>(), size_of::<usize>());
    }

    #[test]
    fn generated_keys_are_not_all_zero_and_differ() {
        let first = DeviceAuthKey::generate().expect("random");
        let second = DeviceAuthKey::generate().expect("random");
        assert!(first.0.expose().iter().any(|byte| *byte != 0));
        assert_ne!(first.0.expose(), second.0.expose());
    }

    /// The same rule as for identity signatures: `s + L` verifies in
    /// libsignal but is refused here (security-lead finding on PS-020).
    #[test]
    fn a_signature_with_the_group_order_added_is_refused() {
        let key = DeviceAuthKey::generate().expect("random");
        let public = key.public_key().expect("public");
        let signature = key.sign(b"challenge").expect("sign");
        assert_eq!(public.verify(b"challenge", &signature), Ok(()));
        let malleated = crate::curve_key::tests::with_group_order_added(signature.as_bytes());
        let libsignal_key = curve_key::to_libsignal(&public.0).expect("key");
        assert!(libsignal_key.verify_signature(b"challenge", &malleated));
        assert_eq!(
            public.verify(b"challenge", &DeviceAuthSignature(malleated)),
            Err(CryptoError::InvalidSignature)
        );
    }
}
