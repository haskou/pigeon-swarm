// SPDX-License-Identifier: AGPL-3.0-only
//! The temporary device authentication key of a linking invitation (ADR 0025
//! section 2.1, ADR 0013 rows 9 and 16; card PS-750, security-lead finding R1
//! on PS-743).
//!
//! The new device makes this key before it has a profile, so there is no
//! client hedge key `HK` to hedge with: the 32 bytes come from the operating
//! system generator alone, through the crate's aborting draw path. It is never
//! a device's key, so it is its own type:
//! - no conversion into [`DeviceAuthKey`]: no `From` or `Into`, and no field
//!   path, because the field of each type is private to its own file and
//!   neither file names the other's constructor;
//! - no sealing: `local_protection::device_key_wrap` seals only a
//!   [`DeviceAuthKey`], and this type has no bytes getter;
//! - one holder: the [`TemporaryIdentity`] of the invitation keeps it in a
//!   private field, and only this module's parent (`linking_bundle`) can draw
//!   one.
//!
//! It signs the three proofs of the temporary intro queue (read, close and
//! confirm, ADR 0025 section 2.1, amendment PS-827) and gives its public half
//! to the linking bundle. No `Clone`, `Debug`, `Display`, `Serialize`,
//! `Default` or `PartialEq`; wiped on drop.
//!
//! [`DeviceAuthKey`]: crate::device_auth::DeviceAuthKey
//! [`TemporaryIdentity`]: super::temporary::TemporaryIdentity

use zeroize::ZeroizeOnDrop;

use crate::device_auth::{DeviceAuthPublicKey, DeviceAuthSignature};
use crate::error::CryptoError;
use crate::keys::CurvePrivateKey;
use crate::random;

/// The private half of the temporary device key of one linking invitation.
///
/// A public type only so the compile-fail tests can name it; nothing outside
/// this crate can make or hold one.
pub struct TemporaryDeviceAuthKey(CurvePrivateKey);

impl ZeroizeOnDrop for TemporaryDeviceAuthKey {}

impl TemporaryDeviceAuthKey {
    /// A new key from the operating system generator alone (ADR 0013 row 9,
    /// "OS only otherwise"; row 16: the new device has no `HK` yet). A
    /// generator failure aborts the process (ADR 0013 section 3.6).
    ///
    /// Visible to `linking_bundle` only: the temporary identity draws its key
    /// here, and the tests of the linking proofs draw intruder keys.
    pub(super) fn generate() -> Self {
        let mut key = Self(CurvePrivateKey::zeroed());
        random::fill(key.0.fill_in_place());
        key
    }

    /// The public half, the device key of the linking bundle, validated like
    /// any key from outside.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub(crate) fn public_key(&self) -> Result<DeviceAuthPublicKey, CryptoError> {
        let public = self.0.public_key()?;
        DeviceAuthPublicKey::from_serialized(&public.serialize()).map_err(|_| CryptoError::Internal)
    }

    /// Signs `message` with `XEdDSA`, as a device authentication key does. The
    /// caller has already put the signing domain in `message`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<DeviceAuthSignature, CryptoError> {
        let signature = self.0.sign(message)?;
        DeviceAuthSignature::from_bytes(&signature).map_err(|_| CryptoError::Internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::tests::with_planted_r;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    /// Binds the hand-written marker to the real field type, like the other
    /// secret types.
    #[test]
    fn temporary_device_key_is_zeroize_on_drop_heap_storage() {
        const _: fn(TemporaryDeviceAuthKey) -> CurvePrivateKey =
            |TemporaryDeviceAuthKey(private_key)| private_key;
        assert_zeroize_on_drop::<CurvePrivateKey>();
        assert_zeroize_on_drop::<TemporaryDeviceAuthKey>();
        assert_eq!(size_of::<TemporaryDeviceAuthKey>(), size_of::<usize>());
    }

    #[test]
    fn a_temporary_key_signs_what_its_public_half_verifies() {
        let key = TemporaryDeviceAuthKey::generate();
        let public = key.public_key().expect("public");
        let signature = key.sign(b"challenge").expect("sign");
        assert_eq!(public.verify(b"challenge", &signature), Ok(()));
        assert_eq!(
            public.verify(b"another challenge", &signature),
            Err(CryptoError::InvalidSignature)
        );
    }

    /// The temporary key is OS only: a planted hedged `R` does not reach it,
    /// and two keys differ (ADR 0013 rows 9 and 16).
    #[test]
    fn the_temporary_key_does_not_use_the_hedged_draw() {
        let r = [0x77_u8; 32];
        let (first, second) = with_planted_r(r, || {
            (
                TemporaryDeviceAuthKey::generate(),
                TemporaryDeviceAuthKey::generate(),
            )
        });
        assert!(first.0.expose().iter().any(|byte| *byte != 0));
        assert_ne!(first.0.expose(), second.0.expose());
        assert_ne!(first.0.expose(), &r);
    }
}
