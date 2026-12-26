// SPDX-License-Identifier: AGPL-3.0-only
//! The temporary device authentication key of a linking invitation (ADR 0025
//! section 2.1, ADR 0013 rows 9 and 16): made before any profile exists, so
//! with no `HK` to hedge with, from the operating system generator alone
//! through the aborting draw path.
//!
//! It is never a device's key, so it is its own type: no conversion into
//! `crate::device_auth::DeviceAuthKey` (no `From`, `Into` or field path), no
//! sealing (`local_protection::device_key_wrap` seals only a `DeviceAuthKey`,
//! and this type has no bytes getter), and one holder, the `TemporaryIdentity`
//! of the invitation; only `linking_bundle` draws one. It signs the three
//! proofs of the temporary intro queue (read, close and confirm) and gives its
//! public half to the bundle. No `Clone`, `Debug`, `Display`, `Serialize`,
//! `Default` or `PartialEq`; wiped on drop. Notes: ADR 0025 section 2.8.8,
//! `linking_bundle/temporary_device_key.rs`.

use pigeon_proto::signing_domain::{DeviceAuth, SigningDomain};
use zeroize::ZeroizeOnDrop;

use crate::device_auth::{DeviceAuthPublicKey, DeviceAuthSignature};
use crate::error::CryptoError;
use crate::error::keys_error;
use crate::random;
use crate::random::AbortingRng;
use crate::secret::Secret;
use pigeon_keys::curve::CurvePrivateKey;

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
        let mut secret = Secret::zeroed();
        random::fill(secret.fill_in_place());
        Self(CurvePrivateKey::new(secret))
    }

    /// The public half, the device key of the linking bundle, validated like
    /// any key from outside.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the derived key is not canonical, which an
    /// honest scalar never produces.
    pub(crate) fn public_key(&self) -> Result<DeviceAuthPublicKey, CryptoError> {
        let public = self.0.public_key().map_err(keys_error)?;
        DeviceAuthPublicKey::from_serialized(&public.serialize()).map_err(|_| CryptoError::Internal)
    }

    /// Signs `domain || fields` with `XEdDSA`, as a device authentication key
    /// does and under the domains of that key kind.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses to sign.
    pub(crate) fn sign(
        &self,
        domain: SigningDomain<DeviceAuth>,
        fields: &[u8],
    ) -> Result<DeviceAuthSignature, CryptoError> {
        let signature = self
            .0
            .sign(&[domain.as_bytes(), fields].concat(), &mut AbortingRng)
            .map_err(keys_error)?;
        DeviceAuthSignature::from_bytes(&signature).map_err(|_| CryptoError::Internal)
    }
}

#[cfg(test)]
mod tests {
    use pigeon_proto::mailbox_v1::{LINKING_CLOSE_DOMAIN, LINKING_CONFIRM_DOMAIN};

    use super::*;
    use crate::random::tests::with_planted_r;
    use crate::test_support::assert_zeroize_on_drop;

    /// Binds the hand-written marker to the real field type, like the other
    /// secret types.
    #[test]
    fn temporary_device_key_is_zeroize_on_drop_locked_block() {
        const _: fn(TemporaryDeviceAuthKey) -> CurvePrivateKey =
            |TemporaryDeviceAuthKey(private_key)| private_key;
        assert_zeroize_on_drop::<CurvePrivateKey>();
        assert_zeroize_on_drop::<TemporaryDeviceAuthKey>();
    }

    #[test]
    fn a_temporary_key_signs_what_its_public_half_verifies() {
        let key = TemporaryDeviceAuthKey::generate();
        let public = key.public_key().expect("public");
        let signature = key.sign(LINKING_CLOSE_DOMAIN, b"challenge").expect("sign");
        assert_eq!(
            public.verify(LINKING_CLOSE_DOMAIN, b"challenge", &signature),
            Ok(())
        );
        for (domain, fields) in [
            (LINKING_CLOSE_DOMAIN, &b"another challenge"[..]),
            (LINKING_CONFIRM_DOMAIN, b"challenge"),
        ] {
            assert_eq!(
                public.verify(domain, fields, &signature),
                Err(CryptoError::InvalidSignature)
            );
        }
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
