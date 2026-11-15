// SPDX-License-Identifier: AGPL-3.0-only
//! Byte format of a [`crate::prekeys::PublicBundle`] (crate-private).
//!
//! libsignal's `PreKeyBundle` has no serialization of its own. This fixed
//! layout lets the skeleton carry a bundle between processes (the contact
//! card of `pigeon-core`); the directory form is the signed `DeviceBundle` of
//! ADR 0014 (`crate::device_bundle`). Every field has a fixed length, so each
//! of the two total lengths is exact and any other length is refused before a
//! field is read.
//!
//! Version 2 (PS-310) makes the one-time prekey optional (ADR 0014 section
//! 2.6, "Without a one-time prekey"; libsignal accepts a bundle without one).
//! Version 1, which always carried one, is no longer read: nothing stored it.
//!
//! ```text
//! version(1)=2 | registration_id(4 BE) | device_id(1) | one_time_present(1)=0|1
//! | [one_time_prekey_id(4 BE) | one_time_prekey(33)]     only when present
//! | signed_prekey_id(4 BE) | signed_prekey(33) | signed_prekey_signature(64)
//! | kyber_prekey_id(4 BE) | kyber_prekey(1569) | kyber_prekey_signature(64)
//! | identity_key(33)
//! ```
//!
//! Every curve key goes through the canonical-form check of ADR 0001 section
//! 2.9 and the Kyber key must have the length, the type byte `0x0A` of
//! ML-KEM-1024 and reduced coefficients (`KemPublicKey`, FIPS 203 section 7.2),
//! before the bundle is built; the signatures are checked later, by libsignal, when a session is
//! started from the bundle.

use crate::device::DeviceId;
use crate::error::CryptoError;
use crate::identity::IdentityPublicKey;
use crate::keys::bundle::{
    BundleParts, KyberPart, OneTimePart, SignedPart, build as build_bundle, read as read_bundle,
};
use crate::keys::kem::KEM_PUBLIC_KEY_LEN;
use crate::keys::{CurvePublicKey, KemPublicKey, PUBLIC_KEY_LEN};
use libsignal_protocol::PreKeyBundle;

/// Format version byte.
const WIRE_VERSION: u8 = 2;
/// Presence byte of a bundle without a one-time prekey.
const ONE_TIME_ABSENT: u8 = 0;
/// Presence byte of a bundle with a one-time prekey.
const ONE_TIME_PRESENT: u8 = 1;
/// Serialized ML-KEM-1024 public key: one type byte plus 1568 key bytes.
pub(crate) const KYBER_PUBLIC_KEY_LEN: usize = KEM_PUBLIC_KEY_LEN;
/// `XEdDSA` signature length.
const SIGNATURE_LEN: usize = 64;
/// The one-time prekey part: id and key.
const ONE_TIME_LEN: usize = 4 + PUBLIC_KEY_LEN;
/// Length of a bundle without a one-time prekey, summed from the layout above.
pub(crate) const WIRE_LEN_WITHOUT_ONE_TIME: usize = 1
    + 4
    + 1
    + 1
    + (4 + PUBLIC_KEY_LEN + SIGNATURE_LEN)
    + (4 + KYBER_PUBLIC_KEY_LEN + SIGNATURE_LEN)
    + PUBLIC_KEY_LEN;
/// Length of a bundle with a one-time prekey.
pub(crate) const WIRE_LEN_WITH_ONE_TIME: usize = WIRE_LEN_WITHOUT_ONE_TIME + ONE_TIME_LEN;

/// A bundle read from bytes, with its identity key already validated.
pub(crate) struct DecodedBundle {
    pub(crate) bundle: PreKeyBundle,
    pub(crate) identity: IdentityPublicKey,
    pub(crate) device_id: DeviceId,
}

/// Serializes `bundle` in the fixed layout.
pub(crate) fn encode(bundle: &PreKeyBundle) -> Result<Vec<u8>, CryptoError> {
    let parts = read_bundle(bundle)?;
    let mut out = Vec::with_capacity(WIRE_LEN_WITH_ONE_TIME);
    out.push(WIRE_VERSION);
    out.extend_from_slice(&parts.registration_id.to_be_bytes());
    out.push(parts.device_id.get());
    match &parts.one_time {
        None => out.push(ONE_TIME_ABSENT),
        Some(one_time) => {
            out.push(ONE_TIME_PRESENT);
            out.extend_from_slice(&one_time.id.to_be_bytes());
            out.extend_from_slice(one_time.key.as_bytes());
        }
    }
    out.extend_from_slice(&parts.signed.id.to_be_bytes());
    out.extend_from_slice(parts.signed.key.as_bytes());
    out.extend_from_slice(&parts.signed.signature);
    out.extend_from_slice(&parts.kyber.id.to_be_bytes());
    out.extend_from_slice(parts.kyber.key.as_bytes());
    out.extend_from_slice(&parts.kyber.signature);
    out.extend_from_slice(parts.identity.curve_key().as_bytes());
    Ok(out)
}

/// Reads a bundle from the fixed layout.
///
/// # Errors
///
/// [`CryptoError::InvalidBundle`] for a wrong length, version or presence
/// byte, a curve key that is not canonical, or a Kyber key of the wrong length
/// or type byte.
pub(crate) fn decode(bytes: &[u8]) -> Result<DecodedBundle, CryptoError> {
    if bytes.len() != WIRE_LEN_WITHOUT_ONE_TIME && bytes.len() != WIRE_LEN_WITH_ONE_TIME {
        return Err(CryptoError::InvalidBundle);
    }
    let mut reader = Reader(bytes);
    if reader.byte()? != WIRE_VERSION {
        return Err(CryptoError::InvalidBundle);
    }
    let registration_id = reader.u32()?;
    let device_id = DeviceId::new(reader.byte()?).map_err(|_| CryptoError::InvalidBundle)?;
    let one_time = match reader.byte()? {
        ONE_TIME_ABSENT if bytes.len() == WIRE_LEN_WITHOUT_ONE_TIME => None,
        ONE_TIME_PRESENT if bytes.len() == WIRE_LEN_WITH_ONE_TIME => Some(OneTimePart {
            id: reader.u32()?,
            key: reader.public_key()?,
        }),
        _ => return Err(CryptoError::InvalidBundle),
    };
    let signed = SignedPart {
        id: reader.u32()?,
        key: reader.public_key()?,
        signature: reader.signature()?,
    };
    let kyber = KyberPart {
        id: reader.u32()?,
        key: KemPublicKey::from_serialized(reader.take(KYBER_PUBLIC_KEY_LEN)?)?,
        signature: reader.signature()?,
    };
    let identity = IdentityPublicKey::from_serialized(reader.take(PUBLIC_KEY_LEN)?)
        .map_err(|_| CryptoError::InvalidBundle)?;
    let parts = BundleParts {
        registration_id,
        device_id,
        one_time,
        signed,
        kyber,
        identity,
    };
    let bundle = build_bundle(&parts).map_err(|_| CryptoError::InvalidBundle)?;
    Ok(DecodedBundle {
        bundle,
        identity,
        device_id,
    })
}

/// A cursor over the input that never reads past the end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], CryptoError> {
        let (head, tail) = self
            .0
            .split_at_checked(length)
            .ok_or(CryptoError::InvalidBundle)?;
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, CryptoError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(CryptoError::InvalidBundle)
    }

    fn u32(&mut self) -> Result<u32, CryptoError> {
        let bytes = <[u8; 4]>::try_from(self.take(4)?).map_err(|_| CryptoError::InvalidBundle)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn public_key(&mut self) -> Result<CurvePublicKey, CryptoError> {
        CurvePublicKey::from_serialized(self.take(PUBLIC_KEY_LEN)?)
            .map_err(|_| CryptoError::InvalidBundle)
    }

    fn signature(&mut self) -> Result<[u8; SIGNATURE_LEN], CryptoError> {
        <[u8; SIGNATURE_LEN]>::try_from(self.take(SIGNATURE_LEN)?)
            .map_err(|_| CryptoError::InvalidBundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two lengths of the layout above, through the real encoder: 1778
    /// bytes without a one-time prekey, 1815 with one; any other length is
    /// refused before a field is read.
    #[test]
    fn a_bundle_of_1778_or_1815_bytes_parses_and_any_other_length_is_refused() {
        use crate::clock::tests::clock_at_millis;
        use crate::prekeys::{
            PublicBundle, generate_prekeys_with_registration_id,
            generate_static_prekeys_with_registration_id,
        };
        use crate::registration_id::RegistrationId;

        let identity = crate::mothers::seed_a()
            .expect("test seed")
            .identity()
            .expect("identity");
        let device = DeviceId::new(1).expect("valid id");
        let clock = clock_at_millis(1_700_000_000_000);
        let (without, _) = generate_static_prekeys_with_registration_id(
            &identity,
            device,
            RegistrationId::generate(),
            &clock,
        )
        .expect("prekeys");
        let (with, _) = generate_prekeys_with_registration_id(
            &identity,
            device,
            RegistrationId::generate(),
            &clock,
        )
        .expect("prekeys");
        for (bundle, length) in [(without, 1778), (with, 1815)] {
            let bytes = bundle.to_bytes().expect("bytes");
            assert_eq!(bytes.len(), length);
            assert!(PublicBundle::from_bytes(&bytes).is_ok(), "{length} bytes");
            for other in [0, length - 1, length + 1] {
                let mut changed = bytes.clone();
                changed.resize(other, 0);
                assert_eq!(
                    PublicBundle::from_bytes(&changed).err(),
                    Some(CryptoError::InvalidBundle),
                    "{other} bytes"
                );
            }
        }
    }

    /// A real serialized ML-KEM-1024 public key, from libsignal's own generator.
    fn real_kyber_key() -> Vec<u8> {
        crate::keys::test_support::real_kem_public_key_bytes()
    }

    #[test]
    fn a_kyber_key_of_the_wrong_length_is_refused() {
        let bytes = real_kyber_key();
        for length in [0, 1, KYBER_PUBLIC_KEY_LEN - 1, KYBER_PUBLIC_KEY_LEN + 1] {
            let mut changed = bytes.clone();
            changed.resize(length, 0x0A);
            assert_eq!(
                KemPublicKey::from_serialized(&changed).err(),
                Some(CryptoError::InvalidBundle),
                "length {length}"
            );
        }
    }

    /// version, registration id, device, presence, signed prekey (id, key,
    /// signature), Kyber prekey id, then the Kyber key with its type byte.
    const KYBER_KEY_AT: usize = 1 + 4 + 1 + 1 + (4 + PUBLIC_KEY_LEN + SIGNATURE_LEN) + 4;
    /// The identity's signature over the Kyber key follows the key.
    const KYBER_SIGNATURE_AT: usize = KYBER_KEY_AT + KYBER_PUBLIC_KEY_LEN;

    /// The identity of the canonical test seed and the wire bytes of a fresh
    /// static bundle of its device 1 (no one-time prekey).
    fn identity_and_bundle_bytes() -> (crate::identity::IdentityPrivateKey, Vec<u8>) {
        use crate::clock::tests::clock_at_millis;
        use crate::prekeys::generate_static_prekeys_with_registration_id;
        use crate::registration_id::RegistrationId;
        use crate::seed::Seed;

        let identity = Seed::from_provisioning(crate::test_directory::SEED_V1)
            .expect("canonical test seed")
            .identity()
            .expect("identity");
        let (public, _) = generate_static_prekeys_with_registration_id(
            &identity,
            DeviceId::new(1).expect("valid id"),
            RegistrationId::generate(),
            &clock_at_millis(1_700_000_000_000),
        )
        .expect("prekeys");
        let bytes = public.to_bytes().expect("bytes");
        assert_eq!(bytes.len(), WIRE_LEN_WITHOUT_ONE_TIME);
        (identity, bytes)
    }

    /// `bytes` with `kyber_key` in place of the Kyber key and the identity's own
    /// signature over it, so only the key differs from an honest bundle.
    fn with_signed_kyber_key(
        identity: &crate::identity::IdentityPrivateKey,
        bytes: &[u8],
        kyber_key: &[u8],
    ) -> Vec<u8> {
        let signature = identity.curve_key().sign(kyber_key).expect("signs");
        let mut changed = bytes.to_vec();
        changed[KYBER_KEY_AT..KYBER_SIGNATURE_AT].copy_from_slice(kyber_key);
        changed[KYBER_SIGNATURE_AT..KYBER_SIGNATURE_AT + SIGNATURE_LEN].copy_from_slice(&signature);
        changed
    }

    /// ADR 0012 section 4 card PQ-15, the contact-card entry point: a real
    /// round-3 `Kyber1024` prekey, signed by the bundle's own identity, is
    /// refused; the same bundle re-signed over a fresh ML-KEM-1024 key is the
    /// control.
    #[test]
    fn a_bundle_with_a_kyber1024_prekey_is_refused() {
        use crate::keys::test_support::{real_kem_public_key_bytes, real_kyber1024_pair_bytes};
        use crate::prekeys::PublicBundle;

        let (identity, bytes) = identity_and_bundle_bytes();
        assert_eq!(bytes[KYBER_KEY_AT], 0x0A);
        let control = with_signed_kyber_key(&identity, &bytes, &real_kem_public_key_bytes());
        assert!(PublicBundle::from_bytes(&control).is_ok(), "control");
        let (kyber1024, _) = real_kyber1024_pair_bytes();
        let stale = with_signed_kyber_key(&identity, &bytes, &kyber1024);
        assert_eq!(stale[KYBER_KEY_AT], 0x08);
        assert_eq!(
            PublicBundle::from_bytes(&stale).err(),
            Some(CryptoError::InvalidBundle)
        );
    }

    /// ADR 0014 amendment of PS-310, item (j): a Kyber key whose first
    /// coefficient is 3329 is a second encoding and the bundle is refused.
    #[test]
    fn a_bundle_with_an_unreduced_kyber_coefficient_is_refused() {
        use crate::prekeys::PublicBundle;

        let (_, bytes) = identity_and_bundle_bytes();
        assert_eq!(bytes[KYBER_KEY_AT], 0x0A);
        let mut changed = bytes.clone();
        changed[KYBER_KEY_AT + 1] = 0x01; // coefficient 0 = 0xD01 = 3329
        changed[KYBER_KEY_AT + 2] = (changed[KYBER_KEY_AT + 2] & 0xF0) | 0x0D;
        assert_eq!(
            PublicBundle::from_bytes(&changed).err(),
            Some(CryptoError::InvalidBundle)
        );
        assert!(PublicBundle::from_bytes(&bytes).is_ok());
    }

    #[test]
    fn the_reader_refuses_to_read_past_the_end() {
        let mut reader = Reader(&[1, 2, 3]);
        assert_eq!(reader.take(4), Err(CryptoError::InvalidBundle));
        assert_eq!(reader.take(3).expect("fits"), &[1, 2, 3]);
        assert_eq!(reader.byte(), Err(CryptoError::InvalidBundle));
    }
}
