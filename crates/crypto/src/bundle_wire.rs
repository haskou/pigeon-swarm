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
//! 2.9 and the Kyber key must have the length and the type byte `0x08` of
//! Kyber1024 (nothing else about its bytes is checked here), before the bundle
//! is built; the signatures are checked later, by libsignal, when a session is
//! started from the bundle.

use libsignal_protocol::{
    IdentityKey, KyberPreKeyId, PreKeyBundle, PreKeyId, PublicKey, SignedPreKeyId, kem,
};
use pigeon_proto::directory::limits::KYBER_1024_KEY_TYPE;

use crate::curve_key::{self, PUBLIC_KEY_LEN};
use crate::device::DeviceId;
use crate::error::{CryptoError, internal};
use crate::identity::IdentityPublicKey;

/// Format version byte.
const WIRE_VERSION: u8 = 2;
/// Presence byte of a bundle without a one-time prekey.
const ONE_TIME_ABSENT: u8 = 0;
/// Presence byte of a bundle with a one-time prekey.
const ONE_TIME_PRESENT: u8 = 1;
/// Serialized Kyber1024 public key: one type byte plus 1568 key bytes.
pub(crate) const KYBER_PUBLIC_KEY_LEN: usize = 1569;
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
    let one_time = match (
        bundle.pre_key_id().map_err(internal)?,
        bundle.pre_key_public().map_err(internal)?,
    ) {
        (Some(id), Some(key)) => Some((id, key)),
        (None, None) => None,
        _ => return Err(CryptoError::Internal),
    };
    let device = u8::try_from(u32::from(bundle.device_id().map_err(internal)?))
        .map_err(|_| CryptoError::Internal)?;

    let mut out = Vec::with_capacity(WIRE_LEN_WITH_ONE_TIME);
    out.push(WIRE_VERSION);
    out.extend_from_slice(&bundle.registration_id().map_err(internal)?.to_be_bytes());
    out.push(device);
    match one_time {
        None => out.push(ONE_TIME_ABSENT),
        Some((id, key)) => {
            out.push(ONE_TIME_PRESENT);
            out.extend_from_slice(&u32::from(id).to_be_bytes());
            out.extend_from_slice(&key.serialize());
        }
    }
    out.extend_from_slice(&u32::from(bundle.signed_pre_key_id().map_err(internal)?).to_be_bytes());
    out.extend_from_slice(
        &bundle
            .signed_pre_key_public()
            .map_err(internal)?
            .serialize(),
    );
    out.extend_from_slice(bundle.signed_pre_key_signature().map_err(internal)?);
    out.extend_from_slice(&u32::from(bundle.kyber_pre_key_id().map_err(internal)?).to_be_bytes());
    out.extend_from_slice(&bundle.kyber_pre_key_public().map_err(internal)?.serialize());
    out.extend_from_slice(bundle.kyber_pre_key_signature().map_err(internal)?);
    out.extend_from_slice(&bundle.identity_key().map_err(internal)?.serialize());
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
        ONE_TIME_PRESENT if bytes.len() == WIRE_LEN_WITH_ONE_TIME => {
            Some((PreKeyId::from(reader.u32()?), reader.public_key()?))
        }
        _ => return Err(CryptoError::InvalidBundle),
    };
    let signed_id = SignedPreKeyId::from(reader.u32()?);
    let signed_key = reader.public_key()?;
    let signed_signature = reader.take(SIGNATURE_LEN)?.to_vec();
    let kyber_id = KyberPreKeyId::from(reader.u32()?);
    let kyber_key = kyber_public_key(reader.take(KYBER_PUBLIC_KEY_LEN)?)?;
    let kyber_signature = reader.take(SIGNATURE_LEN)?.to_vec();
    let identity = IdentityPublicKey::from_serialized(reader.take(PUBLIC_KEY_LEN)?)
        .map_err(|_| CryptoError::InvalidBundle)?;

    let identity_key = identity
        .to_libsignal()
        .map(IdentityKey::new)
        .map_err(|_| CryptoError::InvalidBundle)?;
    let bundle = PreKeyBundle::new(
        registration_id,
        device_id.to_libsignal()?,
        one_time,
        signed_id,
        signed_key,
        signed_signature,
        kyber_id,
        kyber_key,
        kyber_signature,
        identity_key,
    )
    .map_err(|_| CryptoError::InvalidBundle)?;
    Ok(DecodedBundle {
        bundle,
        identity,
        device_id,
    })
}

/// A serialized Kyber1024 public key: exactly 1569 bytes whose first byte is
/// the type byte `0x08` (Kyber1024 of NIST round 3, the only KEM type on the
/// allow-list of ADR 0012 V8), then read by libsignal.
///
/// The allow-list is checked here, before libsignal, so it holds whatever
/// libsignal features are compiled in: with its `mlkem1024` feature libsignal
/// would also read type `0x0A` (ML-KEM-1024, the same length), which a bundle
/// of this version must not carry.
///
/// What is checked is the type byte and the length, and no more: libsignal
/// (`b2a5c30`, `kem.rs` `Key::deserialize`) keeps the key bytes as they came
/// and checks nothing about the coefficients, so a key that decodes to the same
/// bytes can still be a value no Kyber key generation makes. Such a key is
/// stopped by the prekey signature, which covers its exact bytes, not by this
/// parser. A coefficient range check is a follow-up (ADR 0014, amendment of
/// PS-310, item (j)).
pub(crate) fn kyber_public_key(bytes: &[u8]) -> Result<kem::PublicKey, CryptoError> {
    check_kyber_key_form(bytes)?;
    kem::PublicKey::deserialize(bytes).map_err(|_| CryptoError::InvalidBundle)
}

/// The length and type-byte rules of [`kyber_public_key`], on their own so
/// that a test can show the type byte is refused without libsignal's help.
fn check_kyber_key_form(bytes: &[u8]) -> Result<(), CryptoError> {
    if bytes.len() == KYBER_PUBLIC_KEY_LEN && bytes.first() == Some(&KYBER_1024_KEY_TYPE) {
        Ok(())
    } else {
        Err(CryptoError::InvalidBundle)
    }
}

/// A serialized curve key in canonical form (ADR 0001 section 2.9), as
/// libsignal's type.
pub(crate) fn curve_public_key(bytes: &[u8]) -> Result<PublicKey, CryptoError> {
    let canonical =
        curve_key::validate_public_key(bytes).map_err(|_| CryptoError::InvalidBundle)?;
    curve_key::to_libsignal(&canonical).map_err(|_| CryptoError::InvalidBundle)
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

    fn public_key(&mut self) -> Result<PublicKey, CryptoError> {
        curve_public_key(self.take(PUBLIC_KEY_LEN)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_summed_lengths_match_the_documented_layout() {
        assert_eq!(WIRE_LEN_WITHOUT_ONE_TIME, 1778);
        assert_eq!(WIRE_LEN_WITH_ONE_TIME, 1815);
    }

    /// A real serialized Kyber1024 public key, from libsignal's own generator.
    fn real_kyber_key() -> Vec<u8> {
        use crate::clock::tests::clock_at_millis;
        use crate::device::DeviceId;
        use crate::prekeys::generate_static_prekeys_with_registration_id;
        use crate::registration_id::RegistrationId;
        use crate::seed::Seed;

        let seed =
            Seed::from_provisioning(crate::test_directory::SEED_V1).expect("canonical test seed");
        let identity = seed.identity().expect("identity");
        let (public, _private) = generate_static_prekeys_with_registration_id(
            &identity,
            DeviceId::new(1).expect("valid id"),
            RegistrationId::generate(),
            &clock_at_millis(1_700_000_000_000),
        )
        .expect("prekeys");
        let key = public
            .bundle
            .kyber_pre_key_public()
            .expect("has a kyber key")
            .serialize();
        key.to_vec()
    }

    #[test]
    fn a_real_kyber_key_is_accepted_and_keeps_its_bytes() {
        let bytes = real_kyber_key();
        assert_eq!(bytes.len(), KYBER_PUBLIC_KEY_LEN);
        assert_eq!(bytes[0], KYBER_1024_KEY_TYPE);
        let key = kyber_public_key(&bytes).expect("a real key parses");
        assert_eq!(&*key.serialize(), bytes.as_slice());
    }

    /// ADR 0012 V8: only `0x08` is on the list. The type byte is refused by our
    /// own check (`check_kyber_key_form`), so this does not depend on whether
    /// libsignal was built with its `mlkem1024` feature, which would read
    /// `0x0A` (the same 1569-byte length).
    #[test]
    fn every_kem_type_byte_but_kyber1024_is_refused_before_libsignal_is_asked() {
        let bytes = real_kyber_key();
        for type_byte in (0..=u8::MAX).filter(|byte| *byte != KYBER_1024_KEY_TYPE) {
            let mut changed = bytes.clone();
            changed[0] = type_byte;
            assert_eq!(
                check_kyber_key_form(&changed),
                Err(CryptoError::InvalidBundle),
                "type byte {type_byte:#04x}"
            );
            assert_eq!(
                kyber_public_key(&changed).err(),
                Some(CryptoError::InvalidBundle),
                "type byte {type_byte:#04x}"
            );
        }
        assert_eq!(check_kyber_key_form(&bytes), Ok(()));
    }

    #[test]
    fn a_kyber_key_of_the_wrong_length_is_refused() {
        let bytes = real_kyber_key();
        for length in [0, 1, KYBER_PUBLIC_KEY_LEN - 1, KYBER_PUBLIC_KEY_LEN + 1] {
            let mut changed = bytes.clone();
            changed.resize(length, KYBER_1024_KEY_TYPE);
            assert_eq!(
                kyber_public_key(&changed).err(),
                Some(CryptoError::InvalidBundle),
                "length {length}"
            );
        }
    }

    /// States what the parser does not do, so no document can claim it does:
    /// libsignal keeps the key bytes as they came, so a changed body byte
    /// parses. The prekey signature (which covers the exact bytes) is what
    /// stops such a key.
    #[test]
    fn the_parser_checks_only_the_type_byte_and_the_length() {
        let mut bytes = real_kyber_key();
        bytes[1 + 700] ^= 0xFF;
        let key = kyber_public_key(&bytes).expect("the body is not inspected");
        assert_eq!(&*key.serialize(), bytes.as_slice());
    }

    #[test]
    fn the_reader_refuses_to_read_past_the_end() {
        let mut reader = Reader(&[1, 2, 3]);
        assert_eq!(reader.take(4), Err(CryptoError::InvalidBundle));
        assert_eq!(reader.take(3).expect("fits"), &[1, 2, 3]);
        assert_eq!(reader.byte(), Err(CryptoError::InvalidBundle));
    }
}
