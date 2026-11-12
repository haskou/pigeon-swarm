// SPDX-License-Identifier: AGPL-3.0-only
//! The byte layout of a wrapped root key (spec §3.3; ADR 0002 sections 2.3,
//! 2.5, 2.6; ADR 0008 section 2.9, which leaves the offsets to this card).
//!
//! ```text
//! password modes (password and factor, password only), 94 bytes:
//!   0   1  format version = 1
//!   1   1  mode            0x01 password and factor, 0x03 password only
//!   2   1  factor kind     ADR 0008 section 2.8 (0x20 for password only)
//!   3   1  flags           bit 0 = pinned (ADR 0002 section 2.5); other bits 0
//!   4  30  KDF header      ADR 0002 section 2.3
//!  34  12  AES-GCM nonce   fresh per wrap
//!  46  48  sealed root key (32) ‖ GCM tag (16)
//! no-password mode (desktop, kinds 0x01-0x03 with presence enforced), 80 bytes:
//!   0   4  version, mode 0x02, kind, flags (must be 0)
//!   4  16  HKDF salt       fresh per wrap (ADR 0002 section 2.6)
//!  20  12  nonce
//!  32  48  sealed root key ‖ tag
//! AAD = KDF header (or salt) ‖ version ‖ mode ‖ kind ‖ flags
//! ```
//!
//! The KDF header is the first part of the AAD, as ADR 0002 section 2.3 says;
//! the mode, the kind and the pinned flag follow, so an edit of any of them
//! fails the GCM check. The cleartext copies are read before the tag is
//! verified only to choose the derivation; `pinned` is used only after the tag
//! verified (ADR 0002 section 2.5). Every length is fixed by the mode byte, so
//! one wrap has exactly one encoding and nothing is parsed past a fixed size.

use super::mode::{FactorKindId, Mode};
use crate::error::LocalProtectionError;
use crate::kdf::cost::{KdfCost, PasswordHeader};
use crate::kdf::header::{HEADER_LEN, SALT_LEN};

/// The newest format version: the one the writer writes and the highest the
/// reader accepts (ADR 0012 AG4, row V4).
pub(crate) const FORMAT_VERSION: u8 = 1;
/// The floor of the reader: the lowest format version it accepts. It only
/// goes up, by a decision-log row and a release note (ADR 0012 AG3). The
/// coexistence window of v1 is `[1, 1]`.
pub(crate) const MIN_FORMAT_VERSION: u8 = 1;
// A wrap does not store its version byte: `preamble_bytes` writes `FORMAT_VERSION`
// back. With a floor below the newest version, `decode` would accept a record that
// `encode` does not reproduce, so one value would have two encodings (security-lead
// SL-PS841 finding F2, card PS-863). A second version needs a stored byte first.
const _: () = assert!(MIN_FORMAT_VERSION == FORMAT_VERSION);
/// Bit 0 of the flags byte: the user re-wrapped at the floor on purpose.
const FLAG_PINNED: u8 = 0b0000_0001;
/// AES-GCM nonce length.
pub(crate) const NONCE_LEN: usize = 12;
/// Root key length (spec §3.3: 256 random bits).
pub(crate) const ROOT_KEY_LEN: usize = 32;
/// AES-GCM tag length.
pub(crate) const TAG_LEN: usize = 16;
/// Sealed root key plus tag.
pub(crate) const SEALED_LEN: usize = ROOT_KEY_LEN + TAG_LEN;
/// Version, mode, kind, flags.
pub(crate) const PREAMBLE_LEN: usize = 4;
/// Length of a password-mode wrap.
pub(crate) const PASSWORD_WRAP_LEN: usize = PREAMBLE_LEN + HEADER_LEN + NONCE_LEN + SEALED_LEN;
/// Length of a no-password wrap.
pub(crate) const NO_PASSWORD_WRAP_LEN: usize = PREAMBLE_LEN + SALT_LEN + NONCE_LEN + SEALED_LEN;
/// The longest AAD (password modes).
pub(crate) const MAX_AAD_LEN: usize = HEADER_LEN + PREAMBLE_LEN;

/// What derives the wrap key: the Argon2 header, or the HKDF salt of the
/// no-password mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeySource {
    /// Password modes: the KDF header, read or written by a cost policy.
    Password(PasswordHeader),
    /// No-password mode: the per-wrap HKDF salt.
    NoPassword([u8; SALT_LEN]),
}

/// A structurally valid wrap. Not secret: the root key in it is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Wrap {
    pub(crate) mode: Mode,
    pub(crate) kind: FactorKindId,
    pub(crate) pinned: bool,
    pub(crate) key_source: KeySource,
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) sealed: [u8; SEALED_LEN],
}

impl Wrap {
    /// Strict read under the product cost policy: [`Wrap::decode_with_cost`]
    /// with [`KdfCost::PRODUCTION`].
    ///
    /// # Errors
    ///
    /// As [`Wrap::decode_with_cost`].
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        Self::decode_with_cost(bytes, KdfCost::PRODUCTION)
    }

    /// Strict read: a version inside `[MIN_FORMAT_VERSION, FORMAT_VERSION]`,
    /// exact length for the mode, known mode, kind and flags, and a KDF header
    /// inside the reader window of `cost`. No derivation.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::FormatVersionBelowFloor`] or
    /// [`LocalProtectionError::FormatVersionUnknown`] (checked first),
    /// [`LocalProtectionError::Malformed`] for any structural fault, and the
    /// header's own error (as [`LocalProtectionError::Kdf`]) for a KDF header
    /// outside the window.
    pub(crate) fn decode_with_cost(
        bytes: &[u8],
        cost: KdfCost,
    ) -> Result<Self, LocalProtectionError> {
        let [version, mode, kind, flags, ..] = *bytes else {
            return Err(LocalProtectionError::Malformed);
        };
        check_version(version)?;
        let mode = Mode::from_byte(mode).ok_or(LocalProtectionError::Malformed)?;
        let kind = FactorKindId::from_byte(kind).ok_or(LocalProtectionError::Malformed)?;
        let pinned = decode_flags(mode, flags)?;
        let expected_len = match mode {
            Mode::NoPassword => NO_PASSWORD_WRAP_LEN,
            Mode::PasswordAndFactor | Mode::PasswordOnly => PASSWORD_WRAP_LEN,
        };
        if bytes.len() != expected_len {
            return Err(LocalProtectionError::Malformed);
        }
        let body = &bytes[PREAMBLE_LEN..];
        let (key_source, rest) = match mode {
            Mode::NoPassword => {
                let (salt, rest) = body.split_at(SALT_LEN);
                (KeySource::NoPassword(to_array(salt)?), rest)
            }
            Mode::PasswordAndFactor | Mode::PasswordOnly => {
                let (header, rest) = body.split_at(HEADER_LEN);
                let header = cost
                    .read_header(header)
                    .map_err(crate::kdf::KdfError::from)?;
                (KeySource::Password(header), rest)
            }
        };
        let (nonce, sealed) = rest.split_at(NONCE_LEN);
        Ok(Self {
            mode,
            kind,
            pinned,
            key_source,
            nonce: to_array(nonce)?,
            sealed: to_array(sealed)?,
        })
    }

    /// The canonical bytes; `decode(encode(w)) == w`.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(PASSWORD_WRAP_LEN);
        bytes.extend_from_slice(&self.preamble());
        match &self.key_source {
            KeySource::Password(header) => bytes.extend_from_slice(header.bytes()),
            KeySource::NoPassword(salt) => bytes.extend_from_slice(salt),
        }
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.sealed);
        bytes
    }

    /// The AES-GCM associated data: key source first, then the preamble.
    pub(crate) fn aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(MAX_AAD_LEN);
        match &self.key_source {
            KeySource::Password(header) => aad.extend_from_slice(header.bytes()),
            KeySource::NoPassword(salt) => aad.extend_from_slice(salt),
        }
        aad.extend_from_slice(&self.preamble());
        aad
    }

    fn preamble(&self) -> [u8; PREAMBLE_LEN] {
        preamble_bytes(self.mode, self.kind, self.pinned)
    }
}

/// The 4 preamble bytes of a wrap: version, mode, kind, flags. Also the
/// `context` of its hedged salt (ADR 0013 row 5), drawn before the wrap exists.
pub(crate) fn preamble_bytes(mode: Mode, kind: FactorKindId, pinned: bool) -> [u8; PREAMBLE_LEN] {
    let flags = if pinned { FLAG_PINNED } else { 0 };
    [FORMAT_VERSION, mode.byte(), kind.byte(), flags]
}

/// The format version must lie in `[MIN_FORMAT_VERSION, FORMAT_VERSION]`
/// (ADR 0012 row V4). Checked first, on the one cleartext byte, so a wrap of
/// another version reaches no parser, no KDF and no AEAD.
fn check_version(version: u8) -> Result<(), LocalProtectionError> {
    if version < MIN_FORMAT_VERSION {
        Err(LocalProtectionError::FormatVersionBelowFloor)
    } else if version > FORMAT_VERSION {
        Err(LocalProtectionError::FormatVersionUnknown)
    } else {
        Ok(())
    }
}

/// `pinned` from the flags byte. Unknown bits, and a pinned flag on the
/// no-password mode (which has no Argon2 parameters to pin), are malformed:
/// the flag is never defaulted (ADR 0002 section 2.5).
fn decode_flags(mode: Mode, flags: u8) -> Result<bool, LocalProtectionError> {
    match (mode, flags) {
        (_, 0) => Ok(false),
        (Mode::PasswordAndFactor | Mode::PasswordOnly, FLAG_PINNED) => Ok(true),
        _ => Err(LocalProtectionError::Malformed),
    }
}

fn to_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], LocalProtectionError> {
    bytes
        .try_into()
        .map_err(|_| LocalProtectionError::Malformed)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::kdf::header::{MEMORY_CAP_KIB, MEMORY_FLOOR_KIB, MEMORY_STEP_KIB};
    use crate::kdf::{HeaderError, KdfError};

    fn header() -> PasswordHeader {
        KdfCost::PRODUCTION
            .write_header(262_144, [7; SALT_LEN])
            .expect("floor")
    }

    fn password_only(pinned: bool) -> Wrap {
        Wrap {
            mode: Mode::PasswordOnly,
            kind: FactorKindId::NONE,
            pinned,
            key_source: KeySource::Password(header()),
            nonce: [1; NONCE_LEN],
            sealed: [2; SEALED_LEN],
        }
    }

    fn no_password() -> Wrap {
        Wrap {
            mode: Mode::NoPassword,
            kind: FactorKindId::from_byte(0x01).expect("macos-se"),
            pinned: false,
            key_source: KeySource::NoPassword([9; SALT_LEN]),
            nonce: [1; NONCE_LEN],
            sealed: [2; SEALED_LEN],
        }
    }

    #[test]
    fn a_wrap_round_trips_with_its_fixed_length() {
        for wrap in [password_only(false), password_only(true), no_password()] {
            let bytes = wrap.encode();
            let expected = if wrap.mode == Mode::NoPassword {
                80
            } else {
                94
            };
            assert_eq!(bytes.len(), expected);
            assert_eq!(Wrap::decode(&bytes), Ok(wrap));
        }
    }

    #[test]
    fn the_offsets_are_the_documented_ones() {
        let bytes = password_only(true).encode();
        assert_eq!(&bytes[..4], &[1, 0x03, 0x20, 0x01]);
        assert_eq!(&bytes[4..34], header().bytes());
        assert_eq!(&bytes[34..46], &[1; NONCE_LEN]);
        assert_eq!(&bytes[46..], &[2; SEALED_LEN]);
        let bytes = no_password().encode();
        assert_eq!(&bytes[..4], &[1, 0x02, 0x01, 0x00]);
        assert_eq!(&bytes[4..20], &[9; SALT_LEN]);
    }

    /// ADR 0002 follow-up 2: the per-wrap salt, the mode, the kind and the
    /// `pinned` flag are inside the AAD, and the header comes first.
    #[test]
    fn the_aad_starts_with_the_header_and_covers_mode_kind_flags_and_salt() {
        let wrap = password_only(true);
        let aad = wrap.aad();
        assert_eq!(&aad[..30], header().bytes());
        assert_eq!(&aad[30..], &[1, 0x03, 0x20, 0x01]);
        assert_ne!(aad, password_only(false).aad());
        let aad = no_password().aad();
        assert_eq!(&aad[..16], &[9; SALT_LEN]);
        assert_eq!(&aad[16..], &[1, 0x02, 0x01, 0x00]);
    }

    #[test]
    fn structural_faults_are_malformed() {
        let good = password_only(false).encode();
        let mut cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            good[..3].to_vec(),
            good[..93].to_vec(),
            [good.as_slice(), &[0]].concat(),
        ];
        for (offset, value) in [
            (1, 0),
            (1, 4),
            (2, 0),
            (2, 0x05),
            (2, 0x11),
            (3, 0x02),
            (3, 0x80),
        ] {
            let mut bytes = good.clone();
            bytes[offset] = value;
            cases.push(bytes);
        }
        // A pinned no-password wrap has nothing to pin.
        let mut bytes = no_password().encode();
        bytes[3] = 0x01;
        cases.push(bytes);
        // A no-password mode byte on a 94-byte wrap.
        let mut bytes = good.clone();
        bytes[1] = 0x02;
        cases.push(bytes);
        for bytes in cases {
            assert_eq!(
                Wrap::decode(&bytes),
                Err(LocalProtectionError::Malformed),
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn a_version_below_the_floor_is_refused_first_whatever_follows() {
        let mut bytes = password_only(false).encode();
        bytes[0] = 0;
        bytes[1] = 0xff; // a bad mode must not be reported instead
        assert_eq!(
            Wrap::decode(&bytes),
            Err(LocalProtectionError::FormatVersionBelowFloor)
        );
        assert_eq!(
            Wrap::decode(&[0]),
            Err(LocalProtectionError::Malformed),
            "a wrap too short to carry its preamble is malformed"
        );
        assert_eq!(
            Wrap::decode(&[0, 3, 0x20, 0]),
            Err(LocalProtectionError::FormatVersionBelowFloor)
        );
    }

    #[test]
    fn a_version_above_the_newest_is_refused_first_whatever_follows() {
        for version in [FORMAT_VERSION + 1, 2, 0x7f, 0xff] {
            let mut bytes = password_only(false).encode();
            bytes[0] = version;
            bytes[1] = 0xff;
            assert_eq!(
                Wrap::decode(&bytes),
                Err(LocalProtectionError::FormatVersionUnknown),
                "version {version}"
            );
        }
    }

    #[test]
    fn a_header_outside_the_window_is_refused_before_any_work() {
        let mut bytes = password_only(false).encode();
        bytes[4 + 6] = 4; // t = 4
        assert_eq!(
            Wrap::decode(&bytes),
            Err(LocalProtectionError::Kdf(KdfError::Header(
                HeaderError::TimeNotFixed
            )))
        );
    }

    /// A well-formed record of every shape: every mode and kind the reader
    /// accepts, the pinned flag where it exists, the whole memory window, any salt,
    /// nonce and sealed bytes.
    fn accepted_record() -> impl Strategy<Value = Vec<u8>> {
        (
            prop::sample::select(vec![
                Mode::PasswordAndFactor,
                Mode::NoPassword,
                Mode::PasswordOnly,
            ]),
            prop::sample::select(vec![0x01_u8, 0x02, 0x03, 0x04, 0x10, 0x20]),
            any::<bool>(),
            0..=(MEMORY_CAP_KIB - MEMORY_FLOOR_KIB) / MEMORY_STEP_KIB,
            any::<[u8; SALT_LEN]>(),
            any::<[u8; NONCE_LEN]>(),
            prop::collection::vec(any::<u8>(), SEALED_LEN),
        )
            .prop_map(|(mode, kind, pinned, step, salt, nonce, sealed)| {
                let key_source = if mode.takes_password() {
                    let memory_kib = MEMORY_FLOOR_KIB + step * MEMORY_STEP_KIB;
                    KeySource::Password(
                        KdfCost::PRODUCTION
                            .write_header(memory_kib, salt)
                            .expect("window"),
                    )
                } else {
                    KeySource::NoPassword(salt)
                };
                Wrap {
                    mode,
                    kind: FactorKindId::from_byte(kind).expect("listed kind"),
                    pinned: pinned && mode.takes_password(),
                    key_source,
                    nonce,
                    sealed: sealed.try_into().expect("exact length"),
                }
                .encode()
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        /// One value has one encoding (card PS-863, from PS-850): a record the
        /// reader accepts is exactly what the writer writes for the value read.
        /// Every value of every byte is tried, so an accepted variant of a version
        /// or flags byte cannot be missed by chance.
        #[test]
        fn every_accepted_wrap_encodes_back_to_the_same_bytes(record in accepted_record()) {
            let read = Wrap::decode(&record);
            prop_assert!(read.is_ok(), "the generator gives accepted records");
            prop_assert_eq!(read.map(|wrap| wrap.encode()), Ok(record.clone()));
            for position in 0..record.len() {
                for value in u8::MIN..=u8::MAX {
                    let mut edited = record.clone();
                    edited[position] = value;
                    if let Ok(wrap) = Wrap::decode(&edited) {
                        prop_assert_eq!(wrap.encode(), edited);
                    }
                }
            }
        }

        /// Any bytes at all, of the two record lengths and others.
        #[test]
        fn arbitrary_bytes_never_decode_to_a_wrap_of_another_encoding(
            bytes in prop::collection::vec(any::<u8>(), 0..=PASSWORD_WRAP_LEN + 1)
        ) {
            if let Ok(wrap) = Wrap::decode(&bytes) {
                prop_assert_eq!(wrap.encode(), bytes);
            }
        }
    }
}
