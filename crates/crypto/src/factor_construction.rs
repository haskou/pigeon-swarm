// SPDX-License-Identifier: AGPL-3.0-only
//! One construction per kind (ADR 0008 section 2.8 rule 4): the hardware
//! input `crypto` computes, the raw output length and the HKDF label.
//!
//! Every string here is registered in ADR 0001 section 2.3 [A4] (amendment
//! [A7]) and in `pigeon_proto::signing_domains`.

use p256::NistP256;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::hash2curve::GroupDigest as _;
use pigeon_platform::keystore::{FactorKind, HardwareInput};
use sha2::{Digest as _, Sha256};

use crate::factor::FactorError;

/// Length of a SEC1 uncompressed P-256 point: `0x04 ‖ x ‖ y`.
pub(crate) const PEER_POINT_LEN: usize = 65;
/// The SEC1 tag of an uncompressed point.
const UNCOMPRESSED_TAG: u8 = 0x04;
/// The raw output of the ECDH kinds (the 32-byte x-coordinate), of
/// `linux-tpm` (HMAC-SHA256) and of `os-keychain` (the stored value).
const RAW_LENGTH_32: usize = 32;
/// The raw output of `windows-tpm-rsa`: an RSA-2048 signature.
const RAW_LENGTH_RSA_2048: usize = 256;

/// RFC 9380 DST of the `macos-se` peer point (ADR 0008 section 2.8).
pub(crate) const MACOS_SE_PEER_DST: &[u8] = b"pigeon.factor.macos-se.peer.v1";
/// RFC 9380 DST of the `windows-tpm` peer point (ADR 0008 section 2.8).
pub(crate) const WINDOWS_TPM_PEER_DST: &[u8] = b"pigeon.factor.windows-tpm.peer.v1";
/// The fixed `TPM2_HMAC` message of `linux-tpm`: 32 ASCII bytes (ADR 0008
/// section 2.4).
pub(crate) const LINUX_TPM_INPUT: &[u8; 32] = b"pigeon.factor.linux-tpm.input.v1";
/// The fixed message whose SHA-256 the `windows-tpm-rsa` key signs (ADR 0008
/// section 2.8).
pub(crate) const WINDOWS_TPM_RSA_INPUT: &[u8] = b"pigeon.factor.windows-tpm-rsa.input.v1";

/// HKDF `info` of each kind (ADR 0008 section 2.8).
const LABEL_MACOS_SE: &[u8] = b"pigeon.factor.macos-se.v1";
const LABEL_WINDOWS_TPM: &[u8] = b"pigeon.factor.windows-tpm.v1";
const LABEL_WINDOWS_TPM_RSA: &[u8] = b"pigeon.factor.windows-tpm-rsa.v1";
const LABEL_LINUX_TPM: &[u8] = b"pigeon.factor.linux-tpm.v1";
const LABEL_OS_KEYCHAIN: &[u8] = b"pigeon.factor.os-keychain.v1";

/// How a kind's hardware input is made.
#[derive(Clone, Copy)]
enum InputRecipe {
    /// `hash_to_curve(msg = empty, DST)`, SEC1 uncompressed.
    PeerPointFrom(&'static [u8]),
    /// A fixed 32-byte HMAC message.
    HmacMessage(&'static [u8; 32]),
    /// The SHA-256 of a fixed message.
    RsaDigestOf(&'static [u8]),
    /// T1: no input.
    Stored,
}

/// The construction of one kind.
#[derive(Clone, Copy)]
pub(super) struct Construction {
    recipe: InputRecipe,
    /// The exact length the adapter must write.
    pub(super) raw_length: usize,
    /// The HKDF `info` of the factor.
    pub(super) label: &'static [u8],
}

impl Construction {
    /// The construction of `kind`; `None` for `none` (no factor, no adapter)
    /// and for any kind this build does not know.
    pub(super) const fn of(kind: FactorKind) -> Option<Self> {
        let (recipe, raw_length, label) = match kind {
            FactorKind::MacosSe => (
                InputRecipe::PeerPointFrom(MACOS_SE_PEER_DST),
                RAW_LENGTH_32,
                LABEL_MACOS_SE,
            ),
            FactorKind::WindowsTpm => (
                InputRecipe::PeerPointFrom(WINDOWS_TPM_PEER_DST),
                RAW_LENGTH_32,
                LABEL_WINDOWS_TPM,
            ),
            FactorKind::WindowsTpmRsa => (
                InputRecipe::RsaDigestOf(WINDOWS_TPM_RSA_INPUT),
                RAW_LENGTH_RSA_2048,
                LABEL_WINDOWS_TPM_RSA,
            ),
            FactorKind::LinuxTpm => (
                InputRecipe::HmacMessage(LINUX_TPM_INPUT),
                RAW_LENGTH_32,
                LABEL_LINUX_TPM,
            ),
            FactorKind::OsKeychain => (InputRecipe::Stored, RAW_LENGTH_32, LABEL_OS_KEYCHAIN),
            _ => return None,
        };
        Some(Self {
            recipe,
            raw_length,
            label,
        })
    }

    /// Computes the hardware input now (ADR 0008 section 2.8 rule 3: never
    /// stored, never read from disk).
    pub(super) fn prepare_input(self) -> Result<PreparedInput, FactorError> {
        Ok(match self.recipe {
            InputRecipe::PeerPointFrom(dst) => PreparedInput::EcdhPeer(peer_point(dst)?),
            InputRecipe::HmacMessage(message) => PreparedInput::HmacMessage(message),
            InputRecipe::RsaDigestOf(message) => {
                PreparedInput::RsaDigest(Sha256::digest(message).into())
            }
            InputRecipe::Stored => PreparedInput::Stored,
        })
    }
}

/// A computed hardware input, owned for the duration of one adapter call.
pub(super) enum PreparedInput {
    EcdhPeer([u8; PEER_POINT_LEN]),
    HmacMessage(&'static [u8; 32]),
    RsaDigest([u8; 32]),
    Stored,
}

impl PreparedInput {
    /// The borrowed form the port takes.
    pub(super) fn as_hardware_input(&self) -> HardwareInput<'_> {
        match self {
            Self::EcdhPeer(point) => HardwareInput::EcdhPeer(point),
            Self::HmacMessage(message) => HardwareInput::HmacMessage(message),
            Self::RsaDigest(digest) => HardwareInput::RsaDigest(digest),
            Self::Stored => HardwareInput::Stored,
        }
    }
}

/// The peer point of an ECDH kind: RFC 9380 `hash_to_curve` with the suite
/// `P256_XMD:SHA-256_SSWU_RO_` over the empty message and `dst`, encoded SEC1
/// uncompressed (ADR 0008 section 2.8). No discrete logarithm of it is known,
/// so no peer private key exists anywhere.
///
/// The encoding is checked before use: exactly 65 bytes with the
/// uncompressed tag (the identity would encode as one byte and is refused).
pub(crate) fn peer_point(dst: &[u8]) -> Result<[u8; PEER_POINT_LEN], FactorError> {
    let empty_message: &[u8] = &[];
    let point =
        NistP256::hash_from_bytes(&[empty_message], &[dst]).map_err(|_| FactorError::Internal)?;
    let encoded = point.to_affine().to_sec1_point(false);
    let bytes: [u8; PEER_POINT_LEN] = encoded
        .as_bytes()
        .try_into()
        .map_err(|_| FactorError::Internal)?;
    if bytes[0] == UNCOMPRESSED_TAG {
        Ok(bytes)
    } else {
        Err(FactorError::Internal)
    }
}
