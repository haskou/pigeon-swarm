// SPDX-License-Identifier: AGPL-3.0-only
//! One construction per kind (ADR 0008 section 2.8 rule 4): the hardware
//! input `crypto` computes. The raw output length and the HKDF label of each
//! kind are rows of `pigeon_crypto_primitives::factor`.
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
/// RFC 9380 DST of the `macos-se-hybrid` peer point (ADR 0008 section 2.8).
const MACOS_SE_HYBRID_PEER_DST: &[u8] = b"pigeon.factor.macos-se-hybrid.peer.v1";
/// RFC 9380 DST of the `windows-tpm` peer point (ADR 0008 section 2.8).
pub(crate) const WINDOWS_TPM_PEER_DST: &[u8] = b"pigeon.factor.windows-tpm.peer.v1";
/// The fixed `TPM2_HMAC` message of `linux-tpm`: 32 ASCII bytes (ADR 0008
/// section 2.4).
pub(crate) const LINUX_TPM_INPUT: &[u8; 32] = b"pigeon.factor.linux-tpm.input.v1";
/// The fixed message whose SHA-256 the `windows-tpm-rsa` key signs (ADR 0008
/// section 2.8).
pub(crate) const WINDOWS_TPM_RSA_INPUT: &[u8] = b"pigeon.factor.windows-tpm-rsa.input.v1";

/// The DST of the peer point of a hybrid `kind`, whose factor needs the P-256
/// result with that point and an ML-KEM-1024 result; `None` for every other
/// kind. The one table that says which kinds are hybrid.
pub(super) const fn hybrid_peer_dst(kind: FactorKind) -> Option<&'static [u8]> {
    match kind {
        FactorKind::MacosSeHybrid => Some(MACOS_SE_HYBRID_PEER_DST),
        _ => None,
    }
}

/// The peer point of a hybrid `kind`, computed now; `None` for every other kind.
pub(super) fn hybrid_peer_point(
    kind: FactorKind,
) -> Result<Option<[u8; PEER_POINT_LEN]>, FactorError> {
    hybrid_peer_dst(kind).map(peer_point).transpose()
}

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

/// The construction of one kind with one result.
#[derive(Clone, Copy)]
pub(super) struct Construction {
    recipe: InputRecipe,
}

impl Construction {
    /// The construction of `kind`; `None` for `none` (no factor, no adapter),
    /// for a hybrid kind ([`hybrid_peer_dst`]) and for any kind this build does
    /// not know.
    pub(super) const fn of(kind: FactorKind) -> Option<Self> {
        let recipe = match kind {
            FactorKind::WindowsTpm => InputRecipe::PeerPointFrom(WINDOWS_TPM_PEER_DST),
            FactorKind::WindowsTpmRsa => InputRecipe::RsaDigestOf(WINDOWS_TPM_RSA_INPUT),
            FactorKind::LinuxTpm => InputRecipe::HmacMessage(LINUX_TPM_INPUT),
            FactorKind::OsKeychain => InputRecipe::Stored,
            _ => return None,
        };
        Some(Self { recipe })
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
