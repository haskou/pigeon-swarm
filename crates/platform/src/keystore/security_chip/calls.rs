// SPDX-License-Identifier: AGPL-3.0-only
//! The macOS half of the source: the calls of the leaf `pigeon-macos` as
//! [`ChipCalls`], and the one chip state of this process.

use pigeon_macos::chip::{self, ChipError};

use super::operations::{self, ChipCalls, ChipState, DEADLINE, Failure, Halves, Question};
use crate::keystore::hybrid::{
    ECDH_KEY_FILE_MAX_LEN, HalvesWritten, HybridKey, HybridLocator, KEM_KEY_FILE_MAX_LEN,
    PEER_POINT_LEN,
};
use crate::keystore::{Availability, FactorSourceError, RawOutput};

// The arrays of the two crates have equal lengths or nothing here compiles; the limits do not
// show in a type.
const _: () = assert!(
    chip::ECDH_KEY_FILE_MAX_LEN == ECDH_KEY_FILE_MAX_LEN
        && chip::KEM_KEY_FILE_MAX_LEN == KEM_KEY_FILE_MAX_LEN
);

static STATE: ChipState = ChipState::new();

pub(super) fn available() -> Availability {
    operations::available(SecurityChip, &STATE, DEADLINE)
}

pub(super) fn create() -> Result<HybridKey, FactorSourceError> {
    operations::create(SecurityChip, &STATE, DEADLINE)
}

pub(super) fn derive(
    locator: &HybridLocator<'_>,
    peer: &[u8; PEER_POINT_LEN],
    out: &mut RawOutput,
) -> Result<HalvesWritten, FactorSourceError> {
    let question = Question::new(locator, peer);
    operations::derive(SecurityChip, &STATE, DEADLINE, question, out)
}

/// The chip of this Mac.
struct SecurityChip;

impl ChipCalls for SecurityChip {
    fn probe(&self, halves: &mut Halves) -> Result<HalvesWritten, Failure> {
        chip::probe(&mut leaf_halves(halves))
            .map(written)
            .map_err(failure)
    }

    fn create(&self) -> Result<HybridKey, Failure> {
        let keys = chip::create().map_err(failure)?;
        Ok(HybridKey {
            ecdh_key_file: keys.ecdh_key_file,
            kem_key_file: keys.kem_key_file,
            kem_public_key: keys.kem_public_key,
        })
    }

    fn derive(&self, question: &Question, halves: &mut Halves) -> Result<HalvesWritten, Failure> {
        let question = chip::Question {
            ecdh_key_file: &question.ecdh_key_file,
            kem_key_file: &question.kem_key_file,
            peer: &question.peer,
            ciphertext: &question.ciphertext,
        };
        chip::derive(&question, &mut leaf_halves(halves))
            .map(written)
            .map_err(failure)
    }
}

/// The locked memory of `halves`, lent to the leaf.
fn leaf_halves(halves: &mut Halves) -> chip::Halves<'_> {
    chip::Halves {
        ecdh: halves.ecdh.bytes_mut(),
        kem: halves.kem.bytes_mut(),
    }
}

const fn written(written: chip::Written) -> HalvesWritten {
    HalvesWritten {
        ecdh: written.ecdh,
        kem: written.kem,
    }
}

#[deny(clippy::wildcard_enum_match_arm)]
const fn failure(error: ChipError) -> Failure {
    match error {
        ChipError::Absent => Failure::Absent,
        ChipError::InputLength => Failure::InputLength,
        ChipError::AccessControl => Failure::AccessControl,
        ChipError::MakeEcdhKey => Failure::MakeEcdhKey,
        ChipError::MakeKemKey => Failure::MakeKemKey,
        ChipError::EcdhKeyFileSize(_) => Failure::EcdhKeyFileSize,
        ChipError::KemKeyFileSize(_) => Failure::KemKeyFileSize,
        ChipError::PublicKeySize => Failure::PublicKeySize,
        ChipError::LoadEcdhKey => Failure::LoadEcdhKey,
        ChipError::LoadKemKey => Failure::LoadKemKey,
        ChipError::PeerPoint => Failure::PeerPoint,
        ChipError::KeyAgreement => Failure::KeyAgreement,
        ChipError::Decapsulation => Failure::Decapsulation,
        ChipError::EcdhHalfLength(_) => Failure::EcdhHalfLength,
        ChipError::KemHalfLength(_) => Failure::KemHalfLength,
        ChipError::Unknown(_) => Failure::Unknown,
    }
}
