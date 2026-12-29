// SPDX-License-Identifier: AGPL-3.0-only
//! The counting factor source of the hybrid kind for the tests (compiled only
//! under `cfg(test)`): the faults and counters around the software chip of
//! `mothers::software_chip`, whose results are real cryptography.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use pigeon_crypto_primitives::factor::hybrid::locator_check;
use pigeon_keys::kem::KEM_CIPHERTEXT_LEN;
use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::hybrid::{
    CHECK_LEN, HALF_LEN, HalvesWritten, HybridKey, HybridLocator,
};
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    KeyLossReason, NewKey, PreparedLocator, RawOutput, Removal, TemporaryReason,
};

use crate::mothers::software_chip::{new_key, write_halves};

/// The hybrid kind the tests run with.
pub(crate) const HYBRID: FactorKind = FactorKind::MacosSeHybrid;

/// What is wrong with the chip.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Fault {
    None,
    /// No key is made: this error.
    Create(FactorSourceError),
    /// The P-256 key file of a new key has this length.
    EcdhKeyFile(usize),
    /// The ML-KEM key file of a new key has this length.
    KemKeyFile(usize),
    /// The public key of a new key has a coefficient that is not reduced.
    PublicKeyNotReduced,
    /// The public key of a new key belongs to another key.
    PublicKeyOfAnotherKey,
    /// The result number `.0` (from 0) fails with this error.
    Result(usize, FactorSourceError),
    /// The counts reported are these.
    Written(usize, usize),
    /// The P-256 half is all zero.
    ZeroEcdh,
    /// The ML-KEM half is all zero.
    ZeroKem,
    /// The P-256 half is written twice.
    EcdhTwice,
    /// The ML-KEM half is written twice.
    KemTwice,
    /// The lowest bit of the P-256 half changes in result number `.0`.
    EcdhChangesAt(usize),
    /// The lowest bit of the ML-KEM half changes in result number `.0`.
    KemChangesAt(usize),
    /// The lowest bit of the ML-KEM half is wrong in every result.
    KemAlwaysWrong,
}

/// The counting chip.
pub(crate) struct TestChip {
    kind: FactorKind,
    presence: Presence,
    fault: Fault,
    create_calls: AtomicUsize,
    raw_calls: AtomicUsize,
    last_peer: Mutex<Option<Vec<u8>>>,
}

impl TestChip {
    pub(crate) fn new(fault: Fault) -> Self {
        Self {
            kind: HYBRID,
            presence: Presence::NotEnforced,
            fault,
            create_calls: AtomicUsize::new(0),
            raw_calls: AtomicUsize::new(0),
            last_peer: Mutex::new(None),
        }
    }

    pub(crate) fn good() -> Self {
        Self::new(Fault::None)
    }

    /// The same chip that says it is of `kind`.
    pub(crate) fn of_kind(mut self, kind: FactorKind) -> Self {
        self.kind = kind;
        self
    }

    /// The same chip that claims its key asks for the user.
    pub(crate) fn claiming_presence(mut self) -> Self {
        self.presence = Presence::Enforced;
        self
    }

    /// Keys made and results given.
    pub(crate) fn calls(&self) -> (usize, usize) {
        (
            self.create_calls.load(Ordering::SeqCst),
            self.raw_calls.load(Ordering::SeqCst),
        )
    }

    pub(crate) fn last_peer(&self) -> Option<Vec<u8>> {
        self.last_peer.lock().expect("peer lock").clone()
    }
}

/// The three parts of a locator payload, read and written by hand: a test
/// changes one and keeps the others. The payload written has the right check, so
/// a changed part reaches the chip.
#[derive(Clone)]
pub(crate) struct Parts {
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) ecdh_key_file: Vec<u8>,
    pub(crate) kem_key_file: Vec<u8>,
}

impl Parts {
    /// The parts of a payload the product wrote.
    pub(crate) fn of(locator: &KeyLocator) -> Self {
        let (body, check) = locator.bytes().split_at(locator.bytes().len() - CHECK_LEN);
        assert_eq!(check, locator_check(body), "the check of the payload");
        let (ciphertext, rest) = body.split_at(KEM_CIPHERTEXT_LEN);
        let (ecdh_key_file, rest) = key_file(rest);
        let (kem_key_file, rest) = key_file(rest);
        assert!(rest.is_empty(), "no byte after the last key file");
        Self {
            ciphertext: ciphertext.to_vec(),
            ecdh_key_file,
            kem_key_file,
        }
    }

    pub(crate) fn locator(&self) -> KeyLocator {
        let mut bytes = self.ciphertext.clone();
        for key_file in [&self.ecdh_key_file, &self.kem_key_file] {
            let length = u16::try_from(key_file.len()).expect("a test key file");
            bytes.extend_from_slice(&length.to_be_bytes());
            bytes.extend_from_slice(key_file);
        }
        let check = locator_check(&bytes);
        bytes.extend_from_slice(&check);
        KeyLocator::new(bytes)
    }
}

fn key_file(bytes: &[u8]) -> (Vec<u8>, &[u8]) {
    let (length, rest) = bytes.split_at(2);
    let length = u16::from_be_bytes([length[0], length[1]]);
    let (key_file, rest) = rest.split_at(usize::from(length));
    (key_file.to_vec(), rest)
}

impl pigeon_platform::keystore::test_opening::OpenedForTests for TestChip {}

impl FactorSource for TestChip {
    fn kind(&self) -> FactorKind {
        self.kind
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        self.presence
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }

    /// The call of the one-result kinds: refused, and counted as a key made so
    /// a test that expects none sees it.
    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        self.create_calls.fetch_add(1, Ordering::SeqCst);
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        Ok(Removal::AbsentFinal)
    }

    /// The call of the one-result kinds: refused, and counted as a result.
    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        self.raw_calls.fetch_add(1, Ordering::SeqCst);
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }

    fn create_hybrid(&self) -> Result<HybridKey, FactorSourceError> {
        self.create_calls.fetch_add(1, Ordering::SeqCst);
        if let Fault::Create(error) = self.fault {
            return Err(error);
        }
        let mut key = new_key();
        match self.fault {
            Fault::PublicKeyOfAnotherKey => key.kem_public_key = new_key().kem_public_key,
            Fault::PublicKeyNotReduced => {
                // The first 12-bit coefficient becomes 4095.
                key.kem_public_key[0] = 0xFF;
                key.kem_public_key[1] |= 0x0F;
            }
            Fault::EcdhKeyFile(length) => key.ecdh_key_file.resize(length, 1),
            Fault::KemKeyFile(length) => key.kem_key_file.resize(length, 1),
            _ => {}
        }
        Ok(key)
    }

    /// A key file that is not a key of this chip is key loss, as the real one
    /// answers.
    fn hybrid_raw_output(
        &self,
        locator: &HybridLocator<'_>,
        peer: &[u8; 65],
        out: &mut RawOutput,
    ) -> Result<HalvesWritten, FactorSourceError> {
        let call = self.raw_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_peer.lock().expect("peer lock") = Some(peer.to_vec());
        if let Fault::Result(at, error) = self.fault
            && at == call
        {
            return Err(error);
        }
        let written = write_halves(locator, peer, out)
            .ok_or(FactorSourceError::KeyLost(KeyLossReason::KeyRejected))?;
        let (ecdh, kem) = out.buffer_mut().split_at_mut(HALF_LEN);
        match self.fault {
            Fault::ZeroEcdh => ecdh.fill(0),
            Fault::ZeroKem => kem.fill(0),
            Fault::EcdhTwice => kem.copy_from_slice(ecdh),
            Fault::KemTwice => ecdh.copy_from_slice(kem),
            Fault::EcdhChangesAt(at) if at == call => ecdh[31] ^= 1,
            Fault::KemChangesAt(at) if at == call => kem[31] ^= 1,
            Fault::KemAlwaysWrong => kem[31] ^= 1,
            Fault::Written(ecdh, kem) => return Ok(HalvesWritten { ecdh, kem }),
            _ => {}
        }
        Ok(written)
    }
}
