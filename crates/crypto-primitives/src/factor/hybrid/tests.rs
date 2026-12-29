// SPDX-License-Identifier: AGPL-3.0-only
//! The hybrid factor with real HKDF-SHA256, against the rows of
//! `factor_hybrid_kat.txt` that two outside implementations agree on. The
//! adapter stands in for the chip, never for the cryptography of this module.
//! Its two results come from the vectors or from a real ML-KEM-1024 key.

use std::sync::Mutex;

use pigeon_keys::kem::{encapsulate, generate_pair};
use pigeon_keys::software_chip::decapsulated_secret;
use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::hybrid::{HalvesWritten, HybridLocator};
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSourceError, HardwareInput, KeyLossReason, NewKey,
    PreparedLocator, RawOutput, Removal, TemporaryReason,
};

use super::*;
use crate::random::AbortingRng;

/// The hybrid kind under test, and its name in the vector file.
const HYBRID: FactorKind = FactorKind::MacosSeHybrid;
const NAME: &str = "macos-se-hybrid";

const VECTORS: &str = include_str!("../../../../crypto/tests/vectors/factor_hybrid_kat.txt");

/// The hex value of `key`, exactly once in the file.
fn vector(key: &str) -> Vec<u8> {
    let prefix = format!("{key} = ");
    let mut rows = VECTORS
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    (0..value.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&value[at..at + 2], 16).expect("hex"))
        .collect()
}

fn vector_of_kind(row: &str) -> Vec<u8> {
    vector(&format!("{NAME}.{row}"))
}

/// What the chip was asked with: peer, ciphertext, P-256 and ML-KEM key file.
type Asked = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// A chip that writes the 64 bytes of `raw` and reports `written`, or fails.
struct Chip {
    kind: FactorKind,
    raw: Vec<u8>,
    written: HalvesWritten,
    error: Option<FactorSourceError>,
    asked: Mutex<Vec<Asked>>,
}

impl Chip {
    fn answering(ecdh: &[u8], kem: &[u8]) -> Self {
        Self {
            kind: HYBRID,
            raw: [ecdh, kem].concat(),
            written: HalvesWritten { ecdh: 32, kem: 32 },
            error: None,
            asked: Mutex::new(Vec::new()),
        }
    }

    /// The chip of the vectors.
    fn of_the_vectors() -> Self {
        Self::answering(&vector_of_kind("ecdh"), &vector("kem.secret"))
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().expect("asked").clone()
    }
}

impl OpenedForTests for Chip {}

impl FactorSource for Chip {
    fn kind(&self) -> FactorKind {
        self.kind
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        panic!("no derivation creates a key")
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        panic!("no derivation removes a key")
    }

    /// The call of the one-result kinds: a hybrid chip never answers it.
    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        panic!("a hybrid kind is asked for its two results only")
    }

    fn hybrid_raw_output(
        &self,
        locator: &HybridLocator<'_>,
        peer: &[u8; PEER_POINT_LEN],
        out: &mut RawOutput,
    ) -> Result<HalvesWritten, FactorSourceError> {
        self.asked.lock().expect("asked").push((
            peer.to_vec(),
            locator.ciphertext().to_vec(),
            locator.ecdh_key_file().to_vec(),
            locator.kem_key_file().to_vec(),
        ));
        if let Some(error) = self.error {
            return Err(error);
        }
        assert_eq!(out.len(), 64, "the buffer holds the two halves");
        out.buffer_mut().copy_from_slice(&self.raw);
        Ok(self.written)
    }
}

const ECDH_KEY_FILE: &[u8] = b"the P-256 key file";
const KEM_KEY_FILE: &[u8] = b"the ML-KEM-1024 key file";

/// `ciphertext ‖ length ‖ P-256 key file ‖ length ‖ ML-KEM key file ‖ check`,
/// written by hand.
fn payload(ciphertext: &[u8]) -> Vec<u8> {
    checked(body(ciphertext, ECDH_KEY_FILE, KEM_KEY_FILE))
}

/// `body` and its right check.
fn checked(mut body: Vec<u8>) -> Vec<u8> {
    let check = locator_check(&body);
    body.extend_from_slice(&check);
    body
}

/// A payload with key files of the sizes a real chip gives, or larger.
fn payload_of_real_size() -> Vec<u8> {
    checked(body(&vector("kem.ciphertext"), &[0xE1; 284], &[0xE2; 3000]))
}

fn body(ciphertext: &[u8], ecdh_key_file: &[u8], kem_key_file: &[u8]) -> Vec<u8> {
    let mut bytes = ciphertext.to_vec();
    for key_file in [ecdh_key_file, kem_key_file] {
        let length = u16::try_from(key_file.len()).expect("a short key file");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(key_file);
    }
    bytes
}

fn locator_of_the_vectors() -> KeyLocator {
    KeyLocator::new(payload(&vector("kem.ciphertext")))
}

fn peer() -> [u8; PEER_POINT_LEN] {
    vector_of_kind("peer_pub").try_into().expect("a peer point")
}

fn derive_with(chip: &Chip, locator: &KeyLocator) -> Result<[u8; 32], FactorFailure> {
    derive(chip, locator, &peer()).map(|factor| *factor.test_bytes())
}

/// `bytes` as a locator is key loss, and the chip is not asked.
#[track_caller]
fn assert_lost_without_asking(name: &str, bytes: Vec<u8>) {
    let chip = Chip::of_the_vectors();
    let result = derive_with(&chip, &KeyLocator::new(bytes));
    let lost = FactorSourceError::KeyLost(KeyLossReason::KeyRejected);
    assert_eq!(result.err(), Some(FactorFailure::Source(lost)), "{name}");
    assert!(chip.asked().is_empty(), "{name}");
}

fn derive_from(ecdh: &[u8], kem: &[u8]) -> Result<[u8; 32], FactorFailure> {
    derive_with(&Chip::answering(ecdh, kem), &locator_of_the_vectors())
}

/// `bytes` with the lowest bit of byte `at` changed.
fn flipped(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    changed[at] ^= 1;
    changed
}

/// The factor of the vectors: every refusal below changes one thing of it.
#[track_caller]
fn assert_the_vector_derives() -> [u8; 32] {
    let factor = derive_with(&Chip::of_the_vectors(), &locator_of_the_vectors());
    let factor = factor.expect("the unchanged vector derives");
    assert_eq!(factor.to_vec(), vector_of_kind("factor"));
    factor
}

#[test]
fn the_factor_of_the_vectors_comes_from_one_call_with_the_parts_of_the_locator() {
    let chip = Chip::of_the_vectors();
    let factor = derive_with(&chip, &locator_of_the_vectors()).expect("derives");
    assert_eq!(factor.to_vec(), vector_of_kind("factor"));
    let expected = (
        vector_of_kind("peer_pub"),
        vector("kem.ciphertext"),
        ECDH_KEY_FILE.to_vec(),
        KEM_KEY_FILE.to_vec(),
    );
    assert!(chip.asked() == [expected], "asked once, with these parts");
}

#[test]
fn the_label_over_the_common_raw_output_gives_its_row() {
    let raw: Vec<u8> = (0x20..0x60).collect();
    let factor = derive_from(&raw[..32], &raw[32..]).expect("derives");
    assert_eq!(factor.to_vec(), vector(&format!("common.{NAME}.factor")));
}

/// Halves in the other order, no ciphertext in the info, no separator before
/// it: each has a row, and none is the factor.
#[test]
fn a_factor_of_another_construction_is_not_the_factor() {
    let factor = assert_the_vector_derives();
    for name in ["swapped", "unbound", "unseparated"] {
        assert_ne!(
            factor.to_vec(),
            vector(&format!("not.{name}.factor")),
            "{name}"
        );
    }
}

/// What the chip gives back for a ciphertext with one bit changed is another
/// ML-KEM secret (implicit rejection), and the factor has both changes.
#[test]
fn a_changed_ciphertext_gives_the_other_factor_of_its_row() {
    for at in [0, 1567] {
        let secret = vector(&format!("changed_{at}.kem_secret"));
        let chip = Chip::answering(&vector_of_kind("ecdh"), &secret);
        let locator = KeyLocator::new(payload(&flipped(&vector("kem.ciphertext"), at)));
        let factor = derive_with(&chip, &locator).expect("derives");
        assert_eq!(factor.to_vec(), vector(&format!("changed_{at}.factor")));
    }
}

/// The ciphertext is bound by itself: the same two halves with another
/// ciphertext give another factor.
#[test]
fn the_same_halves_with_another_ciphertext_give_another_factor() {
    let factor = assert_the_vector_derives();
    for at in [0, 784, 1567] {
        let locator = KeyLocator::new(payload(&flipped(&vector("kem.ciphertext"), at)));
        let other = derive_with(&Chip::of_the_vectors(), &locator).expect("derives");
        assert_ne!(other, factor, "byte {at}");
    }
}

#[test]
fn a_change_in_the_p256_half_alone_gives_another_factor() {
    let factor = assert_the_vector_derives();
    let (ecdh, kem) = (vector_of_kind("ecdh"), vector("kem.secret"));
    for at in [0, 15, 31] {
        let other = derive_from(&flipped(&ecdh, at), &kem).expect("derives");
        assert_ne!(other, factor, "byte {at}");
    }
}

#[test]
fn a_change_in_the_ml_kem_half_alone_gives_another_factor() {
    let factor = assert_the_vector_derives();
    let (ecdh, kem) = (vector_of_kind("ecdh"), vector("kem.secret"));
    for at in [0, 15, 31] {
        let other = derive_from(&ecdh, &flipped(&kem, at)).expect("derives");
        assert_ne!(other, factor, "byte {at}");
    }
}

/// Each half is counted alone: a sum of 64 does not hide a short half.
#[test]
fn a_half_of_another_length_is_an_adapter_fault() {
    assert_the_vector_derives();
    for (ecdh, kem) in [
        (31, 32),
        (33, 32),
        (32, 31),
        (32, 33),
        (31, 33),
        (33, 31),
        (0, 64),
        (64, 0),
        (0, 0),
    ] {
        let mut chip = Chip::of_the_vectors();
        chip.written = HalvesWritten { ecdh, kem };
        let result = derive_with(&chip, &locator_of_the_vectors());
        assert_eq!(
            result.err(),
            Some(FactorFailure::AdapterFault),
            "{ecdh}, {kem}"
        );
    }
}

#[test]
fn a_p256_half_of_zeros_is_an_adapter_fault_beside_a_good_ml_kem_half() {
    assert_the_vector_derives();
    let result = derive_from(&[0; 32], &vector("kem.secret"));
    assert_eq!(result.err(), Some(FactorFailure::AdapterFault));
}

#[test]
fn an_ml_kem_half_of_zeros_is_an_adapter_fault_beside_a_good_p256_half() {
    assert_the_vector_derives();
    let result = derive_from(&vector_of_kind("ecdh"), &[0; 32]);
    assert_eq!(result.err(), Some(FactorFailure::AdapterFault));
}

/// Control of the two tests above: one bit anywhere in a half is enough.
#[test]
fn a_half_with_a_single_bit_set_is_accepted() {
    for at in [0, 15, 31] {
        let one_bit = flipped(&[0; 32], at);
        assert!(
            derive_from(&one_bit, &vector("kem.secret")).is_ok(),
            "P-256 {at}"
        );
        assert!(
            derive_from(&vector_of_kind("ecdh"), &one_bit).is_ok(),
            "ML-KEM {at}"
        );
    }
}

/// An adapter that writes one result twice made no hybrid. One differing bit
/// is accepted, so the refusal is equality and nothing wider.
#[test]
fn two_equal_halves_are_an_adapter_fault() {
    for half in [vector_of_kind("ecdh"), vector("kem.secret")] {
        let result = derive_from(&half, &half);
        assert_eq!(result.err(), Some(FactorFailure::AdapterFault));
        for at in [0, 15, 31] {
            assert!(derive_from(&half, &flipped(&half, at)).is_ok(), "byte {at}");
        }
    }
}

/// The locator is read whole first. One test for each malformed payload stands
/// beside the codec in `pigeon-platform`.
#[test]
fn a_malformed_locator_is_key_loss_and_the_chip_is_not_asked() {
    assert_the_vector_derives();
    let ciphertext = vector("kem.ciphertext");
    let whole = body(&ciphertext, ECDH_KEY_FILE, KEM_KEY_FILE);
    for (name, body) in [
        ("empty", Vec::new()),
        ("the ciphertext alone", ciphertext.clone()),
        ("one byte less", whole[..whole.len() - 1].to_vec()),
        ("one byte more", [whole.as_slice(), &[0]].concat()),
        ("empty key files", body(&ciphertext, &[], &[])),
    ] {
        assert_lost_without_asking(name, checked(body));
    }
    assert_lost_without_asking("no byte at all", Vec::new());
}

/// Made with another tool: Python `hashlib.sha256(b"PREFIX" + b"\0" + body)` with
/// the prefix of ADR 0008 section 2.10 and the bytes 0x00 to 0x0F as the body.
#[test]
fn the_check_of_a_body_is_the_hash_another_tool_gives() {
    let body: Vec<u8> = (0..16).collect();
    let check = [
        0x8B, 0x6A, 0xB5, 0x22, 0x1E, 0xFA, 0xCD, 0xCF, 0xA2, 0x49, 0x74, 0x46, 0xD7, 0x5B, 0x4F,
        0x43, 0x2F, 0x72, 0x61, 0x2F, 0x0B, 0xC0, 0x10, 0x42, 0xF7, 0xD6, 0x9F, 0x17, 0xF9, 0xF8,
        0x00, 0x7D,
    ];
    assert_eq!(locator_check(&body), check);
}

/// One changed bit anywhere, in the ciphertext, a length, a key file or the
/// check: the damaged file never reaches the chip, which could end the program.
#[test]
fn a_changed_bit_in_any_byte_is_key_loss_and_the_chip_is_not_asked() {
    let whole = payload_of_real_size();
    for at in 0..whole.len() {
        assert_lost_without_asking(&format!("byte {at}"), flipped(&whole, at));
    }
}

#[test]
fn a_cut_a_longer_or_a_zeroed_payload_is_key_loss_and_the_chip_is_not_asked() {
    let whole = payload_of_real_size();
    for length in 0..whole.len() {
        assert_lost_without_asking(&format!("{length} bytes"), whole[..length].to_vec());
    }
    for trailing in [0x00, 0xE2] {
        assert_lost_without_asking("one byte more", [&whole[..], &[trailing]].concat());
    }
    for zeroed in [1, 32, 33, 512, 3032, whole.len()] {
        let mut bytes = whole.clone();
        bytes[whole.len() - zeroed..].fill(0);
        assert_lost_without_asking(&format!("the last {zeroed} bytes zero"), bytes);
    }
}

/// Control of the two tests above: only the check is missing here, and the
/// payload with its check asks the chip once.
#[test]
fn a_payload_without_its_check_is_key_loss_and_with_it_reaches_the_chip_once() {
    let whole = payload_of_real_size();
    let body = whole[..whole.len() - 32].to_vec();
    assert_lost_without_asking("no check", body);
    let chip = Chip::of_the_vectors();
    assert!(derive_with(&chip, &KeyLocator::new(whole)).is_ok());
    assert_eq!(chip.asked().len(), 1);
}

#[test]
fn a_source_of_a_kind_with_one_result_is_not_asked_for_two() {
    assert_the_vector_derives();
    for kind in [
        FactorKind::WindowsTpm,
        FactorKind::WindowsTpmRsa,
        FactorKind::LinuxTpm,
        FactorKind::OsKeychain,
        FactorKind::None,
    ] {
        let mut chip = Chip::of_the_vectors();
        chip.kind = kind;
        let result = derive_with(&chip, &locator_of_the_vectors());
        assert_eq!(result.err(), Some(FactorFailure::WrongAdapter), "{kind:?}");
        assert!(chip.asked().is_empty(), "{kind:?}");
    }
}

/// The derivation of the one-result kinds never makes a factor of a hybrid
/// kind from half of its key, whatever the input.
#[test]
fn a_hybrid_source_gives_no_factor_from_one_result() {
    assert_the_vector_derives();
    let (peer, message) = (peer(), [7; 32]);
    for input in [
        HardwareInput::EcdhPeer(&peer),
        HardwareInput::HmacMessage(&message),
        HardwareInput::RsaDigest(&message),
        HardwareInput::Stored,
    ] {
        let chip = Chip::of_the_vectors();
        let result = super::super::derive(&chip, &locator_of_the_vectors(), input);
        assert_eq!(result.err(), Some(FactorFailure::WrongAdapter));
        assert_eq!(chip.asked().len(), 0);
    }
}

#[test]
fn the_error_classes_of_the_chip_are_kept() {
    for error in [
        FactorSourceError::KeyLost(KeyLossReason::KeyMissing),
        FactorSourceError::KeyLost(KeyLossReason::KeyRejected),
        FactorSourceError::Temporary(TemporaryReason::Busy),
        FactorSourceError::Temporary(TemporaryReason::Unclassified),
    ] {
        let mut chip = Chip::of_the_vectors();
        chip.error = Some(error);
        let result = derive_with(&chip, &locator_of_the_vectors());
        assert_eq!(result.err(), Some(FactorFailure::Source(error)));
        assert_eq!(chip.asked().len(), 1);
    }
}

/// At creation the ML-KEM half is the secret this program encapsulated, or the
/// chip holds another key than the one it showed.
#[test]
fn a_creation_takes_only_the_encapsulated_secret() {
    let (public, secret_key) = generate_pair(&mut AbortingRng).expect("a key pair");
    let (ciphertext, encapsulated) =
        encapsulate(&public, &mut AbortingRng).expect("encapsulates to a real key");
    let locator = KeyLocator::new(payload(ciphertext.as_slice()));
    let kem = decapsulated_secret(secret_key.expose(), ciphertext.as_slice()).expect("libsignal");
    let ecdh = vector_of_kind("ecdh");

    let chip = Chip::answering(&ecdh, &kem);
    let created = derive_for_creation(&chip, &locator, &peer(), &encapsulated);
    let created = created.expect("the encapsulated secret");
    assert_eq!(chip.asked().len(), 1);
    let later = derive(&chip, &locator, &peer()).expect("derives");
    assert!(created.same_as(&later), "the factor a later unlock gets");

    for (name, ecdh, kem) in [
        ("another secret", ecdh.clone(), vector("kem.secret")),
        ("one bit, first byte", ecdh.clone(), flipped(&kem, 0)),
        ("one bit, last byte", ecdh.clone(), flipped(&kem, 31)),
        ("a zero P-256 half", vec![0; 32], kem.to_vec()),
        ("the halves swapped", kem.to_vec(), ecdh.clone()),
        ("the secret twice", kem.to_vec(), kem.to_vec()),
    ] {
        let chip = Chip::answering(&ecdh, &kem);
        let result = derive_for_creation(&chip, &locator, &peer(), &encapsulated);
        assert_eq!(result.err(), Some(FactorFailure::AdapterFault), "{name}");
    }
}
