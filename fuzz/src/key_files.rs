// SPDX-License-Identifier: AGPL-3.0-only
//! Family F11, the profile files read before `SQLCipher` opens (ADR 0008 section 2.10, spec section
//! 3.3): the key file `<db>.rootkey` and the factor locator `<db>.locator-<kk>` of `pigeon-store`,
//! and the T1 attempt list `<db>.t1-attempts` of `pigeon-platform`. Any process of the same user can
//! write them, so every byte is untrusted input of the unlock and of the attempt clean-up.
//!
//! Each decoder runs the product read path over real files of a profile folder on tmpfs
//! ([`fixture`]): `KeyFiles::read_for_unlock` with the product file system (the bounded read, the
//! key-file reader, then the locator of the wrap's kind), `AttemptList::decode`, and
//! `retire_attempts`, which reads and decodes the list itself under the profile lock
//! ([`attempt_list`]). Byte 0 picks the decoder (as in [`crate::decoders`]); for the locator decoder
//! byte 1 picks the factor kind (T0 or T1) whose key file lies beside it, and the rest is the
//! locator file; for the clean-up byte 1 is the mask of the names it drops. The payload of a hybrid
//! kind has a layout of its own, which an unlock reads after the file: `HybridLocator::decode`.
//!
//! The oracles are those of [`crate::decoders`] and C6 ([`check_files`]):
//! - C1: an accepted file is the one encoding of what was read: the key file is the version byte,
//!   the wrapped root key and the wrapped database key; the locator is the version byte, the kind
//!   and the payload; the attempt list is the layout of its module documentation, rebuilt from its
//!   entries by [`attempt_list::attempt_list_layout`], which also refuses a count outside 1 to 8, a
//!   name of 0 or more than 4096 bytes and a name listed twice;
//! - C2: an accepted file is no longer than the cap of its bounded read; the seeds reach each cap and
//!   one byte past it, so libFuzzer generates inputs of those lengths;
//! - C4: the reader hands out the locator of the key file's kind exactly when that kind has one, and
//!   the clean-up refuses a list exactly when the decoder does;
//! - C6: a read writes nothing (every entry of the folder holds the same bytes after it, accepted or
//!   refused), a refused attempt list is kept byte for byte, and a clean-up leaves exactly the
//!   entries it was not asked to drop ([`attempt_list::expected_after_retire`]).

use pigeon_crypto::local_protection::factor_kind_is_none;
use pigeon_crypto::local_protection::factor_modes::hardware_key::locator_check;
use pigeon_platform::key_files::SiblingFile;
use pigeon_platform::keystore::hybrid::{
    CHECK_LEN, CIPHERTEXT_LEN, ECDH_KEY_FILE_MAX_LEN, HybridLocator, KEM_KEY_FILE_MAX_LEN,
};
use pigeon_platform::keystore::{FactorSourceError, KeyLocator, KeyLossReason};
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{KEY_FILE_MAX_LEN, KeyFile, Locator, locator_max_len};

use crate::breach::harness_fault;
use crate::decoders::{Verdict, breach, check_agreement, check_read_bound, pick, same_bytes, seed};

pub mod attempt_list;
pub mod fixture;

use fixture::{Files, Fixture};

/// The decoders, in selector order.
pub const DECODERS: [&str; 5] = [
    "key_files::KeyFiles::read_for_unlock (key file)",
    "key_files::KeyFiles::read_for_unlock (locator)",
    "key_files::AttemptList::decode",
    "key_files::retire_attempts",
    "keystore::hybrid::HybridLocator::decode",
];

/// The version byte of the key file, of the locator and of the attempt list (ADR 0008 section 2.10;
/// module documentation of `pigeon_platform::key_files`).
const VERSION: u8 = 0x01;

/// The longest payload of a hybrid locator: the ciphertext and two key files at their limits, each
/// after its length, and the check (ADR 0008 section 2.10).
const HYBRID_PAYLOAD_MAX_LEN: usize =
    CIPHERTEXT_LEN + 2 + ECDH_KEY_FILE_MAX_LEN + 2 + KEM_KEY_FILE_MAX_LEN + CHECK_LEN;

/// Runs the decoder byte 0 picks on the rest; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let accepted = match index {
        0 => fixture::with(|fixture| key_file(decoder, fixture, input)),
        1 => fixture::with(|fixture| locator(decoder, fixture, input)),
        2 => attempt_list::decode(decoder, input).is_some(),
        3 => fixture::with(|fixture| attempt_list::retire(decoder, fixture, input)),
        _ => hybrid_locator(decoder, input),
    };
    Some(Verdict { decoder, accepted })
}

/// The input as the key file, beside the locator of every factor kind of the fixture.
fn key_file(decoder: &'static str, fixture: &mut Fixture, input: &[u8]) -> bool {
    let mut files: Files = fixture
        .factor()
        .iter()
        .map(|files| {
            (
                SiblingFile::Locator(files.kind).suffix(),
                files.locator.clone(),
            )
        })
        .collect();
    files.insert(SiblingFile::KeyFile.suffix(), input.to_vec());
    read(decoder, fixture, &files)
}

/// Byte 0 of the input picks the factor kind whose key file lies beside the rest, the locator.
fn locator(decoder: &'static str, fixture: &mut Fixture, input: &[u8]) -> bool {
    let Some((&kind_selector, locator)) = input.split_first() else {
        return false;
    };
    let kinds = fixture.factor();
    if kinds.is_empty() {
        harness_fault("the fixture has no factor kind");
    }
    let chosen = &kinds[usize::from(kind_selector) % kinds.len()];
    let files = Files::from([
        (SiblingFile::KeyFile.suffix(), chosen.key_file.clone()),
        (SiblingFile::Locator(chosen.kind).suffix(), locator.to_vec()),
    ]);
    read(decoder, fixture, &files)
}

/// The input as the payload of a locator of a hybrid kind (C1, C2): an accepted one is exactly what
/// the encoder writes from the three parts read, with the check of the product, and a refused one is
/// key loss, the class an unlock answers before it asks the chip.
fn hybrid_locator(decoder: &'static str, input: &[u8]) -> bool {
    let locator = KeyLocator::new(input.to_vec());
    let read = match HybridLocator::decode(&locator, locator_check) {
        Ok(read) => read,
        Err(error) => {
            check_agreement(
                decoder,
                error == FactorSourceError::KeyLost(KeyLossReason::KeyRejected),
                "a malformed payload is refused with another error",
            );
            return false;
        }
    };
    check_read_bound(decoder, length(input), length_of(HYBRID_PAYLOAD_MAX_LEN));
    let written = HybridLocator::encode(
        read.ciphertext(),
        read.ecdh_key_file(),
        read.kem_key_file(),
        locator_check,
    );
    let Ok(written) = written else {
        breach("C1", decoder, "the encoder refuses what the decoder read");
    };
    same_bytes(decoder, written.bytes(), input);
    true
}

/// Places `files`, runs the product reader of an unlock, and judges it (C1, C2, C4, C6).
fn read(decoder: &'static str, fixture: &mut Fixture, files: &Files) -> bool {
    let placed = fixture.place(files);
    let read = fixture.read_for_unlock();
    check_files(decoder, &placed, &fixture.snapshot());
    match read {
        Ok((key_file, locator)) => {
            check_unlock_read(decoder, &key_file, locator.as_ref(), &placed);
            true
        }
        Err(StoreError::Io(_)) => harness_fault("a read of the tmpfs profile failed"),
        Err(_) => false,
    }
}

/// Oracles C1, C2 and C4 over what the reader of an unlock handed out from `files`.
///
/// # Panics
///
/// With a HIGH breach when one of them does not hold.
pub fn check_unlock_read(
    decoder: &'static str,
    key_file: &KeyFile,
    locator: Option<&Locator>,
    files: &Files,
) {
    let key_file_bytes = file(files, &SiblingFile::KeyFile.suffix());
    check_read_bound(decoder, length(key_file_bytes), length_of(KEY_FILE_MAX_LEN));
    same_bytes(decoder, &key_file_layout(key_file), key_file_bytes);
    let kind = key_file.factor_kind();
    match locator {
        None => check_agreement(
            decoder,
            factor_kind_is_none(kind),
            "no locator was handed out for a kind that has one",
        ),
        Some(locator) => {
            check_agreement(
                decoder,
                locator.kind() == kind && !factor_kind_is_none(kind),
                "the locator handed out is not of the key file's kind",
            );
            let locator_bytes = file(files, &SiblingFile::Locator(kind).suffix());
            check_read_bound(
                decoder,
                length(locator_bytes),
                length_of(locator_max_len(kind)),
            );
            same_bytes(decoder, &locator_layout(locator), locator_bytes);
        }
    }
}

/// Oracle C6: the profile folder holds exactly `expected` after the decoder ran.
///
/// # Panics
///
/// With a HIGH breach when a file is missing, added or changed; the message names the files by
/// their suffix, never their bytes.
pub fn check_files(decoder: &'static str, expected: &Files, actual: &Files) {
    if expected == actual {
        return;
    }
    let differing: Vec<&str> = expected
        .keys()
        .chain(actual.keys())
        .filter(|name| expected.get(*name) != actual.get(*name))
        .map(String::as_str)
        .collect();
    breach(
        "C6",
        decoder,
        &format!("the profile files {differing:?} are not what the decoder may leave"),
    );
}

/// The one encoding of a key file: the version byte, the wrapped root key, the wrapped database
/// key.
#[must_use]
pub fn key_file_layout(key_file: &KeyFile) -> Vec<u8> {
    [
        &[VERSION][..],
        &key_file.root_key.to_bytes(),
        &key_file.database_key.to_bytes(),
    ]
    .concat()
}

/// The one encoding of a locator: the version byte, the kind, the payload.
#[must_use]
pub fn locator_layout(locator: &Locator) -> Vec<u8> {
    [&[VERSION, locator.kind()][..], locator.payload()].concat()
}

fn file<'files>(files: &'files Files, suffix: &str) -> &'files [u8] {
    files
        .get(suffix)
        .map_or_else(|| harness_fault("a placed file is missing"), Vec::as_slice)
}

fn length(bytes: &[u8]) -> u64 {
    length_of(bytes.len())
}

fn length_of(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// The seeds: the product key file of the password-only wrap, the key file and locator of each
/// factor kind, a locator of each kind at its cap ([`locator_max_len`]) and one of a byte more, the
/// lists of [`attempt_list::seed_lists`], bare and under every mask of the clean-up, and the hybrid
/// payloads of [`hybrid_payloads`].
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = fixture::with(|fixture| {
        let mut seeds = vec![seed(0, fixture.password_only())];
        for (index, files) in fixture.factor().iter().enumerate() {
            let Ok(selector) = u8::try_from(index) else {
                harness_fault("more than 256 factor kinds");
            };
            seeds.push(seed(0, &files.key_file));
            seeds.push(seed(1, &[&[selector][..], &files.locator].concat()));
        }
        seeds
    });
    let kinds: Vec<u8> =
        fixture::with(|fixture| fixture.factor().iter().map(|files| files.kind).collect());
    for (kind, selector) in kinds.into_iter().zip(0..) {
        let largest = step_locator(Locator::new(kind, vec![0x6C; locator_max_len(kind) - 2]));
        let largest = locator_layout(&largest);
        seeds.push(seed(1, &[&[selector][..], &largest].concat()));
        seeds.push(seed(1, &[&[selector][..], &largest, &[0x6C]].concat()));
    }
    for list in attempt_list::seed_lists() {
        seeds.push(seed(2, &list));
        for masked in attempt_list::masked(&list) {
            seeds.push(seed(3, &masked));
        }
    }
    seeds.extend(hybrid_payloads().map(|payload| seed(4, &payload)));
    seeds
}

/// The layout of a hybrid payload, written by the harness: the shortest, one of the size of a real
/// key, the longest, and that one with a byte after it. A mutation seldom gives a right check, so most
/// inputs of this decoder end at the form or at the check.
#[must_use]
pub fn hybrid_payloads() -> [Vec<u8>; 4] {
    let longest = hybrid_payload_layout(ECDH_KEY_FILE_MAX_LEN, KEM_KEY_FILE_MAX_LEN);
    let mut too_long = longest.clone();
    too_long.push(0x6C);
    [
        hybrid_payload_layout(1, 1),
        hybrid_payload_layout(284, 3200),
        longest,
        too_long,
    ]
}

/// A payload with key files of these lengths: the ciphertext, then each key file after its length as
/// two bytes, big-endian, then the check (ADR 0008 section 2.10).
fn hybrid_payload_layout(ecdh_key_file: usize, kem_key_file: usize) -> Vec<u8> {
    let mut payload = vec![0x6C; CIPHERTEXT_LEN];
    for length in [ecdh_key_file, kem_key_file] {
        let Ok(prefix) = u16::try_from(length) else {
            harness_fault("a key file above 65535 bytes");
        };
        payload.extend_from_slice(&prefix.to_be_bytes());
        payload.resize(payload.len() + length, 0x6C);
    }
    let check = locator_check(&payload);
    payload.extend_from_slice(&check);
    payload
}

fn step_locator(locator: Result<Locator, StoreError>) -> Locator {
    locator.unwrap_or_else(|_| harness_fault("the largest locator"))
}
