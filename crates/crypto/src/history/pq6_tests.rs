// SPDX-License-Identifier: AGPL-3.0-only
//! The AEAD-level downgrade tests of ADR 0019 section 2.9 (ADR 0012 PQ-6): no key
//! derivation before the header checks, the object-key entry that takes a parsed
//! header only, and the 560 AEAD runs over the single-bit flips of the header
//! with the version checks bypassed.

use super::chunks::BodyLayout;
use super::error::HistoryError;
use super::keys::{HistoryKey, ObjectKey, kdf_calls};
use super::open::{open_chunks, open_object};
use super::vector_tests::{NO_CAP, VectorE, field, seal_vector, vector, vector_file, vector_seed};
use super::{HEADER_LEN, HistoryHeader};

fn with_byte(mut bytes: Vec<u8>, at: usize, value: u8) -> Vec<u8> {
    bytes[at] = value;
    bytes
}

/// One object that must be refused before the first key derivation.
struct Refusal {
    case: &'static str,
    object: Vec<u8>,
    cap: u32,
    expected_object_id: Option<[u8; 32]>,
    error: HistoryError,
}

fn refusal(case: &'static str, object: Vec<u8>, error: HistoryError) -> Refusal {
    Refusal {
        case,
        object,
        cap: NO_CAP,
        expected_object_id: None,
        error,
    }
}

/// Every refusal of steps 1 to 8 of ADR 0019 section 2.7.
fn refusals_before_any_key(file: &serde_json::Value) -> Vec<Refusal> {
    let a = field(&vector(file, "A"), "object");
    let b_object_id: [u8; 32] = field(&vector(file, "B"), "header")[3..]
        .try_into()
        .expect("32 bytes");
    let edited = |at, value| with_byte(a.clone(), at, value);
    vec![
        refusal("empty", vec![], HistoryError::Malformed),
        refusal(
            "format 0",
            edited(0, 0),
            HistoryError::FormatVersionBelowFloor,
        ),
        refusal("format 2", edited(0, 2), HistoryError::FormatVersionUnknown),
        refusal("cipher 0", edited(1, 0), HistoryError::CipherBelowFloor),
        refusal("cipher 2", edited(1, 2), HistoryError::CipherUnknown),
        refusal(
            "key version 0",
            edited(2, 0),
            HistoryError::KeyVersionBelowFloor,
        ),
        refusal(
            "key version 2",
            edited(2, 2),
            HistoryError::KeyVersionUnknown,
        ),
        refusal("34 bytes", a[..34].to_vec(), HistoryError::Malformed),
        refusal("header only", a[..35].to_vec(), HistoryError::Malformed),
        refusal("15 body bytes", a[..50].to_vec(), HistoryError::Malformed),
        refusal(
            "vector E",
            VectorE::build(file).object(),
            HistoryError::Malformed,
        ),
        Refusal {
            expected_object_id: Some(b_object_id),
            ..refusal(
                "another object id expected",
                a.clone(),
                HistoryError::ObjectIdMismatch,
            )
        },
        Refusal {
            cap: 131_171,
            ..refusal(
                "cap below the plaintext",
                seal_vector(file, "D"),
                HistoryError::TooLarge,
            )
        },
    ]
}

/// Test 2: every refusal that the format decides from bytes, lengths and the
/// caller's inputs alone happens before the first key derivation. The counter
/// sits in the two derivation entries (`HistoryKey` and `ObjectKey`) under
/// `cfg(test)`.
#[test]
fn no_key_is_derived_for_any_object_refused_before_step_nine() {
    let file = vector_file();
    let seed = vector_seed(&file);
    for refusal in refusals_before_any_key(&file) {
        let before = kdf_calls::count();
        assert_eq!(
            open_object(
                &seed,
                &refusal.object,
                refusal.cap,
                refusal.expected_object_id.as_ref()
            )
            .err(),
            Some(refusal.error),
            "{}",
            refusal.case
        );
        assert_eq!(
            kdf_calls::count(),
            before,
            "{}: a key was derived",
            refusal.case
        );
    }
}

/// The positive control of the test above: the counter is wired, so a zero
/// there means "no derivation" and not "no counting".
#[test]
fn the_derivation_counter_counts_a_successful_open_and_a_failed_tag() {
    let file = vector_file();
    let seed = vector_seed(&file);
    let a = field(&vector(&file, "A"), "object");
    let before = kdf_calls::count();
    open_object(&seed, &a, NO_CAP, None).expect("vector A opens");
    assert_eq!(
        kdf_calls::count(),
        before + 2,
        "the history key and the object key"
    );

    let mut tampered = a;
    *tampered.last_mut().expect("tag") ^= 1;
    let before = kdf_calls::count();
    assert_eq!(
        open_object(&seed, &tampered, NO_CAP, None).err(),
        Some(HistoryError::AuthenticationFailed)
    );
    assert_eq!(kdf_calls::count(), before + 2);
}

/// The object-key entry takes a parsed header and nothing else: this binding
/// stops compiling if the entry is changed to take raw header bytes.
#[test]
fn the_object_key_entry_takes_a_parsed_header_only() {
    let _: fn(&HistoryKey, &HistoryHeader) -> Result<ObjectKey, HistoryError> = ObjectKey::derive;
}

/// Test 3, the AEAD half: with the version checks bypassed, every one of the 280
/// single-bit flips of the 35 header bytes fails the AEAD, both with the key
/// re-derived from the edited header and with the original key and the edited
/// AAD: 560 runs.
#[test]
fn every_header_bit_flip_fails_the_aead_in_all_560_runs() {
    let file = vector_file();
    let history_key = vector_seed(&file).history_key(1).expect("history key");
    let object = field(&vector(&file, "A"), "object");
    let (header, body) = object.split_at(HEADER_LEN);
    let header: [u8; HEADER_LEN] = header.try_into().expect("35 bytes");
    let layout = BodyLayout::from_body_len(body.len()).expect("layout");
    let original_key = ObjectKey::derive_from_unchecked_bytes(&history_key, &header).expect("key");

    // Control: the unedited header opens the body, so the 560 failures below are
    // the flips and not a broken harness.
    assert!(open_chunks(&original_key, &header, body, layout).is_ok());

    let mut runs = 0;
    for bit in 0..HEADER_LEN * 8 {
        let mut edited = header;
        edited[bit / 8] ^= 1 << (bit % 8);
        let edited_key =
            ObjectKey::derive_from_unchecked_bytes(&history_key, &edited).expect("key");
        for (key, name) in [
            (&edited_key, "re-derived key"),
            (&original_key, "original key"),
        ] {
            assert_eq!(
                open_chunks(key, &edited, body, layout).err(),
                Some(HistoryError::AuthenticationFailed),
                "bit {bit}, {name}"
            );
            runs += 1;
        }
    }
    assert_eq!(runs, 560);
}

/// Negative control of the bypass: it is only a test entry. The public reader
/// refuses a flipped version bit before the AEAD ever runs.
#[test]
fn the_public_reader_refuses_the_24_version_bit_flips_before_the_aead() {
    let file = vector_file();
    let seed = vector_seed(&file);
    let object = field(&vector(&file, "A"), "object");
    for bit in 0..24 {
        let mut flipped = object.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        let error = open_object(&seed, &flipped, NO_CAP, None).expect_err("refused");
        assert_ne!(error, HistoryError::AuthenticationFailed, "bit {bit}");
    }
}
