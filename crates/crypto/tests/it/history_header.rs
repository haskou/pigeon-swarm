// SPDX-License-Identifier: AGPL-3.0-only
//! Every `negative` case of `docs/adr/vectors/0019-history-v1.json` (ADR 0019
//! sections 2.5, 2.7 and 2.9) through the public API only: `HistoryHeader::parse`
//! for the header errors and `open_object` for all 26 cases, with the error the
//! file lists. The list in the file and the table of cases below agree in both
//! directions, and `DEFERRED_TO_SEAL_AND_OPEN` is empty: nothing is deferred.
//!
//! Objects C, D, the extension objects and vector E are not in the vector file
//! (only their lengths and SHA-256), so they are rebuilt here from the recipe with
//! libsignal's AES-256-GCM under the object key that the file gives, and each one
//! is checked against its frozen SHA-256 before it is used: the reader is tested
//! on objects that an independent oracle fixed, not on the writer's own output.
//! The 560 AEAD runs that need the version checks bypassed are a `cfg(test)` entry
//! and live in `src/history/pq6_tests.rs`; the 256 flips of the object id that
//! reach the AEAD through the public reader are run here.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::collections::BTreeSet;

use pigeon_crypto::history::error::HistoryError;
use pigeon_crypto::history::open::open_object;
use pigeon_crypto::history::{
    CIPHER_ID, FORMAT_VERSION, HEADER_LEN, HistoryHeader, KEY_VERSION, OBJECT_ID_LEN,
};
use pigeon_crypto::seed::Seed;
use pigeon_crypto_base::secret::Secret;
use pigeon_keys::aead::{ObjectKey, seal_object};
use serde_json::Value;
use sha2::{Digest, Sha256};
use support::{SEED_V1, from_hex, hex};

/// The frozen vectors of ADR 0019, read at run time: `include_str!` may not reach
/// outside the crate directory (source-scope guard).
const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/adr/vectors/0019-history-v1.json"
);

fn vector_file() -> Value {
    let text = std::fs::read_to_string(VECTORS_PATH).expect("the vector file is checked in");
    serde_json::from_str(&text).expect("the vector file is JSON")
}

/// Bytes of vector `name`, field `field`.
fn vector_bytes(name: &str, field: &str) -> Vec<u8> {
    let file = vector_file();
    let vector = file["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .find(|vector| vector["name"] == name)
        .expect("vector present");
    from_hex(vector[field].as_str().expect("hex field"))
}

fn vector_a() -> Vec<u8> {
    vector_bytes("A", "object")
}

fn with_byte(mut bytes: Vec<u8>, at: usize, value: u8) -> Vec<u8> {
    bytes[at] = value;
    bytes
}

/// What the header alone says about one object.
type Outcome = Result<(), HistoryError>;

fn header_outcome(object: &[u8]) -> Outcome {
    HistoryHeader::parse(object).map(|_| ())
}

/// The plaintext cap of a case that does not exercise the cap.
const NO_CAP: u32 = u32::MAX;
/// The stored length of a full chunk: 65 536 bytes of ciphertext and the tag.
const FULL_CHUNK_LEN: usize = 65_552;
/// The tag of one chunk.
const TAG_LEN: usize = 16;

/// The text of the last `negative` case: the 280 single-bit flips of A's header.
const FLIPS_CASE: &str = "each of the 280 single-bit flips of A's header, AEAD run anyway (object key and AAD from the edited header, and also original key with edited AAD)";

/// Cases that the public API cannot run: none. The flips case runs here as far as
/// the public reader reaches (the 24 version bits are refused, the 256 object-id
/// bits fail the tag) and in `src/history/pq6_tests.rs` for the 560 bypassed runs.
const DEFERRED_TO_SEAL_AND_OPEN: [&str; 0] = [];

fn seed() -> Seed {
    Seed::from_provisioning(SEED_V1).expect("canonical test seed")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Byte `i` is `i mod 251`: the plaintext of vectors C and D.
fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| u8::try_from(index % 251).expect("below 251"))
        .collect()
}

/// One chunk, sealed with libsignal's AES-256-GCM (through the key adapter)
/// under `object_key`: the nonce is seven zero bytes, the index in big endian
/// and the final flag (ADR 0019 2.6).
fn seal_chunk(
    object_key: &[u8],
    header: &[u8],
    index: u32,
    is_final: bool,
    plaintext: &[u8],
) -> Vec<u8> {
    let mut nonce = [0_u8; 12];
    nonce[7..11].copy_from_slice(&index.to_be_bytes());
    nonce[11] = u8::from(is_final);
    let mut secret = Secret::zeroed();
    secret.fill_in_place().copy_from_slice(object_key);
    let mut sealed = plaintext.to_vec();
    #[expect(
        clippy::disallowed_methods,
        reason = "the reviewed site of the AES-256-GCM object key constructor (spec §3.13.5 rule 12 (b)): a test object sealed under a chosen key to test the header rules"
    )]
    let tag = seal_object(&ObjectKey::new(secret), &nonce, header, &mut sealed).expect("seals");
    sealed.extend_from_slice(&tag);
    sealed
}

/// The header, the object key and the chunks (each ciphertext followed by its tag)
/// of vector C or D, rebuilt from the file and checked against its frozen hash.
struct Rebuilt {
    header: Vec<u8>,
    object_key: Vec<u8>,
    chunks: Vec<Vec<u8>>,
}

impl Rebuilt {
    fn of(name: &str) -> Self {
        let file = vector_file();
        let vector = file["vectors"]
            .as_array()
            .expect("vectors")
            .iter()
            .find(|vector| vector["name"] == name)
            .expect("vector present");
        let plaintext =
            pattern(usize::try_from(vector["plaintext_len"].as_u64().expect("len")).unwrap());
        let header = from_hex(vector["header"].as_str().expect("header"));
        let object_key = from_hex(vector["object_key"].as_str().expect("key"));
        let pieces: Vec<&[u8]> = if plaintext.is_empty() {
            vec![&[]]
        } else {
            plaintext.chunks(FULL_CHUNK_LEN - TAG_LEN).collect()
        };
        let chunks = pieces
            .iter()
            .enumerate()
            .map(|(index, piece)| {
                let index = u32::try_from(index).expect("few chunks");
                seal_chunk(
                    &object_key,
                    &header,
                    index,
                    usize::try_from(index).unwrap() + 1 == pieces.len(),
                    piece,
                )
            })
            .collect();
        let rebuilt = Self {
            header,
            object_key,
            chunks,
        };
        assert_eq!(
            sha256_hex(&rebuilt.object()),
            vector["object_sha256"].as_str().expect("sha256"),
            "vector {name}: the rebuilt object is the frozen one"
        );
        rebuilt
    }

    fn object(&self) -> Vec<u8> {
        [self.header.clone(), self.chunks.concat()].concat()
    }

    /// The object with the given chunks, in the given order.
    fn with_chunks(&self, order: &[usize]) -> Vec<u8> {
        let chunks: Vec<u8> = order
            .iter()
            .flat_map(|index| self.chunks[*index].clone())
            .collect();
        [self.header.clone(), chunks].concat()
    }
}

/// Vector E: C's plaintext as a full chunk with final flag 0, then an empty chunk
/// with index 1 and final flag 1. Every tag verifies; only the canonical form is
/// wrong. Checked against the frozen hash of the file.
fn vector_e() -> Vec<u8> {
    let c = Rebuilt::of("C");
    let first = seal_chunk(&c.object_key, &c.header, 0, false, &pattern(65_536));
    let second = seal_chunk(&c.object_key, &c.header, 1, true, &[]);
    let object = [c.header.clone(), first, second].concat();
    let recipe = &vector_file()["non_canonical"];
    assert_eq!(
        sha256_hex(&object),
        recipe["object_sha256"].as_str().expect("sha256")
    );
    object
}

/// One `negative` case, as the public reader gets it.
struct Case {
    text: &'static str,
    object: Vec<u8>,
    cap: u32,
    expected_object_id: Option<[u8; OBJECT_ID_LEN]>,
    outcome: Outcome,
}

fn case(text: &'static str, object: Vec<u8>, error: HistoryError) -> Case {
    Case {
        text,
        object,
        cap: NO_CAP,
        expected_object_id: None,
        outcome: Err(error),
    }
}

/// An object followed by a copy of its own final chunk, checked against the
/// length and SHA-256 that the file lists for the case.
fn extended(rebuilt: &Rebuilt, text: &str) -> Vec<u8> {
    let object = rebuilt.with_chunks(
        &(0..rebuilt.chunks.len())
            .chain([rebuilt.chunks.len() - 1])
            .collect::<Vec<_>>(),
    );
    let file = vector_file();
    let listed = file["negative"]
        .as_array()
        .expect("negative list")
        .iter()
        .find(|entry| entry["case"] == text)
        .expect("case");
    assert_eq!(
        object.len() as u64,
        listed["object_len"].as_u64().expect("len"),
        "{text}"
    );
    assert_eq!(
        sha256_hex(&object),
        listed["object_sha256"].as_str().expect("sha256"),
        "{text}"
    );
    object
}

/// The 25 `negative` cases that are one object (the 26th, the flips, is
/// [`FLIPS_CASE`]), each with the error the vector file lists.
fn cases() -> Vec<Case> {
    let mut all = header_and_length_cases();
    all.extend(tag_cases());
    all.extend(chunk_cases());
    all.extend(reader_input_cases());
    all
}

/// The cases the header and the body length decide, before any key.
fn header_and_length_cases() -> Vec<Case> {
    use HistoryError::Malformed;
    let a = vector_a;
    vec![
        case("empty input", vec![], Malformed),
        case(
            "A with byte 0 (format version) set to 0x00",
            with_byte(a(), 0, 0),
            HistoryError::FormatVersionBelowFloor,
        ),
        case(
            "A with byte 0 (format version) set to 0x02",
            with_byte(a(), 0, 2),
            HistoryError::FormatVersionUnknown,
        ),
        case(
            "the single byte 0x02",
            vec![2],
            HistoryError::FormatVersionUnknown,
        ),
        case(
            "A with byte 1 (cipher id) set to 0x00",
            with_byte(a(), 1, 0),
            HistoryError::CipherBelowFloor,
        ),
        case(
            "A with byte 1 (cipher id) set to 0x02",
            with_byte(a(), 1, 2),
            HistoryError::CipherUnknown,
        ),
        case(
            "A with byte 2 (key version) set to 0x00",
            with_byte(a(), 2, 0),
            HistoryError::KeyVersionBelowFloor,
        ),
        case(
            "A with byte 2 (key version) set to 0x02",
            with_byte(a(), 2, 2),
            HistoryError::KeyVersionUnknown,
        ),
        case("first 34 bytes of A", a()[..34].to_vec(), Malformed),
        case(
            "first 35 bytes of A (header, no body)",
            a()[..35].to_vec(),
            Malformed,
        ),
        case(
            "first 50 bytes of A (body of 15 bytes)",
            a()[..50].to_vec(),
            Malformed,
        ),
    ]
}

/// Single-byte edits of A that the tag catches.
fn tag_cases() -> Vec<Case> {
    use HistoryError::AuthenticationFailed;
    let a = vector_a;
    let xor = |mut bytes: Vec<u8>, at: usize| {
        bytes[at] ^= 1;
        bytes
    };
    vec![
        case(
            "A with byte 3 (first object id byte) xor 0x01",
            xor(a(), 3),
            AuthenticationFailed,
        ),
        case(
            "A with byte 35 (first ciphertext byte) xor 0x01",
            xor(a(), 35),
            AuthenticationFailed,
        ),
        case(
            "A with its last byte (tag) xor 0x01",
            xor(a(), a().len() - 1),
            AuthenticationFailed,
        ),
        case(
            "A without its last byte",
            a()[..a().len() - 1].to_vec(),
            AuthenticationFailed,
        ),
    ]
}

/// Chunks of C and D dropped, swapped, repeated, extended or moved.
fn chunk_cases() -> Vec<Case> {
    use HistoryError::AuthenticationFailed;
    let d = Rebuilt::of("D");
    let c = Rebuilt::of("C");
    let c_body = c.object().split_off(HEADER_LEN);
    vec![
        case(
            "D without its final chunk",
            d.with_chunks(&[0, 1]),
            AuthenticationFailed,
        ),
        case(
            "D without its middle chunk",
            d.with_chunks(&[0, 2]),
            AuthenticationFailed,
        ),
        case(
            "D with chunks 0 and 1 swapped",
            d.with_chunks(&[1, 0, 2]),
            AuthenticationFailed,
        ),
        case(
            "D with chunk 0 in place of chunk 1",
            d.with_chunks(&[0, 0, 2]),
            AuthenticationFailed,
        ),
        case(
            "C followed by a copy of its final chunk (extension)",
            extended(&c, "C followed by a copy of its final chunk (extension)"),
            AuthenticationFailed,
        ),
        case(
            "D followed by a copy of its final chunk (extension)",
            extended(&d, "D followed by a copy of its final chunk (extension)"),
            AuthenticationFailed,
        ),
        case(
            "header of D followed by the body of C",
            [d.header.clone(), c_body].concat(),
            AuthenticationFailed,
        ),
    ]
}

/// The cases that depend on what the caller passes in, and vector E.
fn reader_input_cases() -> Vec<Case> {
    let a = vector_a;
    let d = Rebuilt::of("D");
    let b_object_id: [u8; OBJECT_ID_LEN] = vector_bytes("B", "header")[3..].try_into().unwrap();
    vec![
        case("E (non_canonical)", vector_e(), HistoryError::Malformed),
        Case {
            expected_object_id: Some(b_object_id),
            ..case(
                "A opened with the expected object id of B",
                a(),
                HistoryError::ObjectIdMismatch,
            )
        },
        Case {
            cap: 131_171,
            ..case(
                "D opened with a plaintext cap of 131171 bytes",
                d.object(),
                HistoryError::TooLarge,
            )
        },
    ]
}

fn listed_error_name(error: HistoryError) -> &'static str {
    match error {
        HistoryError::Malformed => "Malformed",
        HistoryError::FormatVersionBelowFloor => "FormatVersionBelowFloor",
        HistoryError::FormatVersionUnknown => "FormatVersionUnknown",
        HistoryError::CipherBelowFloor => "CipherBelowFloor",
        HistoryError::CipherUnknown => "CipherUnknown",
        HistoryError::KeyVersionBelowFloor => "KeyVersionBelowFloor",
        HistoryError::KeyVersionUnknown => "KeyVersionUnknown",
        HistoryError::ObjectIdMismatch => "ObjectIdMismatch",
        HistoryError::TooLarge => "TooLarge",
        HistoryError::AuthenticationFailed => "AuthenticationFailed",
        HistoryError::ClockUnavailable => "ClockUnavailable",
        HistoryError::Internal => "Internal",
    }
}

#[test]
fn the_table_covers_the_negative_list_of_the_vector_file_in_both_directions() {
    let file = vector_file();
    let in_file: Vec<&str> = file["negative"]
        .as_array()
        .expect("negative list")
        .iter()
        .map(|case| case["case"].as_str().expect("case text"))
        .collect();
    let mut ours: Vec<&str> = cases().iter().map(|case| case.text).collect();
    ours.push(FLIPS_CASE);
    ours.extend(DEFERRED_TO_SEAL_AND_OPEN);
    assert_eq!(in_file.len(), 26, "the vector file lists 26 negative cases");
    assert_eq!(ours.len(), in_file.len());
    let in_file: BTreeSet<&str> = in_file.into_iter().collect();
    let ours: BTreeSet<&str> = ours.into_iter().collect();
    assert_eq!(in_file.len(), 26, "no duplicate case text in the file");
    assert_eq!(in_file, ours);
    assert!(
        DEFERRED_TO_SEAL_AND_OPEN.is_empty(),
        "nothing is deferred any more"
    );
}

#[test]
fn every_negative_case_gets_the_error_that_the_vector_file_lists() {
    let file = vector_file();
    let listed = file["negative"].as_array().expect("negative list");
    let seed = seed();
    for case in cases() {
        let expected = listed
            .iter()
            .find(|entry| entry["case"] == case.text)
            .and_then(|entry| entry["expected"].as_str())
            .expect("the case is in the file");
        let error = case.outcome.expect_err("every case is refused");
        assert_eq!(listed_error_name(error), expected, "{}: table", case.text);
        assert_eq!(
            open_object(
                &seed,
                &case.object,
                case.cap,
                case.expected_object_id.as_ref()
            )
            .err(),
            Some(error),
            "{}",
            case.text
        );
    }
}

#[test]
fn the_header_errors_come_from_the_header_alone() {
    // The same objects through `HistoryHeader::parse`: the header-class cases are
    // refused there, and the others have a valid header and are refused later.
    for case in cases() {
        let header_class = matches!(
            case.outcome,
            Err(HistoryError::FormatVersionBelowFloor
                | HistoryError::FormatVersionUnknown
                | HistoryError::CipherBelowFloor
                | HistoryError::CipherUnknown
                | HistoryError::KeyVersionBelowFloor
                | HistoryError::KeyVersionUnknown)
        ) || case.text == "empty input"
            || case.text == "first 34 bytes of A";
        assert_eq!(
            header_outcome(&case.object) == case.outcome,
            header_class,
            "{}",
            case.text
        );
    }
}

#[test]
fn the_280_header_flips_are_refused_by_the_public_reader() {
    // 24 version bits: refused by the version checks. 256 object-id bits: a valid
    // header, a different object key and AAD, so the first tag fails.
    let seed = seed();
    let object = vector_a();
    let (mut by_version_check, mut by_tag) = (0, 0);
    for bit in 0..HEADER_LEN * 8 {
        let mut flipped = object.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        match open_object(&seed, &flipped, NO_CAP, None) {
            Err(HistoryError::AuthenticationFailed) => {
                assert!(bit >= 24, "bit {bit}");
                by_tag += 1;
            }
            Err(_) => {
                assert!(bit < 24, "bit {bit}");
                by_version_check += 1;
            }
            Ok(_) => panic!("bit {bit}: a flipped header opened"),
        }
    }
    assert_eq!((by_version_check, by_tag), (24, 256));
}

#[test]
fn the_reader_opens_vectors_a_to_d_to_their_plaintexts_through_the_public_api() {
    let seed = seed();
    let a = open_object(&seed, &vector_a(), NO_CAP, None).expect("A");
    assert_eq!(&a[..], b"Pigeon Swarm history object, test vector A.");
    let b = open_object(&seed, &vector_bytes("B", "object"), NO_CAP, None).expect("B");
    assert!(b.is_empty());
    for (name, len) in [("C", 65_536), ("D", 131_172)] {
        let plaintext = open_object(&seed, &Rebuilt::of(name).object(), NO_CAP, None).expect(name);
        assert_eq!(&plaintext[..], &pattern(len)[..], "vector {name}");
    }
}

#[test]
fn a_body_that_no_canonical_chunk_sequence_has_is_malformed_before_any_tag_check() {
    // ADR 0019 section 2.7 step 7, the lengths the vector file has no case for:
    // a body shorter than a tag, one that ends with 1 to 15 stray bytes after a
    // full chunk, and an empty final chunk after a full one. The bytes after the
    // header are zeros, so a tag check could only answer `AuthenticationFailed`.
    let seed = seed();
    let header = vector_a()[..HEADER_LEN].to_vec();
    for body_len in [
        0,
        1,
        15,
        FULL_CHUNK_LEN + 1,
        FULL_CHUNK_LEN + 15,
        FULL_CHUNK_LEN + 16,
        2 * FULL_CHUNK_LEN + 7,
    ] {
        let object = [header.clone(), vec![0; body_len]].concat();
        assert_eq!(
            open_object(&seed, &object, NO_CAP, None).err(),
            Some(HistoryError::Malformed),
            "body of {body_len} bytes"
        );
    }
    let well_formed = [header, vec![0; 17]].concat();
    assert_eq!(
        open_object(&seed, &well_formed, NO_CAP, None).err(),
        Some(HistoryError::AuthenticationFailed),
        "a body of 17 bytes is one chunk of one byte, refused by its tag"
    );
}

#[test]
fn the_expected_object_id_and_the_cap_are_inclusive_checks() {
    let seed = seed();
    let a = vector_a();
    let own_id: [u8; OBJECT_ID_LEN] = a[3..HEADER_LEN].try_into().unwrap();
    assert!(open_object(&seed, &a, NO_CAP, Some(&own_id)).is_ok());
    assert!(
        open_object(&seed, &a, 43, None).is_ok(),
        "the cap equals the plaintext length"
    );
    assert_eq!(
        open_object(&seed, &a, 42, None).err(),
        Some(HistoryError::TooLarge)
    );
}

#[test]
fn every_value_of_the_three_version_bytes_gets_below_floor_ok_or_unknown() {
    for value in 0..=u8::MAX {
        let (format, cipher, key) = (
            header_outcome(&with_byte(vector_a(), 0, value)),
            header_outcome(&with_byte(vector_a(), 1, value)),
            header_outcome(&with_byte(vector_a(), 2, value)),
        );
        let expected = |below, unknown| match value {
            0 => Err(below),
            1 => Ok(()),
            _ => Err(unknown),
        };
        assert_eq!(
            format,
            expected(
                HistoryError::FormatVersionBelowFloor,
                HistoryError::FormatVersionUnknown
            ),
            "format version {value}"
        );
        assert_eq!(
            cipher,
            expected(HistoryError::CipherBelowFloor, HistoryError::CipherUnknown),
            "cipher id {value}"
        );
        assert_eq!(
            key,
            expected(
                HistoryError::KeyVersionBelowFloor,
                HistoryError::KeyVersionUnknown
            ),
            "key version {value}"
        );
    }
}

#[test]
fn the_six_version_refusals_are_six_distinct_errors() {
    let refusals: BTreeSet<&str> = [
        with_byte(vector_a(), 0, 0),
        with_byte(vector_a(), 0, 2),
        with_byte(vector_a(), 1, 0),
        with_byte(vector_a(), 1, 2),
        with_byte(vector_a(), 2, 0),
        with_byte(vector_a(), 2, 2),
    ]
    .iter()
    .map(|object| listed_error_name(header_outcome(object).expect_err("refused")))
    .collect();
    assert_eq!(refusals.len(), 6);
}

#[test]
fn only_the_flips_of_the_three_version_bytes_are_refused_by_the_header_alone() {
    // ADR 0019 section 2.9 test 3, the public-reader half: a flipped bit in the
    // format version, the cipher id or the key version is refused as above. The
    // other 256 flips (the object id) leave a valid header; the AEAD catches them
    // (`the_280_header_flips_are_refused_by_the_public_reader` above, and the
    // 560 bypassed runs in `src/history/pq6_tests.rs`).
    let object = vector_a();
    let mut refused = 0;
    let mut accepted = 0;
    for bit in 0..HEADER_LEN * 8 {
        let mut flipped = object.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        match header_outcome(&flipped) {
            Ok(()) => accepted += 1,
            Err(error) => {
                assert!(bit < 24, "bit {bit} refused with {error:?}");
                refused += 1;
            }
        }
    }
    assert_eq!((refused, accepted), (24, 256));
}

#[test]
fn the_header_of_vector_a_parses_and_encodes_to_the_same_35_bytes() {
    let object = vector_a();
    let header = HistoryHeader::parse(&object).expect("vector A");
    assert_eq!(header.to_bytes().to_vec(), object[..HEADER_LEN]);
    assert_eq!(header.to_bytes().to_vec(), vector_bytes("A", "header"));
    assert_eq!(
        (
            header.format_version(),
            header.cipher_id(),
            header.key_version()
        ),
        (FORMAT_VERSION, CIPHER_ID, KEY_VERSION)
    );
    assert_eq!(header.object_id()[..], object[3..HEADER_LEN]);
}

#[test]
fn the_current_header_of_every_vector_encodes_to_the_vector_header() {
    for name in ["A", "B", "C", "D"] {
        let expected = vector_bytes(name, "header");
        let object_id: [u8; OBJECT_ID_LEN] = expected[3..].try_into().expect("32 bytes");
        assert_eq!(
            HistoryHeader::current(object_id).to_bytes().to_vec(),
            expected,
            "vector {name}: {}",
            hex(&expected)
        );
    }
}

#[test]
fn encoding_refuses_a_below_floor_and_an_unknown_value_of_each_field() {
    let id = [7_u8; OBJECT_ID_LEN];
    let cases = [
        ((0, 1, 1), HistoryError::FormatVersionBelowFloor),
        ((2, 1, 1), HistoryError::FormatVersionUnknown),
        ((1, 0, 1), HistoryError::CipherBelowFloor),
        ((1, 2, 1), HistoryError::CipherUnknown),
        ((1, 1, 0), HistoryError::KeyVersionBelowFloor),
        ((1, 1, 2), HistoryError::KeyVersionUnknown),
    ];
    for ((format, cipher, key), expected) in cases {
        assert_eq!(
            HistoryHeader::from_parts(format, cipher, key, id),
            Err(expected),
            "({format}, {cipher}, {key})"
        );
    }
}

#[test]
fn the_errors_name_the_problem_and_carry_no_input_byte() {
    let object = with_byte(vector_a(), 1, 0xEE);
    let error = HistoryHeader::parse(&object).expect_err("unknown cipher");
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("ee") && !shown.contains("EE") && !shown.contains("238"));
}
