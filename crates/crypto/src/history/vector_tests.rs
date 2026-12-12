// SPDX-License-Identifier: AGPL-3.0-only
//! The frozen vectors of ADR 0019 section 3 (`docs/adr/vectors/0019-history-v1.json`),
//! reproduced by the writer byte for byte and read back by the reader (ADR 0019
//! section 2.9 test 1, vectors A to E). Every key, tag and nonce here comes from
//! the vector file, which an independent oracle (Python standard library HKDF and
//! OpenSSL AES) produced; nothing is computed by the code under test and then
//! compared with itself.

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::chunks::{FULL_CHUNK_LEN, chunk_nonce};
use super::error::HistoryError;
use super::keys::{ObjectKey, kdf_calls};
use super::object_id::{self, ProcessStamp};
use super::open::open_object;
use super::seal::seal_with_object_id;
use super::{HEADER_LEN, HistoryHeader, OBJECT_ID_LEN};
use crate::random::tests::with_planted_r;
use crate::seed::Seed;
use pigeon_crypto_primitives::random::hedge::HedgeKey;
use pigeon_keys::aead;

/// The cap used where a vector test does not exercise the cap: the largest value.
pub(super) const NO_CAP: u32 = u32::MAX;

/// The vector file, read at run time like `tests/it/history_header.rs` does.
const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/adr/vectors/0019-history-v1.json"
);

pub(super) fn vector_file() -> Value {
    let text = std::fs::read_to_string(VECTORS_PATH).expect("the vector file is checked in");
    serde_json::from_str(&text).expect("the vector file is JSON")
}

pub(super) fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

pub(super) fn field(value: &Value, name: &str) -> Vec<u8> {
    from_hex(value[name].as_str().expect("hex field"))
}

/// Vector `name` (`"A"` to `"D"`).
pub(super) fn vector(file: &Value, name: &str) -> Value {
    file["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .find(|vector| vector["name"] == name)
        .expect("vector present")
        .clone()
}

/// The seed of the vector file (ADR 0001 vector 1): a test value, not an account.
pub(super) fn vector_seed(file: &Value) -> Seed {
    Seed::from_provisioning(file["seed"].as_str().expect("seed").as_bytes()).expect("canonical")
}

/// Byte `i` is `i mod 251`, the plaintext of vectors C and D.
pub(super) fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| u8::try_from(index % 251).expect("below 251"))
        .collect()
}

/// The plaintext of vector `name`, rebuilt from the recipe in the file.
pub(super) fn plaintext_of(file: &Value, name: &str) -> Vec<u8> {
    let vector = vector(file, name);
    let plaintext = match name {
        "A" => vector["plaintext_ascii"]
            .as_str()
            .expect("ascii")
            .as_bytes()
            .to_vec(),
        "B" => Vec::new(),
        _ => {
            pattern(usize::try_from(vector["plaintext_len"].as_u64().expect("len")).expect("fits"))
        }
    };
    assert_eq!(
        sha256_hex(&plaintext),
        vector["plaintext_sha256"].as_str().expect("sha256"),
        "vector {name}: the rebuilt plaintext is the one of the file"
    );
    plaintext
}

pub(super) fn object_id_of(file: &Value, name: &str) -> [u8; OBJECT_ID_LEN] {
    field(&vector(file, name), "header")[3..]
        .try_into()
        .expect("32 bytes")
}

/// Seals vector `name` with the object id of the file.
pub(super) fn seal_vector(file: &Value, name: &str) -> Vec<u8> {
    let history_key = vector_seed(file).history_key(1).expect("history key");
    seal_with_object_id(
        &history_key,
        object_id_of(file, name),
        &plaintext_of(file, name),
        NO_CAP,
    )
    .expect("seal")
}

#[test]
fn the_history_key_of_the_vector_seed_is_the_one_of_the_file() {
    let file = vector_file();
    let history_key = vector_seed(&file).history_key(1).expect("history key");
    assert_eq!(
        history_key.bytes_for_test().to_vec(),
        from_hex(file["history_key"].as_str().expect("hex"))
    );
}

#[test]
fn the_object_id_of_vector_a_is_the_hedged_derivation_of_the_file() {
    let file = vector_file();
    let derivation = &file["object_id_derivation"];
    let r: [u8; 32] = field(derivation, "r").try_into().expect("32 bytes");
    let hedge_key =
        HedgeKey::from_test_bytes(field(derivation, "hk").try_into().expect("32 bytes"));
    let stamp = ProcessStamp::from_parts(
        derivation["process_start_ms"].as_u64().expect("start"),
        derivation["counter"].as_u64().expect("counter"),
    );
    let plaintext = plaintext_of(&file, "A");
    let expected = field(derivation, "object_id");
    assert_eq!(
        object_id::derive(&r, &hedge_key, &plaintext, stamp)
            .expect("derive")
            .to_vec(),
        expected
    );
    // The same value through the draw path, with the planted R of the file.
    let drawn = with_planted_r(r, || object_id::fresh(&hedge_key, &plaintext, stamp));
    assert_eq!(drawn.expect("fresh").to_vec(), expected);
    assert_eq!(object_id_of(&file, "A").to_vec(), expected);
}

#[test]
fn the_object_keys_of_vectors_a_to_d_are_the_ones_of_the_file() {
    let file = vector_file();
    let history_key = vector_seed(&file).history_key(1).expect("history key");
    for name in ["A", "B", "C", "D"] {
        let vector = vector(&file, name);
        let header = HistoryHeader::parse(&field(&vector, "header")).expect("header");
        let object_key = ObjectKey::derive(&history_key, &header).expect("object key");
        assert_eq!(
            object_key.bytes_for_test().to_vec(),
            field(&vector, "object_key"),
            "vector {name}"
        );
    }
}

#[test]
fn the_writer_reproduces_vectors_a_and_b_byte_for_byte() {
    let file = vector_file();
    for name in ["A", "B"] {
        assert_eq!(
            seal_vector(&file, name),
            field(&vector(&file, name), "object"),
            "vector {name}"
        );
    }
}

#[test]
fn the_writer_reproduces_vectors_c_and_d_by_length_hash_nonce_and_tag() {
    let file = vector_file();
    for name in ["C", "D"] {
        let vector = vector(&file, name);
        let object = seal_vector(&file, name);
        assert_eq!(
            object.len() as u64,
            vector["object_len"].as_u64().expect("len")
        );
        assert_eq!(
            sha256_hex(&object),
            vector["object_sha256"].as_str().expect("sha256"),
            "vector {name}"
        );
        let chunks = vector["chunks"].as_array().expect("chunks");
        for (index, chunk) in chunks.iter().enumerate() {
            let end = HEADER_LEN
                + FULL_CHUNK_LEN * index
                + usize::try_from(chunk["sealed_len"].as_u64().expect("sealed_len")).expect("fits");
            assert_eq!(
                object[end - 16..end].to_vec(),
                field(chunk, "tag"),
                "vector {name} chunk {index}"
            );
            let nonce = chunk_nonce(
                u32::try_from(index).expect("small"),
                chunk["final"].as_bool().expect("final"),
            );
            assert_eq!(
                nonce.to_vec(),
                field(chunk, "nonce"),
                "vector {name} chunk {index}"
            );
        }
    }
}

#[test]
fn the_reader_opens_vectors_a_to_d_to_their_plaintexts() {
    let file = vector_file();
    let seed = vector_seed(&file);
    for name in ["A", "B"] {
        let object = field(&vector(&file, name), "object");
        let plaintext = open_object(&seed, &object, NO_CAP, None).expect("open");
        assert_eq!(*plaintext, plaintext_of(&file, name), "vector {name}");
    }
    for name in ["C", "D"] {
        // C and D are only kept as hashes in the file: the object is rebuilt
        // from the plaintext and checked against the frozen hash first.
        let object = seal_vector(&file, name);
        assert_eq!(
            sha256_hex(&object),
            vector(&file, name)["object_sha256"]
                .as_str()
                .expect("sha256")
        );
        let plaintext = open_object(&seed, &object, NO_CAP, None).expect("open");
        assert_eq!(*plaintext, plaintext_of(&file, name), "vector {name}");
    }
}

/// Seals one chunk with an explicit index and final flag, so a non-canonical
/// object (vector E) can be built and its tags shown to verify.
fn seal_chunk(
    object_key: &ObjectKey,
    header: &[u8],
    index: u32,
    is_final: bool,
    plaintext: &[u8],
) -> Vec<u8> {
    let mut sealed = plaintext.to_vec();
    let tag = aead::seal_object(
        object_key.aead_key(),
        &chunk_nonce(index, is_final),
        header,
        &mut sealed,
    )
    .expect("key");
    sealed.extend_from_slice(&tag);
    sealed
}

/// The pieces of vector E: the header and object key of C, then the plaintext
/// of C as a full chunk with final flag 0 and an empty chunk with index 1 and
/// final flag 1 (`non_canonical.recipe` of the file).
pub(super) struct VectorE {
    pub(super) header: Vec<u8>,
    pub(super) object_key: ObjectKey,
    pub(super) first: Vec<u8>,
    pub(super) second: Vec<u8>,
}

impl VectorE {
    pub(super) fn build(file: &Value) -> Self {
        let c = vector(file, "C");
        let header = field(&c, "header");
        let object_key = object_key_of(file, &header);
        assert_eq!(
            object_key.bytes_for_test().to_vec(),
            field(&c, "object_key"),
            "the key derived from the header of C is the one of the file"
        );
        let first = seal_chunk(&object_key, &header, 0, false, &plaintext_of(file, "C"));
        let second = seal_chunk(&object_key, &header, 1, true, &[]);
        Self {
            header,
            object_key,
            first,
            second,
        }
    }

    pub(super) fn object(&self) -> Vec<u8> {
        [self.header.clone(), self.first.clone(), self.second.clone()].concat()
    }
}

/// The object key of the 35 header bytes `header` and the vector seed, through
/// the derivation of the crate (the test bypass of unchecked header bytes).
fn object_key_of(file: &Value, header: &[u8]) -> ObjectKey {
    let history_key = vector_seed(file).history_key(1).expect("history key");
    let header: &[u8; HEADER_LEN] = header.try_into().expect("35 header bytes");
    ObjectKey::derive_from_unchecked_bytes(&history_key, header).expect("object key")
}

/// Opens one chunk outside the crate's reader and checks its tag verifies.
fn open_chunk(object_key: &ObjectKey, header: &[u8], index: u32, is_final: bool, sealed: &[u8]) {
    let (body, tag) = sealed.split_at(sealed.len() - 16);
    let mut plaintext = body.to_vec();
    let tag = <&[u8; 16]>::try_from(tag).expect("a tag");
    aead::open_object(
        object_key.aead_key(),
        &chunk_nonce(index, is_final),
        header,
        &mut plaintext,
        tag,
    )
    .expect("the tag verifies");
}

#[test]
fn vector_e_is_malformed_before_any_key_derivation_although_its_tags_verify() {
    let file = vector_file();
    let e = VectorE::build(&file);
    let (header, object_key, first, second) = (&e.header, &e.object_key, &e.first, &e.second);
    let object = e.object();
    let recipe = &file["non_canonical"];
    assert_eq!(
        object.len() as u64,
        recipe["object_len"].as_u64().expect("len")
    );
    assert_eq!(
        sha256_hex(&object),
        recipe["object_sha256"].as_str().expect("sha256")
    );

    // Both tags verify on their own: only the canonical-form rule refuses it.
    for (index, is_final, sealed) in [(0, false, first), (1, true, second)] {
        open_chunk(object_key, header, index, is_final, sealed);
    }

    let seed = vector_seed(&file);
    let derivations_before = kdf_calls::count();
    assert_eq!(
        open_object(&seed, &object, NO_CAP, None).err(),
        Some(HistoryError::Malformed)
    );
    assert_eq!(kdf_calls::count(), derivations_before, "no key was derived");
}

#[test]
fn the_extension_objects_of_the_file_fail_authentication() {
    let file = vector_file();
    let seed = vector_seed(&file);
    for (name, expected_len, expected_sha) in [
        (
            "C",
            131_139_u64,
            "7329d8d124bc79ef202346154f6adc97799dfbe265c412e0214c26d14c23fb04",
        ),
        (
            "D",
            131_371,
            "a601171a7934e0c95ab1449c79e9bfb9473244a330e546027fa89f3174361d67",
        ),
    ] {
        let mut object = seal_vector(&file, name);
        let final_chunk = object[object.len() - final_chunk_len(name)..].to_vec();
        object.extend_from_slice(&final_chunk);
        assert_eq!(object.len() as u64, expected_len);
        assert_eq!(sha256_hex(&object), expected_sha);
        assert_eq!(
            open_object(&seed, &object, NO_CAP, None).err(),
            Some(HistoryError::AuthenticationFailed),
            "{name} followed by a copy of its final chunk"
        );
    }
}

/// The stored length of the final chunk of vector C (full) or D (116 bytes).
fn final_chunk_len(name: &str) -> usize {
    if name == "C" { FULL_CHUNK_LEN } else { 116 }
}
