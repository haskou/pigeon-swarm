// SPDX-License-Identifier: AGPL-3.0-only
//! The one reader of `tests/fixtures/libsignal_crates.txt`, the list of the
//! libsignal crates as they are named in Rust paths. The public inventory
//! refuses a line or a path that names one of them, and the exit test of the
//! key adapter (`tests/it/keys_boundary.rs`) finds every file that names one.
//! The names live in a file that is not Rust, so no scanned source names them.

/// Crates besides libsignal that no public path of the public surface may
/// reach: the primitive layer of the key derivations, whose values reach this
/// crate's code only (ADR 0004 section 3), the hash, MAC, KDF and
/// password-hash crates, whose raw types would hand out the primitive with a
/// chosen key, label or cost, and the generator crates (`rand09` is the
/// workspace name of `rand`), whose generators would let a caller choose the
/// bytes of a draw (ADR 0013 section 3.8 rule 4).
const REFUSED_CRATES: [&str; 12] = [
    "pigeon_crypto_primitives",
    "hkdf",
    "hmac",
    "sha2",
    "digest",
    "argon2",
    "password_hash",
    "blake2",
    "rand",
    "rand09",
    "rand_core",
    "getrandom",
];

/// The public lines that name a refused crate and are accepted: the two
/// generator trait impls of the aborting draw path of the primitive layer, the
/// one generator handed to libsignal (ADR 0013 section 3.8 rule 8). A third
/// generator impl, or a generator in a signature, is refused.
pub const ACCEPTED_LINES: [&str; 2] = [
    "impl CryptoRng for random::AbortingRng",
    "impl RngCore for random::AbortingRng",
];

/// The fixture: one crate name per line after the comment lines.
const FIXTURE: &str = include_str!("../fixtures/libsignal_crates.txt");

/// The crate names of the fixture: every line that is not empty and not a
/// comment.
pub fn crate_names() -> Vec<&'static str> {
    FIXTURE
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// Whether `byte` can be part of an identifier.
pub fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Whether `word` occurs in `text` with no identifier character right before
/// or right after it.
pub fn contains_word(text: &str, word: &str) -> bool {
    let bytes = text.as_bytes();
    text.match_indices(word).any(|(start, _)| {
        let end = start + word.len();
        let free_before = start == 0 || !is_identifier_byte(bytes[start - 1]);
        let free_after = bytes.get(end).is_none_or(|byte| !is_identifier_byte(*byte));
        free_before && free_after
    })
}

/// Whether `text` names a libsignal crate: a crate of the fixture as a whole
/// word, or any word that contains `libsignal` (a crate libsignal adds later
/// is refused before the fixture lists it).
pub fn names_libsignal(text: &str) -> bool {
    text.contains("libsignal")
        || crate_names()
            .into_iter()
            .any(|name| contains_word(text, name))
}

/// The refused crate that the resolved external path `path` starts with, if
/// any: the first segment of `hkdf::Hkdf` or `::sha2::Sha256`.
pub fn refused_crate(path: &str) -> Option<&'static str> {
    let first = path.trim_start_matches(':').split("::").next()?;
    REFUSED_CRATES.into_iter().find(|name| *name == first)
}
