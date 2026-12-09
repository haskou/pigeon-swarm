// SPDX-License-Identifier: AGPL-3.0-only
//! The one reader of `tests/fixtures/libsignal_crates.txt`, the list of the
//! libsignal crates as they are named in Rust paths. The public inventory
//! refuses a line or a path that names one of them, and the exit test of the
//! key adapter (`tests/it/keys_boundary.rs`) finds every file that names one.
//! The names live in a file that is not Rust, so no scanned source names them.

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
