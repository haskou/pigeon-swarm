// SPDX-License-Identifier: AGPL-3.0-only
//! The session code reaches libsignal only through the key adapter: no file of
//! `src/session.rs` and `src/session/` names `libsignal_protocol`,
//! `libsignal_core`, `libsignal_account_keys`, `signal_crypto` or `spqr`, and
//! none pulls another file in with `include!` or a `path` attribute, except the
//! exact files of [`LISTED`].
//!
//! The list is exact in both directions: a new hit and a listed file that no
//! longer names libsignal both fail. The match is on the whole word anywhere in
//! the file, comments included, so no normalising step can hide a path. This
//! is a transitional text check: once `pigeon-crypto` has no libsignal edge,
//! the compiler refuses every such name (unresolved crate).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach them: a failed setup is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use crate::keys_inputs::{InputError, files_below};

/// The libsignal crates, as they are named in Rust paths.
const LIBSIGNAL_CRATES: [&str; 5] = [
    "libsignal_protocol",
    "libsignal_core",
    "libsignal_account_keys",
    "signal_crypto",
    "spqr",
];

/// The two ways a session file can make the compiler read a file the scan
/// does not cover.
const FILE_INCLUSIONS: [&str; 2] = ["include!", "#[path"];

/// The session files that may still name libsignal: the decrypt call and the
/// floor tests, which move with the adapter crate.
const LISTED: [&str; 2] = ["src/session/decrypt.rs", "src/session/floor/tests.rs"];

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Whether `word` occurs in `text` with no identifier character right before
/// it and, when `word` ends in one, none right after it.
fn contains_word(text: &str, word: &str) -> bool {
    let bytes = text.as_bytes();
    let ends_in_identifier = word.bytes().last().is_some_and(is_identifier_byte);
    text.match_indices(word).any(|(start, _)| {
        let end = start + word.len();
        let free_before = start == 0 || !is_identifier_byte(bytes[start - 1]);
        let free_after =
            !ends_in_identifier || bytes.get(end).is_none_or(|byte| !is_identifier_byte(*byte));
        free_before && free_after
    })
}

fn is_hit(text: &str) -> bool {
    LIBSIGNAL_CRATES
        .iter()
        .chain(FILE_INCLUSIONS.iter())
        .any(|word| contains_word(text, word))
}

/// Every file of `src/session.rs` and `src/session/` below `root` that is a
/// hit, sorted. A missing `src/session.rs` or `src/session/`, a link and a
/// file that is not UTF-8 text are errors, never an empty list.
fn hits(root: &Path) -> Result<Vec<String>, InputError> {
    let mut files = files_below(root, &root.join("src/session.rs"))?;
    files.extend(files_below(root, &root.join("src/session"))?);
    let mut found = Vec::new();
    for file in files {
        let path = root.join(&file);
        let text = fs::read_to_string(&path).map_err(|error| InputError::Io(path, error))?;
        if is_hit(&text) {
            found.push(file);
        }
    }
    found.sort();
    Ok(found)
}

#[test]
fn only_the_listed_session_files_name_libsignal() {
    let found = hits(&crate_root()).expect("the session sources are readable");
    assert_eq!(found, LISTED, "session files that name libsignal");
}

// ---------------------------------------------------------------- controls

/// A tree with a clean `src/session.rs`, the listed files naming libsignal and
/// `extra` files written as given.
fn tree(extra: &[(&str, &str)]) -> TempDir {
    let directory = tempfile::tempdir().expect("temporary directory");
    let mut files = vec![
        ("src/session.rs", "//! The session.\npub mod decrypt;\n"),
        (
            "src/session/decrypt.rs",
            "use libsignal_protocol::message_decrypt;\n",
        ),
        (
            "src/session/floor/tests.rs",
            "use libsignal_protocol::SessionUsabilityRequirements;\n",
        ),
    ];
    files.extend_from_slice(extra);
    for (file, text) in files {
        let path = directory.path().join(file);
        fs::create_dir_all(path.parent().expect("a parent")).expect("directories");
        fs::write(path, text).expect("fixture file");
    }
    directory
}

fn hits_in(extra: &[(&str, &str)]) -> Vec<String> {
    let directory = tree(extra);
    hits(directory.path()).expect("the fixture is readable")
}

#[test]
fn the_unchanged_fixture_has_only_the_listed_hits() {
    assert_eq!(hits_in(&[]), LISTED);
}

#[test]
fn every_planted_libsignal_name_in_another_session_file_is_a_hit() {
    let planted = [
        (
            "src/session/a_use.rs",
            "use libsignal_protocol::SessionRecord;\n",
        ),
        (
            "src/session/b_full_path.rs",
            "fn f() { libsignal_protocol::message_encrypt(); }\n",
        ),
        (
            "src/session/c_leading_colons.rs",
            "use ::libsignal_core::ProtocolAddress;\n",
        ),
        (
            "src/session/d_rename.rs",
            "use libsignal_protocol as sig;\n",
        ),
        ("src/session/e_extern.rs", "extern crate signal_crypto;\n"),
        ("src/session/f_glob.rs", "use spqr::*;\n"),
        (
            "src/session/g_nested.rs",
            "use {std::fmt, libsignal_account_keys::BackupKey};\n",
        ),
        (
            "src/session/h_raw.rs",
            "type T = r#libsignal_protocol::SessionRecord;\n",
        ),
        (
            "src/session/i_doc.rs",
            "/// Wraps `libsignal_protocol::SessionRecord`.\npub struct S;\n",
        ),
        ("src/session/j_include.rs", "include!(\"../framing.rs\");\n"),
        (
            "src/session/k_path.rs",
            "#[path = \"../keys/x.rs\"]\nmod x;\n",
        ),
        (
            "src/session/deep/er/l_nested_dir.rs",
            "use libsignal_protocol::CiphertextMessage;\n",
        ),
        ("src/session/m_not_rust.txt", "libsignal_protocol\n"),
    ];
    let mut expected: Vec<String> = LISTED.iter().map(|file| (*file).to_owned()).collect();
    expected.extend(planted.iter().map(|(file, _)| (*file).to_owned()));
    expected.sort();
    assert_eq!(hits_in(&planted), expected);
}

#[test]
fn a_planted_name_in_the_parent_session_file_is_a_hit() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let files = [
        (
            "src/session.rs",
            "use libsignal_protocol::ProtocolAddress;\n",
        ),
        ("src/session/decrypt.rs", "use libsignal_protocol::X;\n"),
        ("src/session/floor/tests.rs", "use libsignal_protocol::Y;\n"),
    ];
    for (file, text) in files {
        let path = directory.path().join(file);
        fs::create_dir_all(path.parent().expect("a parent")).expect("directories");
        fs::write(path, text).expect("fixture file");
    }
    let found = hits(directory.path()).expect("readable");
    assert_eq!(
        found,
        [
            "src/session.rs",
            "src/session/decrypt.rs",
            "src/session/floor/tests.rs"
        ]
    );
}

#[test]
fn words_that_only_look_alike_are_no_hit() {
    let clean = [
        (
            "src/session/a_prose.rs",
            "//! A libsignal session with the SPQR state.\n",
        ),
        (
            "src/session/b_longer_names.rs",
            "let libsignal_protocolx = 1; let my_spqr_state = 2; let signal_crypto_ok = 3;\n",
        ),
        (
            "src/session/c_data_include.rs",
            "const R: &str = include_str!(\"x.txt\");\n",
        ),
        (
            "src/session/d_field.rs",
            "struct P { path: u8 }\nfn f(p: P) -> u8 { p.path }\n",
        ),
    ];
    assert_eq!(hits_in(&clean), LISTED);
}

#[test]
fn a_listed_file_that_names_no_libsignal_breaks_the_exact_list() {
    let directory = tree(&[]);
    fs::write(
        directory.path().join("src/session/decrypt.rs"),
        "//! Decrypts.\n",
    )
    .expect("fixture file");
    let found = hits(directory.path()).expect("readable");
    assert_ne!(found, LISTED, "a stale entry of the list is seen");
    assert_eq!(found, ["src/session/floor/tests.rs"]);
}

#[test]
fn missing_or_empty_inputs_are_errors_not_a_pass() {
    let empty = tempfile::tempdir().expect("temporary directory");
    assert!(
        hits(empty.path()).is_err(),
        "no src/session.rs and no src/session/"
    );

    let only_parent = tempfile::tempdir().expect("temporary directory");
    fs::create_dir_all(only_parent.path().join("src/session")).expect("directories");
    assert!(
        hits(only_parent.path()).is_err(),
        "no src/session.rs is an error"
    );

    let directory = tree(&[]);
    fs::write(
        directory.path().join("src/session/not_utf8.rs"),
        [0xff, 0xfe, 0x00],
    )
    .expect("fixture file");
    assert!(
        hits(directory.path()).is_err(),
        "an unreadable file is an error"
    );
}

#[test]
fn a_link_in_the_session_tree_is_an_error() {
    let directory = tree(&[]);
    let outside = directory.path().join("outside.rs");
    fs::write(&outside, "use libsignal_protocol::SessionRecord;\n").expect("fixture file");
    std::os::unix::fs::symlink(&outside, directory.path().join("src/session/linked.rs"))
        .expect("symlink");
    assert!(matches!(
        hits(directory.path()),
        Err(InputError::Symlink(_))
    ));
}
