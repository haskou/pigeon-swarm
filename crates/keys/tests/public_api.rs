// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewed files of the adapter's public API (ADR 0004 section 3) name
//! no libsignal item. `tools/refactor/public-api.sh --keys rows` (`just public-api-keys`)
//! holds the live crate equal to them: the listing of `cargo public-api` with
//! default and all features equals `tests/public-api/{default,all-features}.txt`
//! on host and wasm32, and every message of the rustc lint
//! `exported_private_dependencies` on the crate is a line of
//! `tests/public-api/exported-private.txt`. This test holds the files to the
//! rule: no line names a path into a libsignal crate, and no listing line is a
//! re-export (`pub use`, `pub extern crate`). Its controls are planted lines;
//! the planted crates of `tests/public-api/plants/` are the controls of the
//! lint row (`just public-api-keys-plants`), and their list is closed here.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach them: a failed setup is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

/// The library names of the five libsignal packages (ADR 0004 section 3).
const LIBSIGNAL_CRATES: [&str; 5] = [
    "libsignal_protocol",
    "libsignal_core",
    "libsignal_account_keys",
    "signal_crypto",
    "spqr",
];

/// Every planted crate of the lint row, one per shape that would expose a
/// libsignal item: the re-export forms, the item positions and a libsignal
/// trait implemented by a public type.
const PLANTS: [&str; 17] = [
    "associated_type",
    "cfg_not_debug_assertions",
    "cfg_not_doc",
    "deref_target",
    "extern_crate",
    "from_impl",
    "raw_return_type",
    "reexport_from_local_macro",
    "reexport_glob",
    "reexport_group",
    "reexport_in_public_module",
    "reexport_module",
    "reexport_named",
    "reexport_renamed",
    "reexport_through_self_alias",
    "reexport_whole_crate",
    "trait_impl",
];

fn api_folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/public-api")
}

fn read(name: &str) -> String {
    fs::read_to_string(api_folder().join(name)).unwrap_or_else(|error| panic!("{name}: {error}"))
}

/// Whether `line` names a path into a libsignal crate: the crate name as a
/// whole path segment followed by `::`, or quoted as the dependency of a lint
/// message. A Pigeon name that only contains the word (`libsignal_accepts`)
/// is no path.
fn names_libsignal(line: &str) -> bool {
    LIBSIGNAL_CRATES.iter().any(|name| {
        line.match_indices(name).any(|(start, _)| {
            let before = line[..start].chars().next_back();
            let after = &line[start + name.len()..];
            let segment_start = before.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
            (segment_start && after.starts_with("::"))
                || (before == Some('\'') && after.starts_with('\''))
        })
    })
}

/// The lines of a listing that break the rule.
fn refused_listing_lines(listing: &str) -> Vec<&str> {
    listing
        .lines()
        .filter(|line| {
            line.starts_with("pub use ")
                || line.starts_with("pub extern crate ")
                || names_libsignal(line)
        })
        .collect()
}

#[test]
fn the_listing_snapshots_name_no_libsignal_item_and_hold_no_re_export() {
    for name in ["default.txt", "all-features.txt"] {
        let listing = read(name);
        assert!(
            listing
                .lines()
                .any(|line| line.starts_with("pub fn pigeon_keys::curve::generate_pair")),
            "{name} is a listing of the crate"
        );
        assert_eq!(
            refused_listing_lines(&listing),
            Vec::<&str>::new(),
            "{name}"
        );
    }
}

#[test]
fn the_exported_private_dependency_list_names_no_libsignal_crate() {
    let list = read("exported-private.txt");
    assert!(list.lines().count() > 0, "the list is not empty");
    for line in list.lines() {
        assert!(
            line.contains("from private dependency '"),
            "a lint message: {line}"
        );
        assert!(!names_libsignal(line), "{line}");
    }
}

#[test]
fn each_planted_listing_line_is_refused_and_a_pigeon_name_passes() {
    for planted in [
        "pub use pigeon_keys::RawKey",
        "pub extern crate pigeon_keys::libsignal_protocol",
        "pub fn pigeon_keys::raw() -> libsignal_protocol::PublicKey",
        "impl core::convert::From<pigeon_keys::curve::CurvePublicKey> for libsignal_protocol::PublicKey",
        "pub type pigeon_keys::curve::CurvePublicKey::Target = libsignal_core::curve::PublicKey",
        "pub fn pigeon_keys::aead::seal(&signal_crypto::Aes256GcmEncryption)",
        "pub fn pigeon_keys::account(&libsignal_account_keys::AccountEntropyPool)",
        "pub fn pigeon_keys::ratchet() -> spqr::State",
    ] {
        assert_eq!(refused_listing_lines(planted), [planted], "{planted}");
    }
    for honest in [
        "pub fn pigeon_keys::test_support::libsignal_accepts(&[u8], &[u8], &[u8; 64]) -> bool",
        "pub pigeon_keys::test_support::SessionFlags::spqr: bool",
        "pub fn pigeon_keys::my_libsignal_protocol::x()",
    ] {
        assert_eq!(
            refused_listing_lines(honest),
            Vec::<&str>::new(),
            "{honest}"
        );
    }
}

#[test]
fn a_planted_lint_message_naming_a_libsignal_dependency_is_refused() {
    let planted =
        "type `PublicKey` from private dependency 'libsignal_protocol' in public interface";
    assert!(names_libsignal(planted));
    assert!(!names_libsignal(
        "trait `CryptoRng` from private dependency 'rand_core' in public interface"
    ));
}

#[test]
fn the_planted_crates_of_the_lint_row_are_the_closed_list_and_each_expects_a_libsignal_message() {
    let mut found: Vec<String> = fs::read_dir(api_folder().join("plants"))
        .expect("the plants folder")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .collect();
    found.sort();
    let expected: Vec<String> = PLANTS.iter().map(|name| format!("{name}.rs")).collect();
    assert_eq!(found, expected);
    for name in PLANTS {
        let text = read(&format!("plants/{name}.rs"));
        let expects: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("// expect: "))
            .collect();
        assert_eq!(expects.len(), 1, "{name}: one expect line");
        assert!(names_libsignal(expects[0]), "{name}: {}", expects[0]);
    }
}
