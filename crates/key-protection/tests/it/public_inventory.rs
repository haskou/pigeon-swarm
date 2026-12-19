// SPDX-License-Identifier: AGPL-3.0-only
//! The public surface of `pigeon-key-protection` equals `public_items.txt`, in
//! both directions, and names no root key (ADR 0028 section 2.5.5): no public
//! item mentions `RootKey`, `Unlocked` or `into_parts`, and none is a re-export,
//! so no dependent obtains the key or a raw callee through this crate. It
//! lends no charter and no T1 source either: no public item outside the
//! `test-support` lines names `KeyProtectionCharter`, `OsKeychainSource` or
//! `FactorSource`, so a dependent holds the opaque `T1Store` only.
//!
//! The walker is the one of `pigeon-crypto`, mounted by path. The second half is
//! the test of the rule itself: each fixture is a tiny crate in a temporary
//! directory, the unchanged one passes and every planted item fails.

#[path = "../../../crypto/tests/inventory/mod.rs"]
pub(crate) mod inventory;

use std::{fs, path::Path};

use inventory::{build_inventory, check, libsignal_crates::contains_word, parse_list};
use tempfile::TempDir;

const LIST_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/public_items.txt");
const SRC_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

/// The words no public line may contain: the key, the token that carries it and
/// the call that splits it from its raised wrap.
const KEY_WORDS: [&str; 3] = ["RootKey", "Unlocked", "into_parts"];

/// The words only a `test-support` line may contain: the charter and the T1
/// sources, which no product item returns or lends.
const LENT_WORDS: [&str; 3] = ["KeyProtectionCharter", "OsKeychainSource", "FactorSource"];

/// The list check of the inventory and the rule of this crate: no public line
/// names the root key, and no line is a re-export.
fn check_surface(source: &Path, list: &str) -> Result<Vec<String>, String> {
    let lines = check(source, list)?;
    for line in &lines {
        if line.starts_with("use ") || line.starts_with("test-support use ") {
            return Err(format!("a re-export in the public surface: {line}"));
        }
        if let Some(word) = KEY_WORDS.iter().find(|word| contains_word(line, word)) {
            return Err(format!("the public surface names `{word}`: {line}"));
        }
        if !line.starts_with("test-support ")
            && let Some(word) = LENT_WORDS.iter().find(|word| contains_word(line, word))
        {
            return Err(format!("the public surface lends `{word}`: {line}"));
        }
    }
    Ok(lines)
}

#[test]
fn the_public_surface_equals_the_checked_in_list() {
    let list = fs::read_to_string(LIST_PATH).expect("public_items.txt is checked in");
    if let Err(report) = check_surface(Path::new(SRC_PATH), &list) {
        let computed = build_inventory(Path::new(SRC_PATH)).expect("source parses");
        panic!("{report}\nCOMPUTED LIST:\n{}\n", computed.join("\n"));
    }
}

#[test]
fn the_checked_in_list_names_no_root_key_and_no_re_export() {
    let list = fs::read_to_string(LIST_PATH).expect("public_items.txt is checked in");
    let lines = parse_list(&list).expect("the list parses");

    assert_ne!(lines.len(), 0);
    for line in &lines {
        assert!(!line.contains("use "), "a re-export: {line}");
        for word in KEY_WORDS {
            assert!(!contains_word(line, word), "`{word}` in {line}");
        }
    }
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("struct handle::RootKeyHandle")),
        "the handle is the one public name of the key"
    );
}

// ---------------------------------------------------------------- fixtures

const BASE_LIB: &str = "pub mod handle;\nmod hidden;\n";

const BASE_HANDLE: &str = r"
use pigeon_crypto::local_protection::RootKey;
/// The handle.
pub struct RootKeyHandle { root_key: RootKey }
impl RootKeyHandle {
    /// An operation.
    pub fn operation(&self) -> u8 { let _ = &self.root_key; 0 }
}
";

const BASE_HIDDEN: &str = "pub(crate) fn internal() {}\n";

fn fixture(lib: &str, handle: &str) -> TempDir {
    let dir = TempDir::new().expect("temporary directory");
    let src = dir.path().join("src");
    fs::create_dir(&src).expect("src dir");
    fs::write(src.join("lib.rs"), lib).expect("lib.rs");
    fs::write(src.join("handle.rs"), handle).expect("handle.rs");
    fs::write(src.join("hidden.rs"), BASE_HIDDEN).expect("hidden.rs");
    dir
}

/// The list the source of `dir` itself gives: a planted item is then in the list
/// too, so only the rule of this crate can refuse it.
fn own_list(dir: &TempDir) -> String {
    let lines = build_inventory(&dir.path().join("src")).expect("the fixture parses");
    format!("# fixture list\n{}\n", lines.join("\n"))
}

fn planted(lib: &str, handle: &str) -> Result<Vec<String>, String> {
    let dir = fixture(lib, handle);
    check_surface(&dir.path().join("src"), &own_list(&dir))
}

#[test]
fn the_unchanged_fixture_passes_and_lists_the_handle_only() {
    let lines = planted(BASE_LIB, BASE_HANDLE).expect("the unchanged fixture passes");

    assert!(
        lines
            .iter()
            .any(|line| line == "struct handle::RootKeyHandle")
    );
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("fn handle::RootKeyHandle::operation"))
    );
    assert!(!lines.iter().any(|line| line.contains("internal")));
}

fn assert_planted_fails(handle_extra: &str, lib: &str, needle: &str) {
    let handle = format!("{BASE_HANDLE}\n{handle_extra}\n");
    let refused = planted(lib, &handle).expect_err("the planted item must be refused");
    assert!(refused.contains(needle), "expected {needle:?} in {refused}");
}

#[test]
fn a_public_function_that_names_the_root_key_is_refused() {
    assert_planted_fails(
        "pub fn leak(key: &RootKey) -> u8 { let _ = key; 0 }",
        BASE_LIB,
        "names `RootKey`",
    );
}

#[test]
fn a_public_function_that_returns_the_root_key_is_refused() {
    assert_planted_fails(
        "impl RootKeyHandle { pub fn key(&self) -> &RootKey { &self.root_key } }",
        BASE_LIB,
        "names `RootKey`",
    );
}

#[test]
fn a_public_field_of_the_root_key_is_refused() {
    let handle = BASE_HANDLE.replace("{ root_key: RootKey }", "{ pub root_key: RootKey }");
    let refused = planted(BASE_LIB, &handle).expect_err("a public field is the key");
    assert!(refused.contains("names `RootKey`"), "{refused}");
}

#[test]
fn a_public_function_that_returns_the_unlock_token_is_refused() {
    assert_planted_fails(
        "pub fn unlock() -> Option<Unlocked> { None }",
        BASE_LIB,
        "names `Unlocked`",
    );
}

#[test]
fn a_public_function_that_splits_the_key_from_its_wrap_is_refused() {
    assert_planted_fails(
        "impl RootKeyHandle { pub fn into_parts(self) -> u8 { 0 } }",
        BASE_LIB,
        "names `into_parts`",
    );
}

#[test]
fn a_public_function_that_lends_the_charter_or_a_t1_source_is_refused() {
    for (item, word) in [
        (
            "pub fn charter() -> Option<&'static pigeon_key_protection_charter::KeyProtectionCharter> { None }",
            "KeyProtectionCharter",
        ),
        (
            "pub fn source() -> Option<pigeon_platform::keystore::OsKeychainSource> { None }",
            "OsKeychainSource",
        ),
        (
            "pub fn raw(_: &dyn pigeon_platform::keystore::FactorSource) {}",
            "FactorSource",
        ),
    ] {
        assert_planted_fails(item, BASE_LIB, &format!("lends `{word}`"));
    }
}

#[test]
fn a_test_support_item_may_name_a_t1_source() {
    let handle = format!(
        "{BASE_HANDLE}\n#[cfg(feature = \"test-support\")]\npub fn double(_: Box<dyn FactorSource>) {{}}\n"
    );
    let lines = planted(BASE_LIB, &handle).expect("a test-support item is allowed");

    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("test-support fn handle::double")),
        "{lines:?}"
    );
}

#[test]
fn a_re_export_of_the_root_key_is_refused() {
    let lib = format!("{BASE_LIB}pub use pigeon_crypto::local_protection::RootKey;\n");
    let refused = planted(&lib, BASE_HANDLE).expect_err("a re-export of the key");
    assert!(refused.contains("a re-export"), "{refused}");
}

#[test]
fn a_re_export_of_a_raw_callee_is_refused() {
    let lib = format!("{BASE_LIB}pub use pigeon_crypto::local_protection::unlock_password_only;\n");
    let refused = planted(&lib, BASE_HANDLE).expect_err("a re-export of a callee");
    assert!(refused.contains("a re-export"), "{refused}");
}

#[test]
fn an_item_missing_from_the_list_or_stale_in_it_fails_in_both_directions() {
    let dir = fixture(BASE_LIB, BASE_HANDLE);
    let list = own_list(&dir);
    let extra = format!("{BASE_HANDLE}\npub fn sneaky() {{}}\n");
    let grown = fixture(BASE_LIB, &extra);
    let stale = format!("{list}fn handle::gone()\n");

    let new_item = check_surface(&grown.path().join("src"), &list);
    let stale_item = check_surface(&dir.path().join("src"), &stale);

    assert!(new_item.expect_err("a new item").contains("sneaky"));
    assert!(stale_item.expect_err("a stale line").contains("gone"));
}
