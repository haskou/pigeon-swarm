// SPDX-License-Identifier: AGPL-3.0-only
//! The public surface of `pigeon-crypto` equals `public_items.txt`, in both
//! directions (ADR 0001 section 2.7 rule 1, amendment A2).
//!
//! Adding, removing or changing a public item, field, variant, method, trait
//! impl or `derive` fails this test until the list is edited, and every edit of
//! the list needs a security review: it is the list of the places
//! where a secret or a libsignal type could leave the crate.
//!
//! The second half is the guard's own test (every guard ships tests for the
//! silent-pass cases). Each fixture is a tiny crate written to a
//! temporary directory; the unchanged fixture must pass and every planted
//! change must fail. Most probes name the external crate `libsignal`: the
//! inventory refuses every path whose crate name contains `libsignal`. The
//! real crate names come from `tests/fixtures/libsignal_crates.txt` (one probe
//! set per crate, built with `format!`), so this file names none of them.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../inventory/mod.rs"]
pub(crate) mod inventory;

use std::fs;
use std::path::Path;

use inventory::libsignal_crates::crate_names;
use inventory::{build_inventory, check, check_no_libsignal_types, parse_list};
use tempfile::TempDir;

const LIST_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/public_items.txt");
const SRC_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

#[test]
fn the_public_surface_equals_the_checked_in_list() {
    let list = fs::read_to_string(LIST_PATH).expect("public_items.txt is checked in");
    if let Err(report) = check(Path::new(SRC_PATH), &list) {
        let computed = build_inventory(Path::new(SRC_PATH)).expect("source parses");
        panic!("{report}\nCOMPUTED LIST:\n{}\n", computed.join("\n"));
    }
}

#[test]
fn the_checked_in_list_names_no_libsignal_type() {
    let list = fs::read_to_string(LIST_PATH).expect("public_items.txt is checked in");
    let lines = parse_list(&list).expect("the list parses");
    check_no_libsignal_types(&lines).expect("no libsignal type in a public line");
}

// ---------------------------------------------------------------- fixtures

/// A small crate with one secret type, a trait impl, an enum and a method.
pub(crate) const BASE_LIB: &str = r"
pub mod keys;
mod hidden;
";

pub(crate) const BASE_KEYS: &str = r"
/// A secret.
pub struct Seed(Box<[u8; 4]>);
/// Why it failed.
#[derive(Debug)]
pub enum Failure { Short, Bad { index: usize } }
impl Seed {
    /// Makes one.
    pub fn parse(text: &str) -> Result<Seed, Failure> { let _ = text; Err(Failure::Short) }
    fn private_helper(&self) {}
}
impl Drop for Seed { fn drop(&mut self) {} }
#[cfg(test)]
mod tests { pub fn only_in_tests() {} }
";

pub(crate) const BASE_HIDDEN: &str = r"
pub(crate) fn internal() {}
";

/// The list that matches the three files above.
fn base_list() -> String {
    let source = fixture(BASE_LIB, BASE_KEYS, BASE_HIDDEN);
    let lines = build_inventory(&source.path().join("src")).expect("base fixture parses");
    format!("# fixture list\n{}\n", lines.join("\n"))
}

pub(crate) fn fixture(lib: &str, keys: &str, hidden: &str) -> TempDir {
    let dir = TempDir::new().expect("temporary directory");
    let src = dir.path().join("src");
    fs::create_dir(&src).expect("src dir");
    fs::write(src.join("lib.rs"), lib).expect("lib.rs");
    fs::write(src.join("keys.rs"), keys).expect("keys.rs");
    fs::write(src.join("hidden.rs"), hidden).expect("hidden.rs");
    dir
}

fn run(dir: &TempDir, list: &str) -> Result<Vec<String>, String> {
    check(&dir.path().join("src"), list)
}

#[test]
fn the_unchanged_fixture_passes_and_lists_what_is_public() {
    let dir = fixture(BASE_LIB, BASE_KEYS, BASE_HIDDEN);
    let lines = run(&dir, &base_list()).expect("unchanged fixture passes");
    for expected in [
        "mod keys",
        "struct keys::Seed",
        "enum keys::Failure",
        "variant keys::Failure::Short",
        "variant keys::Failure::Bad{index:usize}",
        "derive Debug for keys::Failure",
        "impl Drop for keys::Seed",
    ] {
        assert!(
            lines.iter().any(|line| line == expected),
            "missing {expected}: {lines:#?}"
        );
    }
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("only_in_tests") || line.contains("private_helper")),
        "test-only and private items are not surface: {lines:#?}"
    );
}

/// Asserts `change` makes the check fail with a message containing `needle`.
fn assert_fails(keys: &str, lib: &str, needle: &str) {
    let dir = fixture(lib, keys, BASE_HIDDEN);
    let error = run(&dir, &base_list()).expect_err("the planted change must fail the inventory");
    assert!(error.contains(needle), "expected {needle:?} in:\n{error}");
}

#[test]
fn a_new_pub_fn_fails() {
    let keys = format!("{BASE_KEYS}\npub fn sneaky() {{}}\n");
    assert_fails(&keys, BASE_LIB, "fn keys::sneaky()");
}

#[test]
fn a_new_pub_method_fails() {
    let keys = format!("{BASE_KEYS}\nimpl Seed {{ pub fn bytes(&self) -> &[u8] {{ &[] }} }}\n");
    assert_fails(&keys, BASE_LIB, "fn keys::Seed::bytes(&self)");
}

#[test]
fn a_new_pub_field_fails() {
    let keys = BASE_KEYS.replace(
        "pub struct Seed(Box<[u8; 4]>);",
        "pub struct Seed(pub Box<[u8; 4]>);",
    );
    assert_fails(&keys, BASE_LIB, "field keys::Seed.0");
}

#[test]
fn a_new_trait_impl_on_a_public_type_fails() {
    let keys = format!(
        "{BASE_KEYS}\nimpl core::fmt::Debug for Seed {{ fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {{ f.write_str(\"leak\") }} }}\n"
    );
    assert_fails(&keys, BASE_LIB, "impl core::fmt::Debug for keys::Seed");
}

#[test]
fn a_new_derive_on_a_public_type_fails() {
    let keys = BASE_KEYS.replace("pub struct Seed", "#[derive(Clone)]\npub struct Seed");
    assert_fails(&keys, BASE_LIB, "derive Clone for keys::Seed");
}

#[test]
fn a_new_enum_variant_fails() {
    let keys = BASE_KEYS.replace("Short, Bad", "Short, Extra, Bad");
    assert_fails(&keys, BASE_LIB, "variant keys::Failure::Extra");
}

#[test]
fn a_removed_item_leaves_a_stale_list_entry_that_fails() {
    let keys = BASE_KEYS.replace("impl Drop for Seed { fn drop(&mut self) {} }", "");
    assert_fails(&keys, BASE_LIB, "STALE");
}

#[test]
fn a_changed_signature_fails() {
    let keys = BASE_KEYS.replace("pub fn parse(text: &str)", "pub fn parse(text: &[u8])");
    assert_fails(&keys, BASE_LIB, "fn keys::Seed::parse(text:&[u8])");
}

#[test]
fn a_macro_rules_that_defines_a_pub_fn_fails() {
    let keys =
        format!("{BASE_KEYS}\nmacro_rules! make {{ () => {{ pub fn hidden_surface() {{}} }} }}\n");
    assert_fails(&keys, BASE_LIB, "macro_rules!");
}

#[test]
fn a_macro_invocation_in_item_position_fails() {
    let keys = format!("{BASE_KEYS}\nsome_macro!(Seed);\n");
    assert_fails(&keys, BASE_LIB, "macro in item position");
}

#[test]
fn a_new_pub_use_fails_until_it_is_listed() {
    let keys = format!("{BASE_KEYS}\npub use core::fmt::Debug;\n");
    assert_fails(&keys, BASE_LIB, "use keys::Debug=core::fmt::Debug");
}

#[test]
fn a_listed_pub_use_passes() {
    let keys = format!("{BASE_KEYS}\npub use core::fmt::Debug;\n");
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    let list = format!("{}use keys::Debug=core::fmt::Debug\n", base_list());
    run(&dir, &list).expect("a listed re-export passes");
}

#[test]
fn a_renamed_pub_use_is_listed_under_its_public_name() {
    let keys = format!("{BASE_KEYS}\npub use ::core::fmt::Debug as Printable;\n");
    assert_fails(&keys, BASE_LIB, "use keys::Printable=::core::fmt::Debug");
}

#[test]
fn a_pub_use_with_a_glob_is_refused() {
    let keys = format!("{BASE_KEYS}\npub use core::fmt::*;\n");
    assert_fails(
        &keys,
        BASE_LIB,
        "pub use with a glob is not allowed: core::fmt::*",
    );
}

#[test]
fn a_pub_use_with_a_group_is_refused() {
    let keys = format!("{BASE_KEYS}\npub use core::fmt::{{Debug, Display}};\n");
    assert_fails(&keys, BASE_LIB, "pub use with a group is not allowed");
}

#[test]
fn a_pub_use_of_a_libsignal_type_fails_even_when_listed() {
    let keys = format!("{BASE_KEYS}\npub use libsignal::PrivateKey;\n");
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    let list = format!(
        "{}use keys::PrivateKey=libsignal::PrivateKey\n",
        base_list()
    );
    let error = run(&dir, &list).expect_err("must fail");
    assert!(error.contains("libsignal"), "{error}");
}

#[test]
fn a_macro_in_an_inherent_impl_fails() {
    let keys = format!("{BASE_KEYS}\nimpl Seed {{ make_methods!(); }}\n");
    assert_fails(
        &keys,
        BASE_LIB,
        "macro in the impl of keys::Seed: make_methods",
    );
}

#[test]
fn a_macro_in_a_trait_impl_fails() {
    let keys = format!("{BASE_KEYS}\nimpl core::fmt::Display for Seed {{ make_fmt!(); }}\n");
    assert_fails(&keys, BASE_LIB, "macro in the impl of keys::Seed: make_fmt");
}

#[test]
fn a_macro_in_a_trait_definition_fails() {
    let keys = format!("{BASE_KEYS}\npub trait Leaky {{ make_items!(); }}\n");
    assert_fails(&keys, BASE_LIB, "macro in a trait: make_items");
}

#[test]
fn a_macro_as_the_self_type_of_an_impl_fails() {
    let keys = format!("{BASE_KEYS}\nimpl core::fmt::Display for pick!(Seed) {{}}\n");
    assert_fails(&keys, BASE_LIB, "macro or unparsed self type in an impl");
}

#[test]
fn a_macro_inside_the_self_type_of_an_impl_fails() {
    let keys = format!("{BASE_KEYS}\nimpl core::fmt::Display for Box<pick!(Seed)> {{}}\n");
    assert_fails(&keys, BASE_LIB, "macro or unparsed self type in an impl");
}

#[test]
fn a_trait_impl_on_a_wrapped_public_type_is_listed() {
    let keys = format!("{BASE_KEYS}\npub trait Local {{}}\nimpl Local for Box<Seed> {{}}\n");
    assert_fails(&keys, BASE_LIB, "impl Local for keys::Box<Seed>");
}

#[test]
fn an_associated_type_in_an_inherent_impl_fails() {
    let keys = format!("{BASE_KEYS}\nimpl Seed {{ type Bytes = [u8; 4]; }}\n");
    assert_fails(
        &keys,
        BASE_LIB,
        "associated type in an inherent impl of keys::Seed",
    );
}

#[test]
fn an_associated_type_in_a_trait_impl_is_covered_by_the_impl_line() {
    let keys = format!(
        "{BASE_KEYS}\nimpl core::ops::Deref for Seed {{ type Target = [u8]; fn deref(&self) -> &[u8] {{ &[] }} }}\n"
    );
    assert_fails(
        &keys,
        BASE_LIB,
        "impl core::ops::Deref for keys::Seed{type Target=[u8]}",
    );
}

#[test]
fn an_unparseable_derive_fails() {
    let keys = BASE_KEYS.replace("#[derive(Debug)]", "#[derive(Debug = 1)]");
    assert_fails(&keys, BASE_LIB, "unparseable derive");
}

#[test]
fn a_pub_extern_crate_is_refused() {
    for declaration in [
        "pub extern crate libsignal;",
        "pub extern crate libsignal as lp;",
    ] {
        let keys = format!("{BASE_KEYS}\n{declaration}\n");
        assert_fails(&keys, BASE_LIB, "pub extern crate is not allowed");
    }
}

#[test]
fn a_private_extern_crate_is_not_surface() {
    let keys = format!("{BASE_KEYS}\nextern crate alloc;\n");
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    run(&dir, &base_list()).expect("a private extern crate adds no public line");
}

#[test]
fn a_pub_use_inside_a_private_module_fails() {
    let dir = fixture(BASE_LIB, BASE_KEYS, "pub use core::fmt::Debug;\n");
    let error = run(&dir, &base_list()).expect_err("must fail");
    assert!(error.contains("pub item in a private module"), "{error}");
}

#[test]
fn a_pub_item_in_a_private_module_fails() {
    let dir = fixture(BASE_LIB, BASE_KEYS, "pub fn leaked() {}\n");
    let error = run(&dir, &base_list()).expect_err("must fail");
    assert!(error.contains("pub item in a private module"), "{error}");
}

#[test]
fn a_cfg_other_than_test_on_an_item_fails() {
    let keys = format!("{BASE_KEYS}\n#[cfg(feature = \"x\")]\npub fn gated() {{}}\n");
    assert_fails(&keys, BASE_LIB, "unsupported `cfg(feature=\"x\")`");
}

#[test]
fn a_test_support_item_is_listed_and_another_feature_is_still_refused() {
    // An item behind `pigeon-crypto`'s `test-support` feature is public
    // in the dev-only feature build, so the inventory lists it and reviews its
    // signature like any other; every other feature stays refused.
    let keys = format!(
        "{BASE_KEYS}\n#[cfg(feature = \"test-support\")]\nimpl Seed {{ pub fn test_only(&self) {{}} }}\n"
    );
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    let lines =
        build_inventory(&dir.path().join("src")).expect("the test-support gate is understood");
    assert!(
        lines.contains(&"test-support fn keys::Seed::test_only(&self)".to_owned()),
        "the gated method is surface: {lines:#?}"
    );
    run(&dir, &format!("{}\n", lines.join("\n"))).expect("the computed list passes");
    let other = format!("{BASE_KEYS}\n#[cfg(feature = \"other\")]\npub fn gated() {{}}\n");
    assert_fails(&other, BASE_LIB, "unsupported `cfg(feature=\"other\")`");
}

#[test]
fn a_test_or_test_support_item_is_listed_like_a_test_support_item() {
    // `cfg(any(test, feature = "test-support"))` compiles in the
    // feature build, so its items are surface exactly like the plain feature
    // gate; only this spelling is understood, any other `any(..)` is refused.
    let keys = format!(
        "{BASE_KEYS}\n#[cfg(any(test, feature = \"test-support\"))]\nimpl Seed {{ pub fn held(&self) {{}} }}\n"
    );
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    let lines = build_inventory(&dir.path().join("src")).expect("the widened gate is understood");
    assert!(
        lines.contains(&"test-support fn keys::Seed::held(&self)".to_owned()),
        "the gated method is surface: {lines:#?}"
    );
    let reversed = format!(
        "{BASE_KEYS}\n#[cfg(any(feature = \"test-support\", test))]\npub fn gated() {{}}\n"
    );
    assert_fails(
        &reversed,
        BASE_LIB,
        "unsupported `cfg(any(feature=\"test-support\",test))`",
    );
    let other =
        format!("{BASE_KEYS}\n#[cfg(any(test, feature = \"other\"))]\npub fn gated() {{}}\n");
    assert_fails(
        &other,
        BASE_LIB,
        "unsupported `cfg(any(test,feature=\"other\"))`",
    );
}

#[test]
fn a_libsignal_type_in_a_public_signature_fails() {
    let keys = format!("{BASE_KEYS}\npub fn raw() -> libsignal::PrivateKey {{ loop {{}} }}\n");
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    let list = format!("{}fn keys::raw()->libsignal::PrivateKey\n", base_list());
    let error = run(&dir, &list).expect_err("must fail");
    assert!(error.contains("libsignal"), "{error}");
}

/// Every crate of the libsignal fixture is refused by name, in a public line,
/// in a public signature (directly and through a private alias) and in a
/// listed `pub use`; a longer identifier that only contains the name is not
/// that crate.
#[test]
fn every_crate_of_the_libsignal_fixture_is_refused_by_name() {
    let names = crate_names();
    assert!(!names.is_empty(), "the fixture lists no crate");
    for name in names {
        let line = format!("fn keys::raw()->{name}::Error");
        let error = check_no_libsignal_types(&[line])
            .err()
            .unwrap_or_else(|| panic!("{name}: a public line naming the crate passed"));
        assert!(error.contains("mentions libsignal"), "{name}: {error}");

        for keys_tail in [
            format!("pub fn raw() -> {name}::Error {{ loop {{}} }}"),
            format!("use {name} as lp;\npub fn now() -> lp::Timestamp {{ loop {{}} }}"),
        ] {
            let keys = format!("{BASE_KEYS}\n{keys_tail}\n");
            let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
            let error = build_inventory(&dir.path().join("src"))
                .expect_err("a signature that reaches the crate must be refused");
            assert!(
                error.contains("names libsignal through"),
                "{keys_tail}\nexpected a libsignal refusal:\n{error}"
            );
        }

        let keys = format!("{BASE_KEYS}\npub use {name}::Error;\n");
        assert_refused_as_libsignal(
            &keys,
            BASE_HIDDEN,
            &[&format!("use keys::Error={name}::Error")],
        );

        if !name.contains("libsignal") {
            let longer = format!("fn keys::raw()->my_{name}_types::Error");
            assert_eq!(check_no_libsignal_types(&[longer]), Ok(()), "{name}");
        }
    }
}

#[test]
fn an_unparseable_source_file_fails() {
    assert_fails("pub fn broken( {", BASE_LIB, "keys.rs");
}

#[test]
fn a_source_file_no_mod_reaches_fails() {
    let dir = fixture(BASE_LIB, BASE_KEYS, BASE_HIDDEN);
    fs::write(dir.path().join("src/orphan.rs"), "pub fn lost() {}\n").expect("orphan");
    let error = run(&dir, &base_list()).expect_err("must fail");
    assert!(error.contains("not reachable from lib.rs"), "{error}");
}

#[test]
fn a_test_only_module_file_is_reached_but_not_listed() {
    let dir = fixture(
        &format!("{BASE_LIB}#[cfg(test)]\nmod vectors;\n"),
        BASE_KEYS,
        BASE_HIDDEN,
    );
    fs::write(
        dir.path().join("src/vectors.rs"),
        "pub fn only_in_tests() {}\n",
    )
    .expect("vectors");
    run(&dir, &base_list()).expect("a test-only module file is not an orphan and not surface");
}

#[test]
fn a_file_module_declared_inside_a_test_only_module_is_still_an_orphan() {
    let dir = fixture(
        &format!("{BASE_LIB}#[cfg(test)]\nmod vectors;\n"),
        BASE_KEYS,
        BASE_HIDDEN,
    );
    fs::write(dir.path().join("src/vectors.rs"), "mod more;\n").expect("vectors");
    fs::create_dir(dir.path().join("src/vectors")).expect("dir");
    fs::write(dir.path().join("src/vectors/more.rs"), "pub fn x() {}\n").expect("more");
    let error = run(&dir, &base_list()).expect_err("must fail");
    assert!(error.contains("not reachable from lib.rs"), "{error}");
}

#[test]
fn an_empty_source_directory_fails() {
    let dir = TempDir::new().expect("temporary directory");
    fs::create_dir(dir.path().join("src")).expect("src dir");
    let error = check(&dir.path().join("src"), &base_list()).expect_err("must fail");
    assert!(error.contains("no lib.rs"), "{error}");
}

#[test]
fn a_crate_with_no_public_items_is_refused_not_passed() {
    let dir = fixture(
        "mod keys;\nmod hidden;\n",
        "pub(crate) fn a() {}\n",
        BASE_HIDDEN,
    );
    let error = run(&dir, &base_list()).expect_err("must fail");
    assert!(error.contains("no public items"), "{error}");
}

#[test]
fn an_empty_list_fails() {
    let dir = fixture(BASE_LIB, BASE_KEYS, BASE_HIDDEN);
    for list in ["", "\n\n", "# only a comment\n"] {
        let error = run(&dir, list).expect_err("must fail");
        assert!(error.contains("no entries"), "{error}");
    }
}

#[test]
fn a_list_line_of_an_unknown_format_fails() {
    let dir = fixture(BASE_LIB, BASE_KEYS, BASE_HIDDEN);
    let list = format!("{}something odd\n", base_list());
    let error = run(&dir, &list).expect_err("must fail");
    assert!(error.contains("unknown format"), "{error}");
}

#[test]
fn a_duplicate_list_line_fails() {
    let dir = fixture(BASE_LIB, BASE_KEYS, BASE_HIDDEN);
    let list = format!("{}mod keys\n", base_list());
    let error = run(&dir, &list).expect_err("must fail");
    assert!(error.contains("duplicate"), "{error}");
}

#[test]
fn a_binary_list_file_is_not_a_list() {
    let dir = fixture(BASE_LIB, BASE_KEYS, BASE_HIDDEN);
    // Invalid UTF-8 cannot be read as text, so the real test fails at read_to_string;
    // here the closest in-process equivalent: bytes that decode to garbage lines.
    let error = run(&dir, "\u{0}\u{1}\u{2}\n").expect_err("must fail");
    assert!(error.contains("unknown format"), "{error}");
}

// ------------------------------------------------------ adversarial fixtures
//
// Escapes found by security review and their variants. They stay here
// for good: the next change of the parser is tested against all of them.

/// Asserts the planted `keys` source is refused because it reaches libsignal,
/// even when the list already carries `listed` (a line that a review might
/// have waved through).
fn assert_refused_as_libsignal(keys: &str, hidden: &str, listed: &[&str]) {
    let dir = fixture(BASE_LIB, keys, hidden);
    let list = format!("{}{}\n", base_list(), listed.join("\n"));
    let error = run(&dir, &list).expect_err("a path to libsignal must be refused");
    assert!(
        error.contains("libsignal"),
        "expected a libsignal refusal:\n{error}"
    );
}

#[test]
fn a_pub_use_through_a_private_self_alias_resolves_to_libsignal_and_is_refused() {
    let keys = format!("{BASE_KEYS}\nuse libsignal as lp;\npub use self::lp::Timestamp;\n");
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    let lines = build_inventory(&dir.path().join("src")).expect("the source parses");
    assert!(
        lines.contains(&"use keys::Timestamp=libsignal::Timestamp".to_owned()),
        "the re-export is listed by its resolved source: {lines:#?}"
    );
    assert_refused_as_libsignal(
        &keys,
        BASE_HIDDEN,
        &["use keys::Timestamp=self::lp::Timestamp"],
    );
    assert_refused_as_libsignal(
        &keys,
        BASE_HIDDEN,
        &["use keys::Timestamp=libsignal::Timestamp"],
    );
}

#[test]
fn a_renamed_pub_use_of_a_private_alias_resolves_to_libsignal_and_is_refused() {
    let keys = format!("{BASE_KEYS}\nuse libsignal as lp;\npub use lp as sig;\n");
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    let lines = build_inventory(&dir.path().join("src")).expect("the source parses");
    assert!(
        lines.contains(&"use keys::sig=libsignal".to_owned()),
        "the crate re-export is listed by its resolved source: {lines:#?}"
    );
    assert_refused_as_libsignal(&keys, BASE_HIDDEN, &["use keys::sig=lp"]);
}

#[test]
fn every_alias_route_to_libsignal_in_a_pub_use_is_refused() {
    for (keys_tail, hidden) in [
        // Without `self::` (edition 2018 uniform paths).
        ("use libsignal as lp;\npub use lp::Timestamp;", BASE_HIDDEN),
        // Through `crate::` and the module's own name.
        (
            "use libsignal as lp;\npub use crate::keys::lp::Timestamp;",
            BASE_HIDDEN,
        ),
        // An alias defined in another module, reached with `super::`.
        (
            "pub use super::hidden::lp::Timestamp;",
            "pub(crate) fn internal() {}\nuse libsignal as lp;\n",
        ),
        // A chain of aliases.
        (
            "use libsignal as a;\nuse a as b;\npub use b::Timestamp;",
            BASE_HIDDEN,
        ),
        // A private `extern crate` rename.
        (
            "extern crate libsignal as lp;\npub use lp::Timestamp;",
            BASE_HIDDEN,
        ),
        // An alias bound inside a private group.
        (
            "use libsignal::{self as lp};\npub use lp::Timestamp;",
            BASE_HIDDEN,
        ),
        // A name imported privately, then re-exported under another name.
        (
            "use libsignal::Timestamp;\npub use Timestamp as When;",
            BASE_HIDDEN,
        ),
        // A local module that re-exports libsignal under a pub(crate) name.
        (
            "mod inner { pub(crate) use libsignal as lp; }\npub use inner::lp::Timestamp;",
            BASE_HIDDEN,
        ),
    ] {
        let keys = format!("{BASE_KEYS}\n{keys_tail}\n");
        assert_refused_as_libsignal(&keys, hidden, &[]);
    }
}

#[test]
fn a_public_signature_that_names_libsignal_through_a_private_alias_is_refused() {
    for keys_tail in [
        "use libsignal::Timestamp;\npub fn now() -> Timestamp { loop {} }",
        "use libsignal as lp;\npub fn now() -> lp::Timestamp { loop {} }",
        "use libsignal as lp;\npub fn take(value: Option<&self::lp::Timestamp>) { let _ = value; }",
        "use libsignal as lp;\npub struct Holder(pub lp::Timestamp);",
        "use libsignal as lp;\npub enum Either { One(lp::Timestamp) }",
        "use libsignal as lp;\npub type When = lp::Timestamp;",
        "use libsignal as lp;\npub const WHEN: lp::Timestamp = lp::Timestamp::ZERO;",
        "use libsignal as lp;\nimpl Seed { pub fn when(&self) -> lp::Timestamp { loop {} } }",
        "use libsignal as lp;\npub trait Clocked { fn when(&self) -> lp::Timestamp; }",
        "use libsignal as lp;\npub fn bounded<T: lp::Store>(store: T) { let _ = store; }",
    ] {
        let keys = format!("{BASE_KEYS}\n{keys_tail}\n");
        let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
        let error = build_inventory(&dir.path().join("src"))
            .expect_err("a signature that reaches libsignal must be refused");
        assert!(
            error.contains("names libsignal through"),
            "{keys_tail}\nexpected a libsignal refusal:\n{error}"
        );
    }
}

#[test]
fn a_pub_use_that_cannot_be_resolved_fails_loudly() {
    for (keys_tail, needle) in [
        ("pub use self::missing::Thing;", "binds no `missing`"),
        ("pub use super::super::Thing;", "above the crate root"),
        ("use a as b;\nuse b as a;\npub use a::Thing;", "too deep"),
        ("use somewhere::*;\npub use Thing;", "glob import"),
    ] {
        let keys = format!("{BASE_KEYS}\n{keys_tail}\n");
        let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
        let error = build_inventory(&dir.path().join("src"))
            .expect_err("an unresolvable path must fail, never pass");
        assert!(
            error.contains("cannot resolve") && error.contains(needle),
            "{keys_tail}\nexpected {needle:?} in:\n{error}"
        );
    }
}

#[test]
fn a_public_signature_in_a_module_with_a_private_glob_import_fails_loudly() {
    let keys = format!("{BASE_KEYS}\nuse somewhere::*;\n");
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    let error = build_inventory(&dir.path().join("src"))
        .expect_err("a glob import hides which names a signature uses");
    assert!(error.contains("glob import"), "{error}");
}

#[test]
fn a_pub_use_of_a_local_item_is_listed_by_its_crate_path() {
    let keys = format!("{BASE_KEYS}\npub use self::Seed as SeedAlias;\n");
    assert_fails(&keys, BASE_LIB, "use keys::SeedAlias=crate::keys::Seed");
}

#[test]
fn a_blanket_impl_of_a_public_trait_is_listed() {
    let keys = format!("{BASE_KEYS}\npub trait Local {{}}\nimpl<T> Local for T {{}}\n");
    assert_fails(&keys, BASE_LIB, "impl<T> Local for keys::T");
}

#[test]
fn a_bounded_blanket_impl_of_a_public_trait_is_listed_with_its_bounds() {
    let keys = format!(
        "{BASE_KEYS}\npub trait Local {{}}\nimpl<T: Clone> Local for T where T: Send {{}}\n"
    );
    assert_fails(
        &keys,
        BASE_LIB,
        "impl<T:Clone> Local for keys::T where T:Send",
    );
}

#[test]
fn an_impl_of_a_public_trait_on_a_foreign_type_is_listed() {
    let keys = format!("{BASE_KEYS}\npub trait Local {{}}\nimpl Local for u8 {{}}\n");
    assert_fails(&keys, BASE_LIB, "impl Local for keys::u8");
}

#[test]
fn an_impl_of_a_public_trait_on_a_private_type_is_not_surface() {
    let keys = format!(
        "{BASE_KEYS}\npub trait Local {{}}\nstruct Private;\nimpl Local for Private {{}}\n"
    );
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    let lines = build_inventory(&dir.path().join("src")).expect("the source parses");
    assert!(
        lines.contains(&"trait keys::Local".to_owned())
            && !lines.iter().any(|line| line.contains("Private")),
        "only the trait is surface: {lines:#?}"
    );
}

// ---------------------------------------------- adversarial fixtures, part 2
//
// Every probe of the security review and the code review, kept
// for good, plus positive controls. `verdict` runs the full check against a
// list made of the source's own lines, so a line that a review might have
// waved through is not enough to pass.

/// What a probe must do.
enum Expect {
    /// The check passes.
    Passes,
    /// The check fails with a message containing this text.
    Refused(&'static str),
}

/// Builds a crate with `lib.rs` = `lib` and `files`, then checks it against its
/// own computed list.
fn verdict(lib: &str, files: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let dir = TempDir::new().expect("temporary directory");
    let src = dir.path().join("src");
    fs::create_dir(&src).expect("src dir");
    fs::write(src.join("lib.rs"), lib).expect("lib.rs");
    for (name, content) in files {
        fs::write(src.join(name), content).expect("fixture file");
    }
    let lines = build_inventory(&src)?;
    check(&src, &format!("{}\n", lines.join("\n")))
}

fn assert_probes(probes: &[(&str, &str, Expect)]) {
    for (name, keys, expect) in probes {
        let outcome = verdict("pub mod keys;\n", &[("keys.rs", keys)]);
        match (expect, &outcome) {
            (Expect::Passes, Ok(_)) => {}
            (Expect::Refused(needle), Err(error)) if error.contains(needle) => {}
            _ => panic!(
                "probe {name}: expected {}, got {outcome:?}",
                match expect {
                    Expect::Passes => "a pass".to_owned(),
                    Expect::Refused(needle) => format!("a refusal containing {needle:?}"),
                }
            ),
        }
    }
}

const LIBSIGNAL: Expect = Expect::Refused("libsignal");
const THROUGH: Expect = Expect::Refused("names libsignal through");

#[test]
fn a_type_alias_of_any_visibility_is_followed_to_libsignal() {
    assert_probes(&[
        (
            "F1a private alias in pub fn",
            "type Ts = libsignal::Timestamp;\npub fn f() -> Ts { loop {} }",
            THROUGH,
        ),
        (
            "F1b private alias in pub field",
            "type Ts = libsignal::Timestamp;\npub struct S(pub Ts);",
            THROUGH,
        ),
        (
            "F1c pub(crate) alias via lp",
            "use libsignal as lp;\npub(crate) type Ts = lp::Timestamp;\npub fn f() -> Ts { loop {} }",
            THROUGH,
        ),
        (
            "F1d generic private alias",
            "type W<T> = (T, libsignal::Timestamp);\npub fn f() -> W<u8> { loop {} }",
            THROUGH,
        ),
        (
            "F1e alias as generic default",
            "type Ts = libsignal::Timestamp;\npub struct S<T = Ts>(pub T);",
            THROUGH,
        ),
        (
            "F1f alias in enum variant",
            "type Ts = libsignal::Timestamp;\npub enum E { A(Ts) }",
            THROUGH,
        ),
        (
            "F1g alias in a child module",
            "mod m { pub(crate) type Ts = libsignal::Timestamp; }\npub fn f() -> m::Ts { loop {} }",
            THROUGH,
        ),
        (
            "alias of an alias",
            "type A = libsignal::Timestamp;\ntype B = Vec<A>;\npub fn f() -> B { loop {} }",
            THROUGH,
        ),
        (
            "D3 private alias via pub use",
            "type Ts = libsignal::Timestamp;\npub use self::Ts as Public;",
            THROUGH,
        ),
        (
            "alias projection",
            "type Ts = libsignal::Timestamp;\npub fn f() -> Ts::Inner { loop {} }",
            THROUGH,
        ),
    ]);
}

#[test]
fn a_type_alias_cycle_is_refused() {
    assert_probes(&[(
        "alias cycle",
        "type A = B;\ntype B = A;\npub fn f() -> A { loop {} }",
        Expect::Refused("type alias cycle"),
    )]);
}

#[test]
fn an_associated_type_of_a_trait_impl_is_watched_and_listed() {
    assert_probes(&[
        (
            "F2a assoc type in trait impl",
            "pub struct S;\nimpl Iterator for S { type Item = libsignal::Timestamp; fn next(&mut self) -> Option<Self::Item> { None } }",
            THROUGH,
        ),
        (
            "F2b assoc type via alias",
            "use libsignal as lp;\npub struct S;\nimpl Iterator for S { type Item = lp::Timestamp; fn next(&mut self) -> Option<Self::Item> { None } }",
            THROUGH,
        ),
        (
            "F2c projection in pub sig",
            "pub struct S;\nimpl Iterator for S { type Item = libsignal::Timestamp; fn next(&mut self) -> Option<Self::Item> { None } }\npub fn f() -> <S as Iterator>::Item { loop {} }",
            THROUGH,
        ),
        (
            "assoc type via private alias",
            "type Ts = libsignal::Timestamp;\npub struct S;\nimpl Iterator for S { type Item = Ts; fn next(&mut self) -> Option<Self::Item> { None } }",
            THROUGH,
        ),
    ]);
    let outcome = verdict(
        "pub mod keys;\n",
        &[("keys.rs", "pub struct S;\nimpl Iterator for S { type Item = u32; fn next(&mut self) -> Option<Self::Item> { None } }")],
    )
    .expect("a benign associated type passes");
    assert!(
        outcome.contains(&"impl Iterator for keys::S{type Item=u32}".to_owned()),
        "the associated type is part of the impl line: {outcome:#?}"
    );
}

#[test]
fn a_raw_identifier_names_the_same_binding_as_the_plain_one() {
    assert_probes(&[
        (
            "F3a raw keyword alias",
            "use libsignal as r#type;\npub fn f() -> r#type::Timestamp { loop {} }",
            THROUGH,
        ),
        (
            "F3b raw alias written plain",
            "use libsignal as r#lp;\npub fn f() -> lp::Timestamp { loop {} }",
            THROUGH,
        ),
        (
            "F3c raw imported name",
            "use libsignal::Timestamp as r#Ts;\npub fn f() -> Ts { loop {} }",
            THROUGH,
        ),
        (
            "plain alias written raw",
            "use libsignal as lp;\npub fn f() -> r#lp::Timestamp { loop {} }",
            THROUGH,
        ),
        (
            "raw type alias name",
            "type r#Ts = libsignal::Timestamp;\npub fn f() -> Ts { loop {} }",
            THROUGH,
        ),
    ]);
}

#[test]
fn a_path_attribute_on_a_module_is_refused() {
    for (lib, files) in [
        ("#[path = \"../outside.rs\"]\npub mod z;\n", vec![]),
        (
            "#[path = \"nonexist/evil.rs\"]\npub mod z;\n",
            vec![("z.rs", "pub fn benign() {}")],
        ),
        (
            "#[path = \"evil.rs\"]\npub mod z;\n",
            vec![
                ("z.rs", "pub fn benign() {}"),
                ("evil.rs", "pub fn evil() {}"),
            ],
        ),
    ] {
        let error = verdict(lib, &files).expect_err("#[path] must be refused");
        assert!(error.contains("`#[path"), "{lib}: {error}");
    }
}

#[test]
fn a_cfg_attr_is_refused_unless_it_only_switches_lints() {
    assert_probes(&[
        (
            "E cfg_attr derive",
            "#[cfg_attr(all(), derive(Debug))]\npub struct S;",
            Expect::Refused("cfg_attr"),
        ),
        (
            "Z12 cfg_attr path",
            "#[cfg_attr(all(), path = \"x.rs\")]\npub mod z;",
            Expect::Refused("cfg_attr"),
        ),
        (
            "cfg_attr cfg",
            "#[cfg_attr(all(), cfg(feature = \"x\"))]\npub fn f() {}",
            Expect::Refused("cfg_attr"),
        ),
        (
            "cfg_attr lint then derive",
            "#[cfg_attr(all(), allow(dead_code), derive(Debug))]\npub struct S;",
            Expect::Refused("cfg_attr"),
        ),
        (
            "cfg_attr without a payload list",
            "#[cfg_attr]\npub fn f() {}",
            Expect::Refused("cfg_attr"),
        ),
        // `src/password.rs` keeps passing.
        (
            "cfg_attr lint only",
            "#[cfg_attr(not(test), allow(dead_code, reason = \"x\"))]\npub fn f() {}",
            Expect::Passes,
        ),
        (
            "cfg_attr every lint level",
            "#[cfg_attr(all(), allow(a), expect(b), warn(c), deny(d))]\npub fn f() {}",
            Expect::Passes,
        ),
    ]);
}

#[test]
fn benign_private_aliases_pass() {
    assert_probes(&[
        (
            "F1h benign private type alias",
            "type Bytes = Vec<u8>;\npub fn f() -> Bytes { loop {} }",
            Expect::Passes,
        ),
        (
            "benign generic alias",
            "type Pair<T> = (T, T);\npub fn f() -> Pair<u8> { loop {} }",
            Expect::Passes,
        ),
        (
            "benign module alias",
            "use std::fmt as f;\npub fn x(_: f::Result) {}",
            Expect::Passes,
        ),
        (
            "L private struct shadows a prelude name",
            "struct Option;\npub fn f(x: Option) { let _ = x; }",
            Expect::Passes,
        ),
        (
            "Z8 extern crate as _",
            "extern crate libsignal as _;\npub fn f() {}",
            Expect::Passes,
        ),
        (
            "Z9 prelude names",
            "pub fn f(x: Vec<u8>) -> Result<(), String> { let _ = x; Ok(()) }",
            Expect::Passes,
        ),
        // Does not compile: items of a function body are not in scope of its
        // signature, so `Foo` is not the libsignal type.
        (
            "S use in a fn body",
            "pub fn f() -> Foo { use libsignal::Timestamp as Foo; loop {} }",
            Expect::Passes,
        ),
    ]);
}

/// The code-review probes of the resolver.
const CODE_REVIEW_PROBES: &[(&str, &str, Expect)] = &[
    (
        "A glob in private mod then pub use",
        "mod m { use libsignal::*; }\npub use self::m::Timestamp;",
        Expect::Refused("glob import"),
    ),
    (
        "A2 glob sibling + pub fn",
        "use libsignal::*;\npub fn f() -> Timestamp { loop {} }",
        Expect::Refused("glob import"),
    ),
    (
        "A3 glob pub fn only prelude",
        "use libsignal::*;\npub fn f() -> u8 { 0 }",
        Expect::Refused("glob import"),
    ),
    (
        "B alias after use",
        "pub use self::lp::Timestamp;\nuse libsignal as lp;",
        LIBSIGNAL,
    ),
    (
        "B2 sig alias after use",
        "pub fn f() -> lp::Timestamp { loop {} }\nuse libsignal as lp;",
        THROUGH,
    ),
    (
        "C pub type",
        "use libsignal as lp;\npub type T = lp::Timestamp;",
        THROUGH,
    ),
    (
        "C2 pub type uniform",
        "pub type T = libsignal::Timestamp;",
        LIBSIGNAL,
    ),
    (
        "D private type alias in pub sig",
        "type Ts = libsignal::Timestamp;\npub fn f() -> Ts { loop {} }",
        THROUGH,
    ),
    (
        "D2 private type alias in pub field",
        "type Ts = libsignal::Timestamp;\npub struct S(pub Ts);",
        THROUGH,
    ),
    (
        "F assoc type in trait impl",
        "pub struct S;\nimpl Iterator for S { type Item = libsignal::Timestamp; fn next(&mut self) -> Option<Self::Item> { None } }",
        LIBSIGNAL,
    ),
    (
        "G pub(crate) use in mod then pub use",
        "mod m { pub(crate) use libsignal::Timestamp; }\npub use self::m::Timestamp;",
        LIBSIGNAL,
    ),
    (
        "H impl lp trait",
        "use libsignal as lp;\npub fn f() -> impl lp::Foo { 0 }",
        THROUGH,
    ),
    (
        "H2 dyn",
        "use libsignal as lp;\npub fn f() -> Box<dyn lp::Foo> { loop {} }",
        THROUGH,
    ),
    (
        "I where ::path",
        "pub fn f<T>() where T: ::libsignal::Foo {}",
        LIBSIGNAL,
    ),
    (
        "J assoc projection",
        "use libsignal as lp;\npub fn f<T: lp::Foo>(x: <T as lp::Foo>::Out) {}",
        THROUGH,
    ),
    (
        "J2 projection no trait path",
        "use libsignal::Foo as F;\npub fn f<T: F>(x: T::Out) {}",
        THROUGH,
    ),
    (
        "K array len",
        "use libsignal as lp;\npub fn f(x: [u8; lp::LEN]) {}",
        THROUGH,
    ),
    (
        "M fn pointer",
        "use libsignal as lp;\npub fn f(x: fn(lp::Timestamp)) {}",
        THROUGH,
    ),
    (
        "N trait item bound",
        "use libsignal as lp;\npub trait Tr { type A: lp::Foo; }",
        THROUGH,
    ),
    (
        "O trait generics bound",
        "use libsignal as lp;\npub trait Tr<T: lp::Foo> {}",
        THROUGH,
    ),
    (
        "P enum variant",
        "pub enum E { A(libsignal::Timestamp) }",
        LIBSIGNAL,
    ),
    (
        "Q struct generics",
        "use libsignal as lp;\npub struct S<T: lp::Foo>(T);",
        THROUGH,
    ),
    (
        "R raw ident alias",
        "use libsignal as r#type;\npub fn f() -> r#type::Timestamp { loop {} }",
        THROUGH,
    ),
    (
        "T pub static",
        "pub static S: libsignal::Timestamp = loop {};",
        LIBSIGNAL,
    ),
    (
        "U tuple/ref/slice",
        "use libsignal as lp;\npub fn f(x: &[(u8, &lp::Timestamp)]) {}",
        THROUGH,
    ),
    (
        "V impl Trait argument in a trait",
        "use libsignal as lp;\npub trait Tr { fn f(&self, x: impl lp::Foo); }",
        THROUGH,
    ),
    (
        "W inherent assoc const",
        "use libsignal as lp;\npub struct S;\nimpl S { pub const C: lp::Timestamp = loop {}; }",
        THROUGH,
    ),
    (
        "X local module named like libsignal",
        "mod libsignal { pub struct Timestamp; }\npub fn f() -> libsignal::Timestamp { loop {} }",
        Expect::Refused("pub item in a private module"),
    ),
    (
        "Z nested inline mod with use",
        "pub mod inner { use libsignal as lp; pub fn f() -> lp::T { loop {} } }",
        THROUGH,
    ),
    (
        "Z2 super alias",
        "use libsignal as lp;\npub mod inner { pub fn f() -> super::lp::T { loop {} } }",
        THROUGH,
    ),
    (
        "Z3 crate alias from child",
        "use libsignal as lp;\npub mod inner { pub fn f() -> crate::keys::lp::T { loop {} } }",
        THROUGH,
    ),
    (
        "Z4 self rename group",
        "use libsignal::{self as lp};\npub fn f() -> lp::T { loop {} }",
        THROUGH,
    ),
    (
        "Z5 nested group alias",
        "use {libsignal::{Timestamp as T}};\npub fn f() -> T { loop {} }",
        THROUGH,
    ),
    (
        "Z6 self-named use",
        "use libsignal;\npub fn f() -> libsignal::T { loop {} }",
        LIBSIGNAL,
    ),
    (
        "Z7 pub use of a self-named crate",
        "pub use libsignal;",
        LIBSIGNAL,
    ),
    (
        "Z11 extern block",
        "extern \"C\" { pub fn x(); }",
        Expect::Refused("unsupported item"),
    ),
];

#[test]
fn every_code_review_probe_of_the_resolver_is_refused() {
    assert_probes(CODE_REVIEW_PROBES);
}

// ---------------------------------------- fixtures of the macro and bounds rules

const MACRO: Expect = Expect::Refused("in type position");

/// A macro in type position of a public signature hides the
/// type it expands to (and its tokens are not paths), so it is refused in
/// every kind of public signature, with every delimiter, also through a
/// private type alias; the never type `!` keeps passing.
#[test]
fn a_macro_in_type_position_of_a_public_signature_is_refused() {
    assert_probes(&[
        ("fn argument", "pub fn f(x: m!()) { let _ = x; }", MACRO),
        ("fn return", "pub fn f() -> m!() { loop {} }", MACRO),
        (
            "nested in a generic",
            "pub fn f() -> Vec<m![]> { loop {} }",
            MACRO,
        ),
        (
            "brace delimiter and path",
            "pub fn f() -> a::m!{} { loop {} }",
            MACRO,
        ),
        (
            "array length",
            "pub fn f(x: [u8; m!()]) { let _ = x; }",
            MACRO,
        ),
        ("where clause", "pub fn f<T>() where T: Tr<m!()> {}", MACRO),
        ("named field", "pub struct S { pub x: m!() }", MACRO),
        ("tuple field", "pub struct S(pub m!());", MACRO),
        ("generic default", "pub struct S<T = m!()>(pub T);", MACRO),
        ("enum variant", "pub enum E { A(m!()) }", MACRO),
        ("pub type alias", "pub type T = m!();", MACRO),
        (
            "private type alias",
            "type T = m!();\npub fn f() -> T { loop {} }",
            MACRO,
        ),
        ("const", "pub const C: m!() = 0;", MACRO),
        ("static", "pub static S: m!() = 0;", MACRO),
        (
            "trait method",
            "pub trait Tr { fn f(&self) -> m!(); }",
            MACRO,
        ),
        (
            "trait type default",
            "pub trait Tr { type A = m!(); }",
            MACRO,
        ),
        (
            "generic associated type where clause",
            "pub trait Tr { type A<T> where T: Bound<m!()>; }",
            MACRO,
        ),
        (
            "method",
            "pub struct S;\nimpl S { pub fn f(&self) -> m!() { loop {} } }",
            MACRO,
        ),
        (
            "associated type of a surface impl",
            "pub struct S;\nimpl Iterator for S { type Item = m!(); fn next(&mut self) -> Option<Self::Item> { None } }",
            MACRO,
        ),
        // The never type `!` is a type, not a macro.
        (
            "never return",
            "pub fn f() -> ! { loop {} }",
            Expect::Passes,
        ),
        (
            "never in a fn pointer",
            "pub fn f(x: fn() -> !) { let _ = x; }",
            Expect::Passes,
        ),
        (
            "never in a bound",
            "pub fn f<F: Fn() -> !>(x: F) { let _ = x; }",
            Expect::Passes,
        ),
        (
            "never in an alias",
            "pub type Exit = fn(u8) -> !;",
            Expect::Passes,
        ),
        (
            "never method",
            "pub struct S;\nimpl S { pub fn f(&mut self) -> ! { loop {} } }",
            Expect::Passes,
        ),
    ]);
}

/// The generics and where clause of an inherent impl are part of
/// every member line, so a changed bound fails the list; an impl without
/// generics keeps the plain line.
#[test]
fn inherent_impl_generics_appear_in_member_lines() {
    let keys = "pub struct W<T>(T);\nimpl<T: Clone> W<T> where T: Send { pub fn get(&self) -> u8 { 0 } pub const C: u8 = 0; }\nimpl<'a> W<&'a u8> { pub fn borrowed(&self) {} }\nimpl W<u8> { pub fn plain(&self) {} }\n";
    let lines = verdict("pub mod keys;\n", &[("keys.rs", keys)]).expect("the fixture passes");
    for expected in [
        "fn keys::W<T>::get(&self)->u8 in impl<T:Clone> where T:Send",
        "const keys::W<T>::C:u8 in impl<T:Clone> where T:Send",
        "fn keys::W<&'a u8>::borrowed(&self) in impl<'a>",
        "fn keys::W<u8>::plain(&self)",
    ] {
        assert!(
            lines.iter().any(|line| line == expected),
            "missing {expected}: {lines:#?}"
        );
    }
    // A loosened bound is a new line, not a silent pass.
    let dir = TempDir::new().expect("temporary directory");
    let src = dir.path().join("src");
    fs::create_dir(&src).expect("src dir");
    fs::write(src.join("lib.rs"), "pub mod keys;\n").expect("lib.rs");
    fs::write(
        src.join("keys.rs"),
        keys.replace("impl<T: Clone> W<T> where T: Send", "impl<T> W<T>"),
    )
    .expect("keys.rs");
    let error = check(&src, &format!("{}\n", lines.join("\n")))
        .expect_err("a loosened impl bound must fail the list");
    assert!(
        error.contains("fn keys::W<T>::get(&self)->u8 in impl<T>"),
        "{error}"
    );
}

/// A public signature that names a private type or trait
/// (`<Private as Tr>::Item`, or `-> Private` with a `Deref` impl) reaches the
/// trait impls that name it, although no impl line lists them; those impls
/// are checked like a public signature. rustc's
/// `private_interfaces` lint also stops this, but only under `-D warnings`.
#[test]
fn a_projection_through_an_impl_of_a_private_type_is_checked() {
    assert_probes(&[
        (
            "projection on a private type, public trait",
            "pub trait Tr { type Item; }\nstruct Private;\nimpl Tr for Private { type Item = libsignal::Timestamp; }\npub fn f() -> <Private as Tr>::Item { loop {} }",
            THROUGH,
        ),
        (
            "projection on a foreign type, private trait",
            "trait Tr { type Item; }\nimpl Tr for u8 { type Item = libsignal::Timestamp; }\npub fn f() -> <u8 as Tr>::Item { loop {} }",
            THROUGH,
        ),
        (
            "projection through a private alias of the crate",
            "use libsignal as lp;\npub trait Tr { type Item; }\nstruct Private;\nimpl Tr for Private { type Item = lp::Timestamp; }\npub fn f() -> <Private as Tr>::Item { loop {} }",
            THROUGH,
        ),
        (
            "projection on a type alias of the private type",
            "pub trait Tr { type Item; }\nstruct Private;\ntype P = Private;\nimpl Tr for Private { type Item = libsignal::Timestamp; }\npub fn f() -> <P as Tr>::Item { loop {} }",
            THROUGH,
        ),
        (
            "impl written on a type alias of the private type",
            "pub trait Tr { type Item; }\nstruct Private;\ntype P = Private;\nimpl Tr for P { type Item = libsignal::Timestamp; }\npub fn f() -> <Private as Tr>::Item { loop {} }",
            THROUGH,
        ),
        (
            "shorthand projection",
            "pub trait Tr { type Item; }\nstruct Private;\nimpl Tr for Private { type Item = libsignal::Timestamp; }\npub fn f() -> Private::Item { loop {} }",
            THROUGH,
        ),
        (
            "private type returned with a Deref impl",
            "struct Private;\nimpl core::ops::Deref for Private { type Target = libsignal::Timestamp; fn deref(&self) -> &Self::Target { loop {} } }\npub fn f() -> Private { Private }",
            THROUGH,
        ),
        (
            "two private hops",
            "pub trait Tr { type Item; }\nstruct First;\nstruct Second;\nimpl Tr for First { type Item = Second; }\nimpl core::ops::Deref for Second { type Target = libsignal::Timestamp; fn deref(&self) -> &Self::Target { loop {} } }\npub fn f() -> <First as Tr>::Item { loop {} }",
            THROUGH,
        ),
        (
            "macro in the impl a projection reaches",
            "pub trait Tr { type Item; }\nstruct Private;\nimpl Tr for Private { type Item = m!(); }\npub fn f() -> <Private as Tr>::Item { loop {} }",
            MACRO,
        ),
        // Positive controls.
        (
            "benign projection on a private type",
            "pub trait Tr { type Item; }\nstruct Private;\nimpl Tr for Private { type Item = u32; }\npub fn f() -> <Private as Tr>::Item { loop {} }",
            Expect::Passes,
        ),
        (
            "private impl that no public signature names",
            "struct Hidden;\nimpl Iterator for Hidden { type Item = libsignal::Timestamp; fn next(&mut self) -> Option<Self::Item> { None } }\npub fn f() -> u8 { 0 }",
            Expect::Passes,
        ),
        (
            "public trait named, its impl on a private type is not reached",
            "pub trait Tr { type Item; }\nstruct Hidden;\nimpl Tr for Hidden { type Item = libsignal::Timestamp; }\npub fn f(x: &dyn Tr<Item = u8>) { let _ = x; }",
            Expect::Passes,
        ),
    ]);
}
