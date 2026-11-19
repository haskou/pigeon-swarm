// SPDX-License-Identifier: AGPL-3.0-only
//! Which files the rules judge: `cfg(test)` files, include macros and aliases in other files.

use super::source_scan::key_parse;
use super::support::{files, key_parse_uses_of};

const CALL: &str = "pub fn other() { let _ = PublicKey::deserialize(bytes); }";

/// `#[cfg(test)] mod x;` next to another declaration of the same file (for
/// example `#[cfg(not(test))] mod x;`) compiles `x.rs` in production, so the
/// scan must not skip it as test code: it is an error.
#[test]
fn a_file_declared_as_cfg_test_and_as_product_code_is_an_error() {
    let cases: [(&str, &[(&str, &str)]); 6] = [
        (
            "cfg(not(test)) after cfg(test)",
            &[
                ("lib.rs", "#[cfg(test)] mod x; #[cfg(not(test))] mod x;"),
                ("x.rs", CALL),
            ],
        ),
        (
            "cfg(not(test)) before cfg(test)",
            &[
                ("lib.rs", "#[cfg(not(test))] mod x; #[cfg(test)] mod x;"),
                ("x.rs", CALL),
            ],
        ),
        (
            "an undecorated declaration",
            &[("lib.rs", "#[cfg(test)] mod x; mod x;"), ("x.rs", CALL)],
        ),
        (
            "cfg(all(test, unix)) is not exactly cfg(test)",
            &[
                (
                    "lib.rs",
                    "#[cfg(test)] mod x; #[cfg(all(test, unix))] mod x;",
                ),
                ("x.rs", CALL),
            ],
        ),
        (
            "the mod.rs layout",
            &[
                ("lib.rs", "#[cfg(test)] mod x; #[cfg(not(test))] mod x;"),
                ("x/mod.rs", CALL),
            ],
        ),
        (
            "an inline product module around a file below the test directory",
            &[
                ("lib.rs", "#[cfg(test)] mod x; mod x { mod y; }"),
                ("x/y.rs", CALL),
            ],
        ),
    ];
    for (name, sources) in cases {
        let error = key_parse::public_key_parse_uses(&files(sources))
            .expect_err(&format!("{name} was judged"));
        assert!(
            error.contains("cfg(test) and as product"),
            "{name}: {error}"
        );
    }
}

/// The error needs two declarations of the same file: a module of the same
/// name in another directory, and a declaration inside a test file, stay what
/// they are.
#[test]
fn a_cfg_test_file_declared_once_stays_test_code() {
    let sources = files(&[
        ("lib.rs", "#[cfg(test)] mod x; mod product;"),
        ("x.rs", "mod nested;"),
        ("x/nested.rs", CALL),
        ("product.rs", "mod x;"),
        ("product/x.rs", "pub fn f() {}"),
    ]);
    assert_eq!(key_parse::public_key_parse_uses(&sources), Ok(vec![]));
}

/// `include!` pulls a file in without a `mod` declaration, so the scan could
/// not tell test code from product code: it is refused.
#[test]
fn an_include_macro_beside_a_cfg_test_module_is_an_error() {
    let sources = files(&[
        ("lib.rs", "#[cfg(test)] mod x; include!(\"x.rs\");"),
        ("x.rs", CALL),
    ]);
    let error = key_parse::public_key_parse_uses(&sources).expect_err("refused");
    assert!(error.contains("include!"), "{error}");
}

/// Other `include_*` macros embed data, not code, and stay allowed.
#[test]
fn include_str_and_include_bytes_are_not_include() {
    let text = "static A: &str = include_str!(\"a.txt\"); static B: &[u8] = include_bytes!(\"b\");";
    assert_eq!(key_parse_uses_of("x.rs", text), Ok(vec![]));
}

/// An `include!` in test code is test code: only product code is judged.
#[test]
fn an_include_macro_under_cfg_test_is_not_judged() {
    let text = "#[cfg(test)] mod tests { fn t() { include!(\"x.rs\"); } }";
    assert_eq!(key_parse_uses_of("x.rs", text), Ok(vec![]));
}

/// An alias declared in one file and used in another is still followed: the
/// aliases are collected over the whole crate before the calls are matched.
#[test]
fn a_public_key_alias_declared_in_another_file_is_followed() {
    let uses = key_parse::public_key_parse_uses(&files(&[
        (
            "a.rs",
            "pub(crate) use libsignal_protocol::PublicKey as Curve;",
        ),
        ("b.rs", "fn other() { let _ = Curve::deserialize(r); }"),
    ]))
    .expect("judged");
    assert_eq!(uses, [("b.rs".to_owned(), "other".to_owned())]);
}

/// `#[cfg(test)] mod tests;` loads a file that is test code, wherever the
/// parent sits in the module tree, and the modules below that file with it. A
/// module that is not cfg(test) stays in the scan.
#[test]
fn files_loaded_by_a_cfg_test_module_declaration_are_not_product_code() {
    let call = "fn other() { let _ = PublicKey::deserialize(bytes); }";
    let sources = files(&[
        ("lib.rs", "#[cfg(test)] mod top_tests; mod product;"),
        ("top_tests.rs", call),
        ("product.rs", "#[cfg(test)] mod tests; mod helper;"),
        ("product/tests.rs", "mod scope;"),
        ("product/tests/scope.rs", call),
        ("product/helper.rs", call),
        ("group/mod.rs", "#[cfg(test)] mod tests;"),
        ("group/tests/mod.rs", call),
        ("inline.rs", "mod outer { #[cfg(test)] mod tests; }"),
        ("inline/outer/tests.rs", call),
    ]);
    let uses = key_parse::public_key_parse_uses(&sources).expect("judged");
    assert_eq!(uses, [("product/helper.rs".to_owned(), "other".to_owned())]);
}

/// The normalising steps of the scan must not hide code: a cfg(test) on a
/// neighbour does not skip the next item, and a `cfg(test)` word in a string
/// or another attribute does not make an item test code.
#[test]
fn only_an_exact_cfg_test_attribute_skips_an_item() {
    let sources = [
        "#[cfg(test)] fn skipped() { PublicKey::deserialize(b); } fn other() { PublicKey::deserialize(b); }",
        "#[doc = \"cfg(test)\"] fn other() { PublicKey::deserialize(b); }",
        "#[cfg_attr(test, allow(dead_code))] fn other() { PublicKey::deserialize(b); }",
        "#[cfg(feature = \"test\")] fn other() { PublicKey::deserialize(b); }",
    ];
    for source in sources {
        let uses = key_parse_uses_of("x.rs", source).expect("judged");
        assert_eq!(uses, [("x.rs".to_owned(), "other".to_owned())], "{source}");
    }
}
