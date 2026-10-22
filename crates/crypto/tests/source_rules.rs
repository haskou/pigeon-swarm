// SPDX-License-Identifier: AGPL-3.0-only
//! Source-level rules of ADR 0001 section 2.7 that a compiler does not enforce.
//!
//! The scanner is in `tests/source_scan/mod.rs`. This file runs it on the
//! product source and, as a guard must (handbook), on permanent fixtures: every
//! file under `tests/fixtures/source_rules/violations/` is a way past a rule
//! that was found by a reviewer or by this crate and must be reported; every
//! file under `clean/` is the accepted shape and must not be.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod source_scan;

use std::fs;
use std::path::{Path, PathBuf};

use source_scan::{code_only, forbidden_clock_lines, scan_decrypt_rule};

const SRC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/source_rules");

/// The violation fixtures, as a manifest checked against the directory in both
/// directions: deleting a file, or adding one without listing it, fails
/// `the_fixture_manifests_equal_the_fixture_directories`, so a claimed count is
/// the enforced count.
const VIOLATION_FIXTURES: &[&str] = &[
    "bare_message_decrypt",
    "bare_message_decrypt_prekey",
    "bare_message_decrypt_signal",
    "call_after_a_block_comment_on_the_same_line",
    "call_after_a_byte_raw_string",
    "call_after_a_c_raw_string",
    "call_after_a_double_quote_char_literal",
    "call_after_a_hashed_byte_raw_string",
    "call_after_a_lifetime",
    "call_after_a_raw_string",
    "call_after_a_string_with_double_slash",
    "call_after_an_escaped_quote_in_a_string",
    "call_in_a_function_with_a_precise_capturing_bound",
    "call_in_a_function_with_a_raw_identifier_named_use",
    "defines_a_function_named_like_the_call",
    "function_pointer_binding",
    "qualified_path_call",
    "renamed_import",
    "renamed_import_inside_a_module_with_visibility",
    "renamed_in_a_group",
    "renamed_in_a_multi_line_group",
    "renamed_prekey_import",
    "renamed_signal_import",
    "renamed_to_underscore_still_names_the_function",
    "wrapped_in_something_else",
    "wrapper_on_the_previous_line",
];

/// The clean fixtures, checked the same way as [`VIOLATION_FIXTURES`].
const CLEAN_FIXTURES: &[&str] = &[
    "a_word_that_only_contains_the_name",
    "plain_imports_and_mentions_in_comments_and_strings",
    "wrapped_call",
    "wrapped_call_after_byte_and_c_raw_strings",
    "wrapped_call_through_a_path",
    "wrapped_call_with_use_in_the_signature",
    "wrapped_prekey_and_signal_calls",
];

/// Every `.rs` file below `dir` as (path, text).
fn rust_sources(dir: &Path) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            found.extend(rust_sources(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = fs::read_to_string(&path).expect("readable source");
            found.push((path.display().to_string(), text));
        }
    }
    found
}

/// The fixtures of one kind as (name without extension, text).
fn fixtures(kind: &str) -> Vec<(String, String)> {
    let directory: PathBuf = Path::new(FIXTURES).join(kind);
    let mut found = Vec::new();
    for entry in fs::read_dir(&directory).expect("fixture directory") {
        let path = entry.expect("entry").path();
        let file_name = path.file_name().expect("file name").to_string_lossy();
        let name = file_name
            .strip_suffix(".rs.txt")
            .unwrap_or_else(|| panic!("{file_name}: fixtures end in .rs.txt"))
            .to_owned();
        found.push((name, fs::read_to_string(&path).expect("readable fixture")));
    }
    found
}

/// Fails when the manifest and the directory differ, naming each difference.
fn assert_manifest_equals_directory(kind: &str, manifest: &[&str]) {
    let mut on_disk: Vec<String> = fixtures(kind).into_iter().map(|(name, _)| name).collect();
    on_disk.sort();
    let mut listed: Vec<&str> = manifest.to_vec();
    listed.sort_unstable();
    let missing: Vec<&str> = listed
        .iter()
        .copied()
        .filter(|name| !on_disk.iter().any(|found| found == name))
        .collect();
    let unlisted: Vec<&String> = on_disk
        .iter()
        .filter(|found| !listed.contains(&found.as_str()))
        .collect();
    assert!(
        missing.is_empty() && unlisted.is_empty(),
        "{kind}: listed but not on disk: {missing:?}; on disk but not listed: {unlisted:?}"
    );
}

#[test]
fn the_fixture_manifests_equal_the_fixture_directories() {
    assert_manifest_equals_directory("violations", VIOLATION_FIXTURES);
    assert_manifest_equals_directory("clean", CLEAN_FIXTURES);
}

#[test]
fn every_decrypt_call_in_product_code_is_wrapped_and_none_is_renamed() {
    let mut calls = 0;
    for (file, text) in rust_sources(Path::new(SRC)) {
        let scan = scan_decrypt_rule(&text);
        calls += scan.calls;
        assert!(scan.violations.is_empty(), "{file}: {:?}", scan.violations);
    }
    assert!(calls >= 1, "the check found no message_decrypt call at all");
}

#[test]
fn every_known_way_past_the_decrypt_rule_is_reported() {
    for (name, text) in fixtures("violations") {
        let scan = scan_decrypt_rule(&text);
        assert!(
            !scan.violations.is_empty(),
            "violations/{name}.rs.txt passed the decrypt rule"
        );
    }
}

#[test]
fn the_accepted_shapes_of_the_decrypt_rule_are_not_reported() {
    for (name, text) in fixtures("clean") {
        let scan = scan_decrypt_rule(&text);
        assert!(
            scan.violations.is_empty(),
            "clean/{name}.rs.txt: {:?}",
            scan.violations
        );
        if name.starts_with("wrapped") {
            assert!(scan.calls >= 1, "clean/{name}.rs.txt holds no call at all");
        }
    }
}

#[test]
fn each_violation_fixture_names_its_own_reason() {
    let reason = |name: &str| {
        let text = fixtures("violations")
            .into_iter()
            .find(|(fixture, _)| fixture == name)
            .expect("fixture exists")
            .1;
        scan_decrypt_rule(&text).violations.join("; ")
    };
    assert!(reason("renamed_import").contains("renamed with `as`"));
    assert!(reason("renamed_in_a_multi_line_group").contains("renamed with `as`"));
    assert!(reason("function_pointer_binding").contains("other than as a call"));
    assert!(reason("bare_message_decrypt_prekey").contains("message_decrypt_prekey("));
    assert!(reason("bare_message_decrypt_signal").contains("message_decrypt_signal("));
    assert!(reason("wrapper_on_the_previous_line").contains("same line"));
    for bare_call_fixture in [
        "call_in_a_function_with_a_precise_capturing_bound",
        "call_in_a_function_with_a_raw_identifier_named_use",
        "call_after_a_byte_raw_string",
        "call_after_a_c_raw_string",
        "call_after_a_hashed_byte_raw_string",
    ] {
        assert!(
            reason(bare_call_fixture).contains("is not wrapped"),
            "{bare_call_fixture} must be reported as a bare call"
        );
    }
    assert!(reason("renamed_import_inside_a_module_with_visibility").contains("renamed with `as`"));
}

#[test]
fn comments_and_literals_are_blanked_without_moving_code_or_lines() {
    let source = "a // c\nb /* x\ny */ c \"s//t\" 'q' r#\"u\"v\"# <'a> br\"\\\" cr#\"w\"#";
    let blanked = code_only(source);
    assert_eq!(blanked.lines().count(), source.lines().count());
    assert_eq!(
        blanked.len(),
        source.len(),
        "same width, only spaces differ"
    );
    assert!(blanked.starts_with("a     \nb"));
    assert!(blanked.contains("\"    \""), "string content blanked");
    assert!(blanked.contains("' '"), "char content blanked");
    assert!(blanked.contains("<'a>"), "a lifetime is code");
    assert!(!blanked.contains('u'), "raw string content blanked");
    assert!(
        blanked.ends_with("br\" \" cr#\" \"#"),
        "byte and C raw strings are raw strings too: {blanked:?}"
    );
}

#[test]
fn the_clock_rule_reports_product_code_that_names_the_system_clock() {
    for (file, text) in rust_sources(Path::new(SRC)) {
        let lines = forbidden_clock_lines(&text);
        assert!(
            lines.is_empty(),
            "{file}: lines {lines:?}: the clock is injected, use KyberPreKeyRecord::new with a Clock timestamp"
        );
    }
}

#[test]
fn the_clock_rule_is_not_fooled_by_comments_or_strings() {
    assert_eq!(forbidden_clock_lines("let t = SystemTime::now();"), [1]);
    assert_eq!(
        forbidden_clock_lines("let k = KyberPreKeyRecord::generate(a);"),
        [1]
    );
    assert_eq!(
        forbidden_clock_lines("let label = \"http://x\"; let t = SystemTime::now();"),
        [1],
        "a // inside a string does not start a comment"
    );
    assert_eq!(
        forbidden_clock_lines("a();\n/* b\nSystemTime::now() */\nlet t = SystemTime::now();"),
        [4],
        "a block comment is not code"
    );
    assert_eq!(
        forbidden_clock_lines("// SystemTime::now()\n\"SystemTime::now\""),
        Vec::<usize>::new(),
        "comments and string literals are not code"
    );
}
