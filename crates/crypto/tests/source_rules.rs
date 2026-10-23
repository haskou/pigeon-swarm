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

use source_scan::seed_generate::{
    compact_paths, enclosing_function, seed_generate_uses, strip_raw_identifiers,
};
use source_scan::{code_only, forbidden_clock_lines, scan_decrypt_rule};

const SRC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/source_rules");
const SEED_GENERATE_FIXTURES: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/seed_generate");

/// Ways to name `Seed::generate` outside `creation::begin` that the rule must
/// report (review SL-PS114 L2 and this crate). Checked against the directory.
const SEED_GENERATE_VIOLATIONS: &[&str] = &[
    "alias_of_an_alias",
    "associated_type_alias",
    "comment_inside_the_path",
    "empty_turbofish_on_the_type",
    "full_path_call",
    "function_pointer_binding",
    "generic_arguments_in_a_qualified_path",
    "plain_call",
    "qualified_full_path_in_angle_brackets",
    "qualified_type_path_call",
    "raw_identifier_alias",
    "raw_identifier_function_name",
    "raw_identifier_type",
    "self_call_in_impl_of_an_alias",
    "self_call_in_impl_seed_outside_the_seed_module",
    "spaced_path_call",
    "turbofish_call",
    "type_alias_call",
    "use_alias_call",
    "use_alias_in_a_multi_line_group",
];

/// Shapes the rule must accept; `known_escape_*` are documented escapes that
/// need macro expansion (handbook review stopping rule).
const SEED_GENERATE_CLEAN: &[&str] = &[
    "begin_is_the_one_caller",
    "known_escape_macro_built_path",
    "mentions_in_comments_and_strings",
    "other_types_named_generate",
    "raw_strings_are_not_raw_identifiers",
];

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

/// The fixtures of one kind of the decrypt and clock rules.
fn fixtures(kind: &str) -> Vec<(String, String)> {
    fixtures_in(FIXTURES, kind)
}

/// The fixtures of one kind under `base` as (name without extension, text).
fn fixtures_in(base: &str, kind: &str) -> Vec<(String, String)> {
    let directory: PathBuf = Path::new(base).join(kind);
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
    assert_manifest_equals(FIXTURES, kind, manifest);
}

/// [`assert_manifest_equals_directory`] for the fixtures under `base`.
fn assert_manifest_equals(base: &str, kind: &str, manifest: &[&str]) {
    let mut on_disk: Vec<String> = fixtures_in(base, kind)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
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

/// The name of every function whose name starts with `expose_`, in code only
/// (comments and literals are blanked first).
fn expose_functions(source: &str) -> Vec<String> {
    let code = code_only(source);
    code.match_indices("fn expose_")
        .map(|(offset, _)| {
            code[offset + "fn ".len()..]
                .chars()
                .take_while(|character| character.is_alphanumeric() || *character == '_')
                .collect()
        })
        .collect()
}

/// The source file name of a path from [`rust_sources`].
fn file_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .expect("file name")
        .to_string_lossy()
        .into_owned()
}

/// ADR 0001 section 2.5 "No generic expose": `fn expose_` appears exactly
/// once in the crate, in `expose_for_display`, the only function through which
/// a secret leaves unencrypted, so a grep and the review find it. (The
/// in-place writer of `Secret` is `fill_in_place`, renamed from `expose_mut`
/// by PS-114 for this rule.) Any new `expose_` fails here.
#[test]
fn expose_for_display_is_the_only_expose_function() {
    let mut found: Vec<(String, String)> = rust_sources(Path::new(SRC))
        .into_iter()
        .flat_map(|(path, text)| {
            let file = file_name(&path);
            expose_functions(&text)
                .into_iter()
                .map(move |name| (file.clone(), name))
        })
        .collect();
    found.sort();
    let expected = [("creation.rs".to_owned(), "expose_for_display".to_owned())];
    assert_eq!(found, expected);
}

#[test]
fn the_expose_scan_sees_code_and_ignores_comments_and_strings() {
    let planted =
        "pub fn expose_bytes(&self) {}\n// fn expose_in_comment\nlet s = \"fn expose_in_string\";";
    assert_eq!(expose_functions(planted), ["expose_bytes"]);
    assert_eq!(
        expose_functions("fn expose(&self) {}"),
        Vec::<String>::new()
    );
}

/// ADR 0001 section 2.5: raw access to the seed bytes is `pub(crate)` and only
/// the creation flow (display, confirmation) uses it.
#[test]
fn raw_seed_access_is_used_only_by_the_creation_flow() {
    let mut users: Vec<String> = rust_sources(Path::new(SRC))
        .into_iter()
        .filter(|(_, text)| code_only(text).contains("canonical_bytes("))
        .map(|(path, _)| file_name(&path))
        .collect();
    users.sort();
    assert_eq!(users, ["creation.rs", "seed.rs"]);
}

/// The source path relative to `src/`, with `/` separators.
fn relative_to_src(path: &str) -> String {
    Path::new(path)
        .strip_prefix(SRC)
        .expect("a path below src")
        .to_string_lossy()
        .replace('\\', "/")
}

/// ADR 0001 section 2.5 amendment A2: `Seed::generate` is `pub(crate)` and
/// has exactly one caller, `creation::begin`, so no second seed generator can
/// bypass the one-time display and the confirmation.
#[test]
fn seed_generate_is_called_only_by_creation_begin() {
    let sources: Vec<(String, String)> = rust_sources(Path::new(SRC))
        .into_iter()
        .map(|(path, text)| (relative_to_src(&path), text))
        .collect();
    let mut uses = seed_generate_uses(&sources);
    uses.sort();
    assert_eq!(uses, [("creation.rs".to_owned(), "begin".to_owned())]);
}

#[test]
fn the_seed_generate_fixture_manifests_equal_their_directories() {
    assert_manifest_equals(
        SEED_GENERATE_FIXTURES,
        "violations",
        SEED_GENERATE_VIOLATIONS,
    );
    assert_manifest_equals(SEED_GENERATE_FIXTURES, "clean", SEED_GENERATE_CLEAN);
}

#[test]
fn every_known_way_to_name_seed_generate_elsewhere_is_reported() {
    for (name, text) in fixtures_in(SEED_GENERATE_FIXTURES, "violations") {
        let uses = seed_generate_uses(&[(name.clone(), text)]);
        assert!(
            uses.iter().any(|(_, function)| function == "other"),
            "{name}: not reported, found {uses:?}"
        );
    }
}

#[test]
fn the_accepted_shapes_of_the_seed_generate_rule_are_not_reported() {
    for (name, text) in fixtures_in(SEED_GENERATE_FIXTURES, "clean") {
        let uses = seed_generate_uses(&[(name.clone(), text)]);
        assert!(
            uses.iter().all(|(_, function)| function == "begin"),
            "{name}: reported {uses:?}"
        );
    }
    let begin = fixtures_in(SEED_GENERATE_FIXTURES, "clean")
        .into_iter()
        .find(|(name, _)| name == "begin_is_the_one_caller")
        .expect("fixture");
    assert_eq!(
        seed_generate_uses(&[begin]),
        [("begin_is_the_one_caller".to_owned(), "begin".to_owned())],
        "the one accepted call is still seen"
    );
}

/// An alias declared in one file and used in another is still followed: the
/// aliases are collected over the whole crate before the calls are matched.
#[test]
fn an_alias_declared_in_another_file_is_followed() {
    let files = [
        (
            "a.rs".to_owned(),
            "pub(crate) use crate::seed::Seed as Root;".to_owned(),
        ),
        (
            "b.rs".to_owned(),
            "fn other() { let _ = Root::generate(r); }".to_owned(),
        ),
    ];
    assert_eq!(
        seed_generate_uses(&files),
        [("b.rs".to_owned(), "other".to_owned())]
    );
}

#[test]
fn paths_are_compacted_and_the_enclosing_function_is_named() {
    assert_eq!(compact_paths("< Seed > :: generate"), "<Seed>::generate");
    assert_eq!(compact_paths("pub fn begin()"), "pub fn begin()");
    let code = "fn first() {}\nfn second() { here }";
    let at = code.find("here").expect("marker");
    assert_eq!(enclosing_function(code, at), "second");
    assert_eq!(enclosing_function("no function", 3), "");
}

#[test]
fn raw_identifiers_lose_their_prefix_and_raw_strings_keep_theirs() {
    assert_eq!(
        strip_raw_identifiers("Seed::r#generate(r#S, r#_x)"),
        "Seed::generate(S, _x)"
    );
    assert_eq!(
        strip_raw_identifiers("r#\"  \"# br#\" \"#"),
        "r#\"  \"# br#\" \"#"
    );
    assert_eq!(
        strip_raw_identifiers("for#x"),
        "for#x",
        "no identifier before `r`"
    );
}

/// The generic-argument skip is not cut short by the `->` of a function type
/// (scanner robustness; not a claim that `Seed` takes this argument).
#[test]
fn an_arrow_inside_generic_arguments_does_not_end_them() {
    let text = "fn other() { <Seed<fn() -> u8>>::generate(r); }";
    assert_eq!(
        seed_generate_uses(&[("x.rs".to_owned(), text.to_owned())]),
        [("x.rs".to_owned(), "other".to_owned())]
    );
}

/// ADR 0013 section 3.1 rule 4 (D2) and rule 3.8.1: names that mean a
/// generator other than the crate's one aborting draw path. Library functions
/// that pick their own generator (`KyberPreKeyRecord::generate`), the OS
/// generator outside `src/random.rs`, and every user-space generator or
/// seeding call.
const OWN_GENERATOR_NAMES: &[&str] = &[
    "KyberPreKeyRecord::generate",
    // libsignal: decrypts with its own `OsRng.unwrap_err()` (review SL-R-PS235).
    "sealed_sender_decrypt",
    // Every `getrandom` version and path (`getrandom02::getrandom`,
    // `getrandom03::fill`, `getrandom04::fill`, review SL-R-PS235).
    "getrandom",
    "OsRng",
    "SysRng",
    "ThreadRng",
    "thread_rng",
    "rand09::rng(",
    "rand::rng(",
    "rand09::random",
    "rand::random",
    "from_entropy",
    "from_os_rng",
    "::from_seed(",
    "seed_from_u64",
    "StdRng",
    "SmallRng",
    "ChaCha",
];

/// The one file allowed to name the OS generator (ADR 0013 section 3.6).
const DRAW_PATH_FILE: &str = "random.rs";

/// Functions of `rand09` (and `rand`) that hand out a user-space generator or
/// a value from one when imported by name: `use rand09::rng; rng()` or
/// `use rand09::{rng, Rng}` (code review CR-PS235).
const IMPORTED_GENERATOR_FUNCTIONS: &[&str] =
    &["rng", "random", "thread_rng", "random_iter", "random_range"];

/// The lines (1-based) of `source` that name an own generator; `OsRng` is
/// allowed only when `allow_os_generator` (the draw-path file).
fn own_generator_lines(source: &str, allow_os_generator: bool) -> Vec<(usize, &'static str)> {
    let code = code_only(source);
    let mut found = Vec::new();
    for (number, line) in code.lines().enumerate() {
        for name in OWN_GENERATOR_NAMES {
            if allow_os_generator && *name == "OsRng" {
                continue;
            }
            if line.contains(name) {
                found.push((number + 1, *name));
            }
        }
    }
    found.extend(imported_generator_functions(&code));
    found.sort_unstable();
    found
}

/// Imports of a generator function from `rand09` or `rand`, also inside a
/// `{…}` group that spans lines. Returns (line of the `use`, name).
fn imported_generator_functions(code: &str) -> Vec<(usize, &'static str)> {
    let mut found = Vec::new();
    for crate_path in ["use rand09::", "use rand::"] {
        let mut offset = 0;
        while let Some(start) = code[offset..].find(crate_path) {
            let absolute = offset + start;
            let after = &code[absolute..];
            let import = &after[..after.find(';').unwrap_or(after.len())];
            let line = code[..absolute].matches('\n').count() + 1;
            for word in import.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
                if let Some(name) = IMPORTED_GENERATOR_FUNCTIONS
                    .iter()
                    .find(|name| **name == word)
                {
                    found.push((line, *name));
                }
            }
            offset = absolute + crate_path.len();
        }
    }
    found
}

/// ADR 0013 D2 rule 4 and rule 3.8.1 (card PS-235): no product source calls a
/// library function that picks its own generator, and only the draw-path
/// file names the OS generator.
#[test]
fn no_source_picks_its_own_generator_and_only_the_draw_path_names_the_os_one() {
    let mut draw_path_seen = false;
    for (path, text) in rust_sources(Path::new(SRC)) {
        let draw_path = relative_to_src(&path) == DRAW_PATH_FILE;
        draw_path_seen |= draw_path;
        let found = own_generator_lines(&text, draw_path);
        assert!(
            found.is_empty(),
            "{path}: {found:?}: draw through crate::random"
        );
    }
    assert!(
        draw_path_seen,
        "src/{DRAW_PATH_FILE} not found: the rule would pass vacuously"
    );
}

#[test]
fn the_generator_rule_reports_every_planted_name_and_ignores_comments_and_strings() {
    for planted in [
        "let k = KyberPreKeyRecord::generate(id, ts, &key);",
        "let mut rng = OsRng.unwrap_err();",
        "let mut rng = rand09::rngs::OsRng;",
        "let x: u8 = rand::random();",
        "let mut rng = rand09::rng();",
        "let mut rng = StdRng::seed_from_u64(1);",
        "let mut rng = ChaCha20Rng::from_entropy();",
        "let mut rng = SmallRng::from_os_rng();",
        "let t = thread_rng();",
        "let n = getrandom02::getrandom(&mut buffer);",
        "getrandom03::fill(&mut buffer)?;",
        "getrandom04::fill(&mut buffer)?;",
        "let r = getrandom::u64();",
        "let plaintext = sealed_sender_decrypt(&ciphertext, &trust_root, ts, None, id, dev, &mut a, &mut b, &mut c, &mut d).await?;",
        "use rand09::rng;\nlet x: u8 = rng().random();",
        "use rand09::{Rng, rng};",
        "use rand09::{\n    Rng,\n    rng,\n};",
        "use rand::random;",
    ] {
        assert!(!own_generator_lines(planted, false).is_empty(), "{planted}");
    }
    assert!(
        own_generator_lines("OsRng.try_fill_bytes(b);", true).is_empty(),
        "draw path"
    );
    // Accepted imports: the traits, and methods on the crate's generator.
    assert!(
        own_generator_lines(
            "use rand09::{CryptoRng, Rng};\nuse rand09::Rng as _;\nlet mut rng = AbortingRng;\nrng.random_range(1..=9)",
            false
        )
        .is_empty(),
        "importing the trait and calling methods on the crate's generator is fine"
    );
    assert!(
        !own_generator_lines("KyberPreKeyRecord::generate(a);", true).is_empty(),
        "never allowed"
    );
    assert!(
        own_generator_lines(
            "// OsRng\nlet s = \"KyberPreKeyRecord::generate\";\nKyberPreKeyRecord::new(a);",
            false
        )
        .is_empty(),
        "comments and strings are not code"
    );
}
