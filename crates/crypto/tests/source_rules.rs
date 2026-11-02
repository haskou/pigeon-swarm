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

use syn::ext::IdentExt as _;

use source_scan::key_parse::{
    self, IDENTITY_KEY_PAIR_ASSEMBLY, IDENTITY_KEY_PARSER, KEY_PAIR_ASSEMBLY, Rule,
};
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

/// The source path relative to `src/`, with `/` separators.
fn relative_to_src(path: &str) -> String {
    Path::new(path)
        .strip_prefix(SRC)
        .expect("a path below src")
        .to_string_lossy()
        .replace('\\', "/")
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
    // `crypto_common::Generate` (re-exported as `ml_dsa::Generate`): its
    // `generate` and `try_generate` draw from `SysRng` outside the draw path;
    // they exist here through feature unification (review SL-R-PS242). The
    // trait has to be in scope to call them, so its name is refused, and
    // `try_generate` by name; a glob import that would bring it in unnamed is
    // refused by `import_violations` (GUARDED_IMPORT_CRATES). (`generate`
    // alone is not refused: it is also the name of our own constructors.)
    "Generate",
    "try_generate(",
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
    found
}

/// Crates whose items may not be imported by a glob (a glob brings `Generate`
/// or a signing trait into scope without naming it) and which may not be
/// renamed (an alias would hide the crate from every other rule): review
/// SL-R-PS265 F2.
const GUARDED_IMPORT_CRATES: &[&str] = &["ml_dsa", "crypto_common", "signature"];

/// The `rand` crates whose generator functions may not be imported by name.
const RAND_CRATES: &[&str] = &["rand09", "rand"];

/// The `use` and `extern crate` items of `source` that bring a generator in
/// under another name or hide a guarded crate: a generator function of
/// [`RAND_CRATES`] imported (renamed or not), any glob under
/// [`GUARDED_IMPORT_CRATES`] (also inside groups), and any rename of those
/// crates (`use … as`, `use …::{self as …}`, `extern crate … as`). The file is
/// parsed with `syn` and every item is visited, nested modules, functions and
/// blocks included; use trees are resolved to full paths, so spacing, `::`
/// roots and groups do not matter. A file that does not parse is an error,
/// never a pass. Not seen: items produced by macros (a known escape class,
/// follow-up per the handbook's guard rule).
fn import_violations(source: &str) -> Result<Vec<String>, syn::Error> {
    let file = syn::parse_file(source)?;
    let mut scan = ImportScan(Vec::new());
    syn::visit::Visit::visit_file(&mut scan, &file);
    Ok(scan.0)
}

/// The visitor of [`import_violations`]; collects one line per finding. Every
/// identifier is read through `IdentExt::unraw`, so `r#ml_dsa` is `ml_dsa`.
struct ImportScan(Vec<String>);

impl<'ast> syn::visit::Visit<'ast> for ImportScan {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        judge_use_tree(&item.tree, &mut Vec::new(), &mut self.0);
        syn::visit::visit_item_use(self, item);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        let name = item.ident.unraw().to_string();
        if item.rename.is_some() && GUARDED_IMPORT_CRATES.contains(&name.as_str()) {
            self.0.push(format!("extern crate {name} renamed"));
        }
        syn::visit::visit_item_extern_crate(self, item);
    }
}

/// Resolves one use tree below `prefix` (the path segments so far) and judges
/// every leaf. `UseTree` is matched exhaustively (it is not `non_exhaustive`).
fn judge_use_tree(tree: &syn::UseTree, prefix: &mut Vec<String>, found: &mut Vec<String>) {
    match tree {
        syn::UseTree::Path(path) => {
            prefix.push(path.ident.unraw().to_string());
            judge_use_tree(&path.tree, prefix, found);
            prefix.pop();
        }
        syn::UseTree::Name(name) => {
            judge_leaf(prefix, &name.ident.unraw().to_string(), false, found);
        }
        syn::UseTree::Rename(rename) => {
            judge_leaf(prefix, &rename.ident.unraw().to_string(), true, found);
        }
        syn::UseTree::Glob(_) => {
            if let Some(root) = prefix.first()
                && GUARDED_IMPORT_CRATES.contains(&root.as_str())
            {
                found.push(format!("glob import under {}", prefix.join("::")));
            }
        }
        syn::UseTree::Group(group) => {
            for item in &group.items {
                judge_use_tree(item, prefix, found);
            }
        }
    }
}

/// One imported name `prefix::name`, renamed if `renamed`.
fn judge_leaf(prefix: &[String], name: &str, renamed: bool, found: &mut Vec<String>) {
    let crate_itself = prefix.is_empty() || (prefix.len() == 1 && name == "self");
    let crate_name = prefix.first().map_or(name, String::as_str);
    if renamed && crate_itself && GUARDED_IMPORT_CRATES.contains(&crate_name) {
        found.push(format!("crate {crate_name} renamed"));
    }
    if !prefix.is_empty()
        && RAND_CRATES.contains(&crate_name)
        && IMPORTED_GENERATOR_FUNCTIONS.contains(&name)
    {
        found.push(format!("{}::{name} imported", prefix.join("::")));
    }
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
        let imports = import_violations(&text).unwrap_or_else(|error| {
            panic!("{path} does not parse, so it cannot be judged: {error}")
        });
        assert!(imports.is_empty(), "{path}: {imports:?}");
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
        "use ml_dsa::Generate;",
        "let key = <SigningKey<MlDsa65> as ml_dsa::Generate>::generate();",
        "let bytes = <[u8; 32]>::try_generate()?;",
    ] {
        assert!(!own_generator_lines(planted, false).is_empty(), "{planted}");
    }
    assert!(
        own_generator_lines("OsRng.try_fill_bytes(b);", true).is_empty(),
        "draw path"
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

/// Review SL-R-PS265 F2: every way found to import a generator function or a
/// glob under a guarded crate, or to rename a guarded crate, is reported.
/// Permanent fixtures; a new escape becomes one more line here.
const PLANTED_IMPORTS: &[&str] = &[
    "use rand09::rng;",
    "use rand09::{Rng, rng};",
    "use rand09::{\n    Rng,\n    rng,\n};",
    "use rand::random;",
    "use rand09::rng as r;",
    "use ml_dsa::*;",
    "use ml_dsa::common::*;",
    "use ml_dsa::{*};",
    "use ml_dsa::{\n    KeyInit,\n    signature::*,\n};",
    "pub use ::ml_dsa::*;",
    "use crypto_common::*;",
    "use signature::{Signer, *};",
    "use {ml_dsa::common::*};",
    "use::ml_dsa::common::*;",
    "use\tml_dsa::common::*;",
    "use ml_dsa as m;\nuse m::common::*;",
    "use ml_dsa::{self as m};",
    "extern crate ml_dsa as m;",
    "use {signature as s};",
    "mod nested {\n    use crypto_common::*;\n}",
    "fn f() {\n    use ml_dsa::common::*;\n}",
    "fn g() {\n    if true {\n        use rand09::rng;\n    }\n}",
    "use r#ml_dsa::common::*;",
    "use r#ml_dsa as m;",
    "extern crate r#ml_dsa as m;",
];

/// Known limits, carded as PS-296 (module aliases and re-exports of a guarded
/// crate's modules): an alias of a module, not of the crate, hides the root
/// from the use-tree resolution. `clippy.toml` still forbids every method
/// these would reach. Kept here so PS-296 starts from them.
const KNOWN_LIMIT_IMPORTS: &[&str] = &[
    "use ml_dsa::common;\nuse common::*;",
    "use ml_dsa::common as c;\nuse c::*;",
    "use ml_dsa::common::{self as c};\nuse c::*;",
    "mod a {\n    pub use ml_dsa::common;\n}\nuse a::common::*;",
];

/// PS-296 turns this on once module aliases are resolved.
#[test]
#[ignore = "known limit, card PS-296: module aliases and re-exports of a guarded crate"]
fn module_aliases_of_a_guarded_crate_are_reported() {
    for planted in KNOWN_LIMIT_IMPORTS {
        let found = import_violations(planted).unwrap_or_else(|error| panic!("{planted}: {error}"));
        assert!(!found.is_empty(), "not reported: {planted}");
    }
}

#[test]
fn every_planted_import_is_reported() {
    for planted in PLANTED_IMPORTS {
        let found = import_violations(planted).unwrap_or_else(|error| panic!("{planted}: {error}"));
        assert!(!found.is_empty(), "not reported: {planted}");
    }
}

/// Positive control: named imports, `as _` of a trait, an unrenamed crate,
/// comments and strings are fine.
#[test]
fn the_accepted_imports_are_not_reported() {
    let accepted = "use rand09::{CryptoRng, Rng};\nuse rand09::Rng as _;\nuse ml_dsa::{B32, KeyInit, MlDsa65};\nuse ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};\nextern crate ml_dsa;\n// use ml_dsa::*;\nconst NOTE: &str = \"use ml_dsa::*;\";\nfn f() {\n    let mut rng = AbortingRng;\n    rng.random_range(1..=9);\n}\n";
    assert_eq!(import_violations(accepted).unwrap(), Vec::<String>::new());
}

#[test]
fn a_file_that_does_not_parse_is_an_error_not_a_pass() {
    assert!(
        import_violations("use ml_dsa::*").is_err(),
        "missing semicolon"
    );
    assert!(import_violations("fn {").is_err());
}

/// The fixtures of the PRK-wipe rule (PS-410), in `clean/`, `violations/` and
/// `refused/`; each folder is checked against its manifest below.
const PRK_WIPE_FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/prk_wipe");

/// The function whose body is the one C1 derivation (PS-406, ADR 0013 section
/// 3.2): extract, wipe the PRK, expand.
const PRK_RULE_FUNCTION: &str = "derive_from_pieces";

/// The file that holds [`PRK_RULE_FUNCTION`].
const PRK_RULE_FILE: &str = "random.rs";

/// The `hkdf` methods that run the expand step.
const EXPAND_METHODS: &[&str] = &["expand", "expand_multi_info"];

/// Methods that give a mutable view of the same bytes (not a copy), so
/// `prk.as_mut_slice().zeroize()` still wipes the PRK.
const IN_PLACE_VIEWS: &[&str] = &["as_mut", "as_mut_slice", "deref_mut"];

/// Wiped, not read as a pass: the PRK is wiped, but not before the expand.
const PRK_WIPE_VIOLATIONS: &[&str] = &[
    "early_question_mark_before_the_wipe",
    "early_return_before_the_wipe",
    "early_return_in_a_nested_block_before_the_wipe",
    "expand_hidden_in_a_macro_before_the_wipe",
    "let_through_a_macro_before_the_wipe",
    "prk_copied_before_the_wipe",
    "prk_copied_in_a_closure_before_the_wipe",
    "return_inside_a_closure_before_the_wipe",
    "shadowed_expander",
    "shadowed_in_a_tuple_pattern",
    "shadowed_prk_by_a_clone",
    "shadowed_prk_by_a_new_array",
    "wipe_after_expand",
    "wipe_gated_by_cfg_any",
    "wipe_gated_by_cfg_test",
    "wipe_hidden_in_a_macro",
    "wipe_inside_a_condition",
    "wipe_is_a_value_not_a_statement",
    "wipe_of_a_clone",
    "wipe_of_a_prefix_only",
    "wipe_of_another_value",
    "wipe_only_in_a_comment",
    "wipe_only_in_a_string",
    "wipe_removed",
    "zeroizing_wrapper_drops_after_expand",
];

/// Shapes the rule accepts.
const PRK_WIPE_CLEAN: &[&str] = &[
    "a_helper_with_a_similar_name_is_ignored",
    "expand_named_in_a_string_before_the_wipe",
    "raw_identifier_bindings",
    "renamed_bindings_are_followed_from_the_pattern",
    "return_after_the_wipe_is_allowed",
    "review_item_local_type_with_a_noop_zeroize",
    "review_item_process_exit_before_the_wipe",
    "review_item_unwrap_before_the_wipe",
    "wipe_before_expand",
    "wipe_through_as_mut_slice",
    "wipe_through_the_trait_call",
];

/// Inputs the rule cannot judge and must refuse with an error, never pass.
const PRK_WIPE_REFUSED: &[&str] = &[
    "does_not_parse",
    "empty_file",
    "function_missing",
    "no_expand_call",
    "no_finalize_binding",
    "prk_binding_cannot_be_followed",
    "prk_discarded",
    "prk_read_with_field_access",
    "two_functions_of_the_name",
];

/// Collects the body of every function named [`PRK_RULE_FUNCTION`], free or in
/// an `impl`, at any depth.
struct RuleFunctionFinder<'ast> {
    bodies: Vec<&'ast syn::Block>,
}

impl<'ast> syn::visit::Visit<'ast> for RuleFunctionFinder<'ast> {
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if item.sig.ident.unraw() == PRK_RULE_FUNCTION {
            self.bodies.push(&item.block);
        }
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if item.sig.ident.unraw() == PRK_RULE_FUNCTION {
            self.bodies.push(&item.block);
        }
        syn::visit::visit_impl_item_fn(self, item);
    }
}

/// True when `expr` is the single identifier `name`.
fn is_identifier(expr: &syn::Expr, name: &str) -> bool {
    matches!(expr, syn::Expr::Path(path) if path.qself.is_none()
        && path.path.get_ident().is_some_and(|ident| ident.unraw() == name))
}

/// Finds the statement `let (prk, expander) = <something>.finalize();` and
/// returns its index and the two bindings. The bindings are read from the
/// pattern, so a renamed PRK is followed; a shape that cannot be followed is an
/// error, never a pass.
fn find_finalize_binding(block: &syn::Block) -> Result<(usize, String, String), String> {
    let mut found = None;
    for (index, statement) in block.stmts.iter().enumerate() {
        let local = match statement {
            syn::Stmt::Local(local) => local,
            syn::Stmt::Item(_) | syn::Stmt::Expr(..) | syn::Stmt::Macro(_) => continue,
        };
        let Some(init) = &local.init else { continue };
        let syn::Expr::MethodCall(call) = &*init.expr else {
            continue;
        };
        if call.method != "finalize" {
            continue;
        }
        let names = tuple_binding_names(&local.pat)?;
        if found.replace((index, names.0, names.1)).is_some() {
            return Err("several `finalize()` bindings: cannot tell which is the PRK".to_owned());
        }
    }
    found.ok_or_else(|| {
        "no `let (prk, expander) = ….finalize();` statement: the PRK cannot be followed".to_owned()
    })
}

/// The two identifiers of `(prk, expander)`; any other pattern is refused.
fn tuple_binding_names(pattern: &syn::Pat) -> Result<(String, String), String> {
    let refused = || "the `finalize()` result is not bound as `(prk, expander)`".to_owned();
    let syn::Pat::Tuple(tuple) = pattern else {
        return Err(refused());
    };
    let elements: Vec<&syn::Pat> = tuple.elems.iter().collect();
    match elements.as_slice() {
        [syn::Pat::Ident(prk), syn::Pat::Ident(expander)]
            if prk.subpat.is_none() && expander.subpat.is_none() =>
        {
            Ok((
                prk.ident.unraw().to_string(),
                expander.ident.unraw().to_string(),
            ))
        }
        _ => Err(refused()),
    }
}

/// Looks for `<expander>.expand(…)` or `<expander>.expand_multi_info(…)`.
struct ExpandCallFinder<'a> {
    expander: &'a str,
    found: bool,
}

impl<'ast> syn::visit::Visit<'ast> for ExpandCallFinder<'_> {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.unraw().to_string();
        if EXPAND_METHODS.contains(&method.as_str()) && is_identifier(&call.receiver, self.expander)
        {
            self.found = true;
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

/// The index of the first top-level statement that runs the expand step.
fn find_expand_statement(block: &syn::Block, expander: &str) -> Result<usize, String> {
    for (index, statement) in block.stmts.iter().enumerate() {
        let mut finder = ExpandCallFinder {
            expander,
            found: false,
        };
        syn::visit::Visit::visit_stmt(&mut finder, statement);
        if finder.found {
            return Ok(index);
        }
    }
    Err(format!(
        "no `{expander}.expand…(…)` call: the expand step cannot be found"
    ))
}

/// True when `expr` is `name`, or a view of its bytes in place: `name[..]`
/// (the whole range, a prefix would leave bytes), `(name)`, `&mut name`,
/// `*name`, or `name.as_mut_slice()` and the like. A clone is not a view. Any other expression is "not the PRK" (fail closed).
fn is_the_whole_prk(expr: &syn::Expr, name: &str) -> bool {
    match expr {
        syn::Expr::Path(_) => is_identifier(expr, name),
        syn::Expr::Index(index) => {
            matches!(&*index.index, syn::Expr::Range(range)
                if range.start.is_none() && range.end.is_none())
                && is_the_whole_prk(&index.expr, name)
        }
        syn::Expr::Paren(inner) => is_the_whole_prk(&inner.expr, name),
        syn::Expr::Reference(inner) => is_the_whole_prk(&inner.expr, name),
        syn::Expr::Unary(inner) => is_the_whole_prk(&inner.expr, name),
        syn::Expr::MethodCall(call) => {
            call.args.is_empty()
                && IN_PLACE_VIEWS.contains(&call.method.unraw().to_string().as_str())
                && is_the_whole_prk(&call.receiver, name)
        }
        _ => false,
    }
}

/// True when `statement` is, at the top level of the body, a plain wipe of the
/// whole PRK: `prk[..].zeroize();` or `Zeroize::zeroize(&mut prk);`, with no
/// attribute (`#[cfg(test)]` would compile it out). A wipe in a branch, a
/// closure, a macro, a `let` or a string is not one.
fn is_a_wipe_of(statement: &syn::Stmt, prk: &str) -> bool {
    match statement {
        syn::Stmt::Expr(expr, Some(_semicolon)) => match expr {
            syn::Expr::MethodCall(call) => {
                call.attrs.is_empty()
                    && call.method == "zeroize"
                    && call.args.is_empty()
                    && is_the_whole_prk(&call.receiver, prk)
            }
            syn::Expr::Call(call) => {
                call.attrs.is_empty()
                    && matches!(&*call.func, syn::Expr::Path(path)
                    if path.path.segments.last().is_some_and(|last| last.ident == "zeroize"))
                    && call.args.len() == 1
                    && call
                        .args
                        .first()
                        .is_some_and(|argument| is_the_whole_prk(argument, prk))
            }
            _ => false,
        },
        syn::Stmt::Expr(_, None)
        | syn::Stmt::Local(_)
        | syn::Stmt::Item(_)
        | syn::Stmt::Macro(_) => false,
    }
}

/// Every identifier a pattern binds. A pattern the rule cannot read (a macro
/// or tokens it does not know) is an error, never "binds nothing".
fn bound_names(pattern: &syn::Pat, names: &mut Vec<String>) -> Result<(), String> {
    match pattern {
        syn::Pat::Ident(binding) => {
            names.push(binding.ident.unraw().to_string());
            if let Some((_at, inner)) = &binding.subpat {
                bound_names(inner, names)?;
            }
        }
        syn::Pat::Tuple(inner) => bound_all(inner.elems.iter(), names)?,
        syn::Pat::Slice(inner) => bound_all(inner.elems.iter(), names)?,
        syn::Pat::Or(inner) => bound_all(inner.cases.iter(), names)?,
        syn::Pat::TupleStruct(inner) => bound_all(inner.elems.iter(), names)?,
        syn::Pat::Struct(inner) => bound_all(inner.fields.iter().map(|field| &*field.pat), names)?,
        syn::Pat::Paren(inner) => bound_names(&inner.pat, names)?,
        syn::Pat::Reference(inner) => bound_names(&inner.pat, names)?,
        syn::Pat::Type(inner) => bound_names(&inner.pat, names)?,
        syn::Pat::Const(_)
        | syn::Pat::Lit(_)
        | syn::Pat::Path(_)
        | syn::Pat::Range(_)
        | syn::Pat::Rest(_)
        | syn::Pat::Wild(_) => {}
        syn::Pat::Macro(_) | syn::Pat::Verbatim(_) => {
            return Err("a `let` pattern the rule cannot read".to_owned());
        }
        _ => return Err("a `let` pattern of a kind the rule does not know".to_owned()),
    }
    Ok(())
}

/// [`bound_names`] over several patterns.
fn bound_all<'a>(
    patterns: impl Iterator<Item = &'a syn::Pat>,
    names: &mut Vec<String>,
) -> Result<(), String> {
    for pattern in patterns {
        bound_names(pattern, names)?;
    }
    Ok(())
}

/// The names among `watched` that a top-level `let` in `statements` rebinds.
/// After `let (prk, expander) = …finalize()`, a `let prk = prk.clone();` or
/// `let prk = [0; 32];` would make the later wipe hit another value, and a new
/// `expander` would make the expand run on another one.
fn rebound_names(statements: &[syn::Stmt], watched: [&str; 2]) -> Result<Vec<String>, String> {
    let mut rebound = Vec::new();
    for statement in statements {
        match statement {
            syn::Stmt::Local(local) => {
                let mut names = Vec::new();
                bound_names(&local.pat, &mut names)?;
                rebound.extend(
                    names
                        .into_iter()
                        .filter(|name| watched.contains(&name.as_str())),
                );
            }
            syn::Stmt::Item(_) | syn::Stmt::Expr(..) | syn::Stmt::Macro(_) => {}
        }
    }
    Ok(rebound)
}

/// PS-410: in the one C1 body the PRK is wiped by a plain statement that comes
/// after the extract and before the expand (a test cannot see the wipe, so it
/// is pinned in the source). `Ok` holds the findings (empty is a pass). `Err`
/// means the rule cannot judge the source: it does not parse, the function is
/// missing or defined twice, or the PRK or the expand call cannot be followed.
/// A `Zeroizing` wrapper is not accepted: it wipes when it drops, after the
/// expand.
fn prk_wipe_violations(source: &str) -> Result<Vec<String>, String> {
    let file = syn::parse_file(source).map_err(|error| format!("does not parse: {error}"))?;
    let mut finder = RuleFunctionFinder { bodies: Vec::new() };
    syn::visit::Visit::visit_file(&mut finder, &file);
    let body = match finder.bodies.as_slice() {
        [] => return Err(format!("no function `{PRK_RULE_FUNCTION}`")),
        [one] => *one,
        _ => return Err(format!("several functions `{PRK_RULE_FUNCTION}`")),
    };
    let (finalize_at, prk, expander) = find_finalize_binding(body)?;
    let expand_at = find_expand_statement(body, &expander)?;
    if expand_at <= finalize_at {
        return Err("the expand call comes before the extract result".to_owned());
    }
    let between = &body.stmts[finalize_at + 1..expand_at];
    let rebound = rebound_names(between, [&prk, &expander])?;
    if !rebound.is_empty() {
        return Ok(vec![format!(
            "{rebound:?} rebound by a `let` between the extract and the expand: the wipe or the expand would hit another value"
        )]);
    }
    let first_wipe = body
        .stmts
        .iter()
        .enumerate()
        .skip(finalize_at + 1)
        .find(|(_, statement)| is_a_wipe_of(statement, &prk))
        .map(|(index, _)| index);
    Ok(match first_wipe {
        None => vec![format!(
            "`{prk}` is never wiped by a plain `zeroize()` statement"
        )],
        Some(index) if index > expand_at => {
            vec![format!(
                "`{prk}` is wiped after the expand step, not before"
            )]
        }
        Some(wipe_at) => unwiped_window_findings(
            &body.stmts[finalize_at + 1..wipe_at],
            &body.stmts[finalize_at + 1..expand_at],
            &prk,
        ),
    })
}

/// What the statements that run while the PRK is still alive (`before_wipe`)
/// and until the expand (`before_expand`) must not contain. The syntactic part
/// of the PS-413 escapes, all fail-closed:
/// - a `return` or `?` at any depth in `before_wipe` leaves the function with
///   the PRK unwiped;
/// - any macro in `before_expand` can hide an expand, a wipe or a `let`
///   (`m!(let prk = x;)`) that the rule cannot see;
/// - any read of the PRK in `before_wipe` (`let keep = prk;` copies it, as
///   `GenericArray` is `Copy`) leaves a second, unwiped copy.
fn unwiped_window_findings(
    before_wipe: &[syn::Stmt],
    before_expand: &[syn::Stmt],
    prk: &str,
) -> Vec<String> {
    let mut scan = UnwipedWindowScan {
        prk,
        early_exit: false,
        reads_prk: false,
        macro_call: false,
    };
    for statement in before_wipe {
        syn::visit::Visit::visit_stmt(&mut scan, statement);
    }
    let (early_exit, reads_prk) = (scan.early_exit, scan.reads_prk);
    scan.macro_call = false;
    for statement in before_expand {
        syn::visit::Visit::visit_stmt(&mut scan, statement);
    }
    let mut findings = Vec::new();
    if early_exit {
        findings.push(format!(
            "a `return` or `?` between the extract and the wipe: `{prk}` would leave unwiped"
        ));
    }
    if reads_prk {
        findings.push(format!(
            "`{prk}` is read before it is wiped: a copy of it would outlive the wipe"
        ));
    }
    if scan.macro_call {
        findings.push(
            "a macro call between the extract and the expand: the rule cannot see what it hides"
                .to_owned(),
        );
    }
    findings
}

/// Walks statements and records the three things [`unwiped_window_findings`]
/// refuses. Every node is visited (the default traversal), so a nested
/// closure, block or match arm is covered.
struct UnwipedWindowScan<'a> {
    prk: &'a str,
    early_exit: bool,
    reads_prk: bool,
    macro_call: bool,
}

impl<'ast> syn::visit::Visit<'ast> for UnwipedWindowScan<'_> {
    fn visit_expr_return(&mut self, expr: &'ast syn::ExprReturn) {
        self.early_exit = true;
        syn::visit::visit_expr_return(self, expr);
    }

    fn visit_expr_try(&mut self, expr: &'ast syn::ExprTry) {
        self.early_exit = true;
        syn::visit::visit_expr_try(self, expr);
    }

    fn visit_expr_path(&mut self, expr: &'ast syn::ExprPath) {
        if is_identifier(&syn::Expr::Path(expr.clone()), self.prk) {
            self.reads_prk = true;
        }
        syn::visit::visit_expr_path(self, expr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.macro_call = true;
        syn::visit::visit_macro(self, mac);
    }
}

// Review items, not closed by this rule (PS-413, they need type information):
// - a local type whose `zeroize` is a no-op, brought in by `use` or defined
//   next to the function, so that `prk[..].zeroize()` does nothing. The rule
//   sees the call, not which `Zeroize` it resolves to. Fixture
//   `clean/review_item_local_type_with_a_noop_zeroize` passes on purpose, and
//   the real file is checked by eye in the security review of random.rs.
// - a panic between the extract and the wipe (`unwrap`, indexing, overflow)
//   unwinds with the PRK unwiped; a `panic!` itself is a macro and is refused.
//   Fixture `clean/review_item_unwrap_before_the_wipe`.
// - a diverging call between the extract and the wipe (`std::process::exit`,
//   `abort`, a `let ... else { abort() }`) ends the process with the PRK
//   unwiped. Fixture `clean/review_item_process_exit_before_the_wipe`.
// - a `return` inside a closure between the extract and the wipe is reported
//   although it only leaves the closure: a deliberate false positive (the
//   rule does not track scopes). Fixture
//   `violations/return_inside_a_closure_before_the_wipe`.

#[test]
fn the_prk_wipe_fixture_manifests_equal_their_directories() {
    assert_manifest_equals(PRK_WIPE_FIXTURES, "violations", PRK_WIPE_VIOLATIONS);
    assert_manifest_equals(PRK_WIPE_FIXTURES, "clean", PRK_WIPE_CLEAN);
    assert_manifest_equals(PRK_WIPE_FIXTURES, "refused", PRK_WIPE_REFUSED);
}

/// ADR 0013 section 3.2 and PS-406: the shipped C1 body wipes the PRK before
/// the expand.
#[test]
fn the_c1_derivation_wipes_its_prk_before_the_expand() {
    let text = fs::read_to_string(Path::new(SRC).join(PRK_RULE_FILE)).expect("random.rs");
    assert_eq!(
        prk_wipe_violations(&text),
        Ok(Vec::new()),
        "{PRK_RULE_FUNCTION} must `zeroize()` its PRK before `expand`"
    );
}

/// Negative control on the real file: the same source without its wipe line, and
/// with the wipe moved after the expand, is reported.
#[test]
fn the_shipped_c1_body_loses_its_pass_when_the_wipe_is_removed_or_moved() {
    let text = fs::read_to_string(Path::new(SRC).join(PRK_RULE_FILE)).expect("random.rs");
    let wipe = "    prk[..].zeroize();\n";
    assert_eq!(
        text.matches(wipe).count(),
        1,
        "the wipe line of the real source"
    );
    let removed = text.replace(wipe, "");
    assert!(matches!(prk_wipe_violations(&removed), Ok(found) if !found.is_empty()));
    let expand = "    let _cannot_fail = expander.expand_multi_info(&info, output);\n";
    assert_eq!(
        text.matches(expand).count(),
        1,
        "the expand line of the real source"
    );
    let moved = removed.replace(expand, &format!("{expand}{wipe}"));
    assert!(matches!(prk_wipe_violations(&moved), Ok(found) if !found.is_empty()));
}

#[test]
fn every_planted_prk_wipe_violation_is_reported() {
    for (name, text) in fixtures_in(PRK_WIPE_FIXTURES, "violations") {
        let found = prk_wipe_violations(&text);
        assert!(
            matches!(&found, Ok(findings) if !findings.is_empty()),
            "violations/{name}.rs.txt passed the PRK rule: {found:?}"
        );
    }
}

#[test]
fn each_prk_wipe_violation_names_its_own_reason() {
    let reason = |name: &str| {
        let text = fixtures_in(PRK_WIPE_FIXTURES, "violations")
            .into_iter()
            .find(|(fixture, _)| fixture == name)
            .expect("fixture exists")
            .1;
        prk_wipe_violations(&text).expect("judged").join("; ")
    };
    assert!(reason("wipe_after_expand").contains("after the expand"));
    assert!(reason("wipe_removed").contains("never wiped"));
    for shadowed in [
        "shadowed_expander",
        "shadowed_in_a_tuple_pattern",
        "shadowed_prk_by_a_clone",
        "shadowed_prk_by_a_new_array",
    ] {
        assert!(reason(shadowed).contains("rebound"), "{shadowed}");
    }
    for early in [
        "early_question_mark_before_the_wipe",
        "early_return_before_the_wipe",
        "early_return_in_a_nested_block_before_the_wipe",
    ] {
        assert!(reason(early).contains("`return` or `?`"), "{early}");
    }
    for copied in [
        "prk_copied_before_the_wipe",
        "prk_copied_in_a_closure_before_the_wipe",
    ] {
        assert!(reason(copied).contains("is read before"), "{copied}");
    }
    for hidden in [
        "expand_hidden_in_a_macro_before_the_wipe",
        "let_through_a_macro_before_the_wipe",
    ] {
        assert!(reason(hidden).contains("macro call"), "{hidden}");
    }
    assert!(reason("wipe_gated_by_cfg_test").contains("never wiped"));
    assert!(reason("wipe_gated_by_cfg_any").contains("never wiped"));
    assert!(reason("wipe_only_in_a_string").contains("never wiped"));
    assert!(reason("zeroizing_wrapper_drops_after_expand").contains("never wiped"));
}

#[test]
fn the_accepted_shapes_of_the_prk_wipe_rule_are_not_reported() {
    for (name, text) in fixtures_in(PRK_WIPE_FIXTURES, "clean") {
        assert_eq!(
            prk_wipe_violations(&text),
            Ok(Vec::new()),
            "clean/{name}.rs.txt"
        );
    }
}

#[test]
fn a_source_the_prk_rule_cannot_judge_is_an_error_not_a_pass() {
    for (name, text) in fixtures_in(PRK_WIPE_FIXTURES, "refused") {
        let found = prk_wipe_violations(&text);
        assert!(
            found.is_err(),
            "refused/{name}.rs.txt was judged: {found:?}"
        );
    }
}

#[test]
fn each_refusal_of_the_prk_rule_says_why() {
    let refusal = |name: &str| {
        let text = fixtures_in(PRK_WIPE_FIXTURES, "refused")
            .into_iter()
            .find(|(fixture, _)| fixture == name)
            .expect("fixture exists")
            .1;
        prk_wipe_violations(&text).expect_err("refused")
    };
    assert!(refusal("does_not_parse").contains("does not parse"));
    assert!(refusal("empty_file").contains("no function"));
    assert!(refusal("function_missing").contains("no function"));
    assert!(refusal("two_functions_of_the_name").contains("several functions"));
    assert!(refusal("prk_binding_cannot_be_followed").contains("not bound as"));
    assert!(refusal("prk_discarded").contains("not bound as"));
    assert!(refusal("no_finalize_binding").contains("cannot be followed"));
    assert!(refusal("no_expand_call").contains("expand step cannot be found"));
}

// ---------------------------------------------------------------------------
// PS-425: public key bytes are parsed in one place (`key_parse`).

const KEY_PARSE_FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/key_parse");

/// Ways to name `PublicKey::deserialize` outside the key adapter `keys`
/// that the rule must report. Checked against the directory.
const KEY_PARSE_VIOLATIONS: &[&str] = &[
    "alias_of_an_alias",
    "alias_used_in_a_macro",
    "associated_type_alias",
    "call_after_a_cfg_test_module",
    "call_in_a_closure",
    "call_in_a_const_initializer",
    "call_in_a_macro_argument",
    "call_in_a_macro_with_a_lifetime_and_literal",
    "call_in_a_method",
    "call_in_a_nested_function",
    "call_in_a_nested_macro_group",
    "call_in_a_trait_default",
    "call_in_an_inline_module",
    "call_under_cfg_all_test_and_another_flag",
    "call_under_cfg_not_test",
    "full_path_call",
    "function_pointer_binding",
    "kem_path_call",
    "kem_try_from_call",
    "passed_to_map",
    "plain_call",
    "qualified_full_path_in_angle_brackets",
    "qualified_trait_call",
    "qualified_type_call",
    "raw_identifier_call",
    "self_deserialize_in_a_trait_impl",
    "self_try_from_in_a_macro_in_a_trait_impl",
    "spaced_path_call",
    "try_from_call",
    "try_from_in_a_macro_argument",
    "turbofish_call",
    "type_alias_call",
    "use_rename_call",
    "use_rename_in_a_group",
    "use_rename_of_self_in_a_group",
    "use_rename_to_a_raw_identifier",
];

/// Shapes the rule accepts; `known_escape_*` are documented escapes.
const KEY_PARSE_CLEAN: &[&str] = &[
    "a_function_named_deserialize",
    "an_alias_of_another_type",
    "known_escape_inferred_try_into",
    "known_escape_macro_built_path",
    "known_escape_turbofish_in_a_macro",
    "mentions_in_comments_and_strings",
    "other_types_named_deserialize",
    "other_types_named_try_from",
    "self_deserialize_in_an_impl_of_another_type",
    "string_inside_a_macro_argument",
    "test_function_with_the_parser",
    "test_impl_item_with_the_parser",
    "test_module_with_the_parser",
    "test_trait_item_with_the_parser",
    "the_public_key_type_without_the_parser",
];

/// Sources the rule cannot judge: each must be an error, not a pass.
const KEY_PARSE_REFUSED: &[&str] = &[
    "does_not_parse",
    "include_macro",
    "include_macro_in_a_macro_argument",
    "include_macro_inside_macro_rules",
    "include_macro_with_a_path_in_a_function",
    "module_with_a_path_attribute",
    "path_attribute_on_a_nested_module",
    "unclosed_macro_block",
];

/// Ways to assemble a `KeyPair` (`from_public_and_private`, `new`, the struct
/// literal; PS-426) that the pair rule must report. Checked against the directory.
const KEY_PAIR_VIOLATIONS: &[&str] = &[
    "alias_of_an_alias",
    "call_after_a_cfg_test_module",
    "call_in_a_macro_argument",
    "call_in_a_method",
    "call_under_cfg_not_test",
    "full_path_call",
    "function_pointer_binding",
    "impl_for_an_alias",
    "kem_new_call",
    "kem_path_call",
    "kem_struct_literal",
    "new_call",
    "new_call_full_path",
    "new_call_through_an_alias",
    "new_passed_as_a_value",
    "passed_to_map",
    "plain_call",
    "qualified_trait_call",
    "raw_identifier_call",
    "self_from_public_and_private_in_a_trait_impl",
    "self_literal_in_a_trait_impl",
    "self_new_in_a_macro_in_a_trait_impl",
    "self_new_in_a_nested_impl_in_a_function",
    "self_new_in_a_trait_impl",
    "self_new_in_an_impl_for_a_reference",
    "spaced_path_call",
    "struct_literal",
    "struct_literal_as_an_argument",
    "struct_literal_full_path",
    "struct_literal_through_an_alias",
    "struct_literal_with_a_base",
    "turbofish_call",
    "type_alias_call",
    "use_rename_call",
    "use_rename_in_a_group",
];

/// Shapes the pair rule accepts.
const KEY_PAIR_CLEAN: &[&str] = &[
    "mentions_in_comments_and_strings",
    "other_functions_of_key_pair",
    "other_types_with_the_function",
    "other_types_with_the_struct_literal",
    "self_generate_in_an_impl_of_key_pair",
    "self_in_a_trait_definition_after_an_impl_of_key_pair",
    "self_in_a_trait_nested_in_an_impl_of_key_pair",
    "self_in_an_impl_of_another_type",
    "struct_pattern_takes_a_pair_apart",
    "test_function_with_the_pair_assembly",
    "test_function_with_the_struct_literal",
    "test_module_with_the_pair_assembly",
    "the_public_key_parser_is_another_rule",
];

/// Ways to name `IdentityKey::decode` or `try_from` (PS-426) that the identity
/// rule must report.
const IDENTITY_KEY_VIOLATIONS: &[&str] = &[
    "call_in_a_macro_argument",
    "decode_call",
    "full_path_call",
    "function_pointer_binding",
    "qualified_trait_call",
    "try_from_call",
    "use_rename_call",
];

/// Shapes the identity rule accepts.
const IDENTITY_KEY_CLEAN: &[&str] = &[
    "identity_key_pair_try_from",
    "other_functions_of_identity_key",
    "test_function_with_the_identity_parser",
];

/// Ways to name `IdentityKeyPair::new`, `try_from`, `from` or its struct literal
/// (PS-434) that the identity pair rule must report. Checked against the directory.
const IDENTITY_KEY_PAIR_VIOLATIONS: &[&str] = &[
    "alias_of_an_alias",
    "alias_passed_to_map",
    "alias_used_in_a_macro",
    "associated_type_alias",
    "call_after_a_cfg_test_module",
    "call_in_a_closure",
    "call_in_a_macro_argument",
    "call_in_a_macro_with_a_lifetime_and_literal",
    "call_in_a_method",
    "call_in_a_nested_function",
    "call_in_a_nested_macro_group",
    "call_in_a_trait_default",
    "call_in_an_inline_module",
    "call_under_cfg_all_test_and_another_flag",
    "call_under_cfg_not_test",
    "crate_path_call",
    "from_key_pair_call",
    "from_passed_to_map",
    "full_path_call",
    "function_pointer_cast",
    "glob_import_then_plain_call",
    "impl_for_an_alias",
    "leading_colon_path_call",
    "new_call",
    "new_passed_as_a_value",
    "qualified_alias_call_in_a_macro_argument",
    "qualified_alias_trait_call_after_a_named_argument_in_a_macro_argument",
    "qualified_call_after_a_comparison_in_a_macro_argument",
    "qualified_call_after_a_field_name_in_a_macro_argument",
    "qualified_call_after_a_type_ascription_in_a_macro_argument",
    "qualified_from_call",
    "qualified_full_path_in_angle_brackets",
    "qualified_passed_to_map",
    "qualified_trait_call",
    "qualified_trait_call_after_a_named_argument_in_a_macro_argument",
    "qualified_trait_call_for_a_reference",
    "qualified_trait_call_in_a_macro_argument",
    "qualified_trait_call_through_an_alias",
    "qualified_trait_call_with_an_arrow_in_a_macro_argument",
    "qualified_type_call",
    "qualified_type_call_in_a_macro_argument",
    "qualified_type_in_parentheses_in_a_macro_argument",
    "raw_identifier_call",
    "self_as_a_value_in_a_trait_impl",
    "self_from_in_a_trait_impl",
    "self_in_a_macro_in_a_trait_impl",
    "self_literal_in_a_trait_impl",
    "self_new_in_a_nested_impl_in_a_function",
    "self_new_in_a_trait_impl",
    "self_new_in_an_impl_for_a_reference",
    "self_path_call",
    "self_qualified_in_a_macro_in_a_trait_impl",
    "self_qualified_in_a_trait_impl",
    "self_qualified_trait_call_in_a_trait_impl",
    "self_try_from_in_a_trait_impl",
    "spaced_path_call",
    "struct_literal",
    "struct_literal_full_path",
    "struct_literal_through_an_alias",
    "struct_literal_with_a_base",
    "super_path_call",
    "try_from_bytes_call",
    "try_from_passed_to_map",
    "try_from_scalar_call",
    "type_alias_call",
    "type_alias_in_parentheses",
    "use_rename_call",
    "use_rename_in_a_function_body",
    "use_rename_in_a_group",
    "use_rename_in_an_inline_module",
    "use_rename_of_self_in_a_group",
    "use_rename_to_a_raw_identifier",
];

/// Shapes the identity pair rule accepts; `known_escape_*` are documented escapes.
const IDENTITY_KEY_PAIR_CLEAN: &[&str] = &[
    "generate_takes_no_bytes",
    "known_escape_inferred_try_into",
    "known_escape_into_from_a_key_pair",
    "known_escape_macro_built_path",
    "known_escape_trait_function_with_an_inferred_type",
    "mentions_in_comments_and_strings",
    "methods_of_a_pair_take_it_apart",
    "other_types_in_a_macro_argument",
    "other_types_with_the_same_functions",
    "other_types_with_the_struct_literal",
    "self_generate_in_an_impl_of_identity_key_pair",
    "self_in_a_trait_definition_after_an_impl_of_identity_key_pair",
    "self_in_a_trait_nested_in_an_impl_of_identity_key_pair",
    "self_new_in_an_impl_of_another_type",
    "test_function_with_the_identity_pair_assembly",
    "test_impl_item_with_the_identity_pair_assembly",
    "test_module_with_the_identity_pair_assembly",
    "the_key_pair_rules_are_other_rules",
    "the_type_in_a_trait_bound_of_a_qualified_path",
    "the_type_in_signatures_and_patterns",
    "tuple_type_in_a_qualified_path_in_a_macro_argument",
    "turbofish_of_the_type_in_a_macro_argument",
    "type_as_a_generic_argument_in_a_macro_argument",
];

/// Shapes that the identity pair rule reports and `identity.rs` may contain: the
/// derivation of the pair from the stored scalar (PS-434).
const IDENTITY_KEY_PAIR_ALLOWED: &[&str] = &["derivation_from_a_scalar"];

fn key_parse_uses_of(path: &str, text: &str) -> Result<Vec<key_parse::Use>, String> {
    key_parse::public_key_parse_uses(&[(path.to_owned(), text.to_owned())])
}

fn files(sources: &[(&str, &str)]) -> Vec<(String, String)> {
    sources
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .collect()
}

/// ADR 0001 section 2.9: the canonical-form checks live in the key adapter
/// `keys`; a caller of libsignal's parser elsewhere would skip them.
#[test]
fn public_key_bytes_are_parsed_only_by_the_key_adapter() {
    let sources = product_sources();
    let uses = key_parse::public_key_parse_uses(&sources).expect("the product source is judged");
    let mut parsers: Vec<&str> = uses.iter().map(|(file, _)| file.as_str()).collect();
    parsers.sort_unstable();
    parsers.dedup();
    assert_eq!(
        parsers,
        ["keys/curve.rs", "keys/kem.rs"],
        "the rule sees both allowed parsers, so it is not vacuous"
    );
    assert_eq!(key_parse::outside_the_parser_modules(uses), []);
}

#[test]
fn the_key_parse_fixture_manifests_equal_their_directories() {
    assert_manifest_equals(KEY_PARSE_FIXTURES, "violations", KEY_PARSE_VIOLATIONS);
    assert_manifest_equals(KEY_PARSE_FIXTURES, "clean", KEY_PARSE_CLEAN);
    assert_manifest_equals(KEY_PARSE_FIXTURES, "refused", KEY_PARSE_REFUSED);
}

#[test]
fn every_planted_way_to_name_the_public_key_parser_is_reported_in_its_function() {
    for (name, text) in fixtures_in(KEY_PARSE_FIXTURES, "violations") {
        let uses = key_parse_uses_of(&format!("{name}.rs"), &text)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(!uses.is_empty(), "{name}: not reported");
        let function = if name == "call_in_a_const_initializer" {
            ""
        } else {
            "other"
        };
        assert!(
            uses.iter().all(|(_, found)| found == function),
            "{name}: reported {uses:?}, expected the function `{function}`"
        );
    }
}

#[test]
fn the_accepted_shapes_of_the_public_key_parser_rule_are_not_reported() {
    for (name, text) in fixtures_in(KEY_PARSE_FIXTURES, "clean") {
        let uses = key_parse_uses_of(&format!("{name}.rs"), &text)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(uses, [], "{name}");
    }
}

#[test]
fn a_source_the_public_key_parser_rule_cannot_judge_is_an_error_not_a_pass() {
    for (name, text) in fixtures_in(KEY_PARSE_FIXTURES, "refused") {
        let found = key_parse_uses_of(&format!("{name}.rs"), &text);
        assert!(
            found.is_err(),
            "refused/{name}.rs.txt was judged: {found:?}"
        );
    }
    assert!(key_parse::public_key_parse_uses(&[]).is_err(), "no files");
}

#[test]
fn each_refusal_of_the_public_key_parser_rule_says_why() {
    let refusal = |name: &str| {
        let text = fixtures_in(KEY_PARSE_FIXTURES, "refused")
            .into_iter()
            .find(|(fixture, _)| fixture == name)
            .expect("fixture exists")
            .1;
        key_parse_uses_of("x.rs", &text).expect_err("refused")
    };
    assert!(refusal("does_not_parse").contains("does not parse"));
    assert!(refusal("unclosed_macro_block").contains("does not parse"));
    assert!(refusal("module_with_a_path_attribute").contains("#[path]"));
    assert!(refusal("path_attribute_on_a_nested_module").contains("#[path]"));
    for name in [
        "include_macro",
        "include_macro_in_a_macro_argument",
        "include_macro_inside_macro_rules",
        "include_macro_with_a_path_in_a_function",
    ] {
        assert!(refusal(name).contains("include!"), "{name}");
    }
}

fn product_sources() -> Vec<(String, String)> {
    rust_sources(Path::new(SRC))
        .into_iter()
        .map(|(path, text)| (relative_to_src(&path), text))
        .collect()
}

/// PS-426: `KeyPair::from_public_and_private` pairs two keys without checking
/// that they belong together; only `keys/records.rs` (after the codec or
/// generation made the pair) may name it.
#[test]
fn a_key_pair_is_assembled_from_bytes_only_by_the_records_adapter() {
    let uses = key_parse::uses_of(&product_sources(), &KEY_PAIR_ASSEMBLY)
        .expect("the product source is judged");
    let mut files: Vec<&str> = uses.iter().map(|(file, _)| file.as_str()).collect();
    files.sort_unstable();
    files.dedup();
    assert_eq!(
        files,
        ["keys/records.rs"],
        "the rule sees the allowed file, so it is not vacuous"
    );
    assert_eq!(key_parse::outside(uses, &KEY_PAIR_ASSEMBLY), []);
}

/// PS-426: the crate parses identity keys through the validated `CurvePublicKey`;
/// libsignal's `IdentityKey::decode` is named nowhere.
#[test]
fn libsignals_identity_key_parser_is_named_nowhere_in_the_product_source() {
    let uses = key_parse::uses_of(&product_sources(), &IDENTITY_KEY_PARSER)
        .expect("the product source is judged");
    assert_eq!(uses, []);
}

/// PS-434: `IdentityKeyPair` is assembled in `keys/store.rs` alone, from the
/// stored scalar. A syntax scan cannot tell that scalar from the bytes of a
/// serialized pair (both go to `try_from`), so the rule allows the file, and
/// this test pins that it sees the file and the one derivation in it.
#[test]
fn an_identity_key_pair_is_assembled_only_by_the_store_adapter_in_one_place() {
    let uses = key_parse::uses_of(&product_sources(), &IDENTITY_KEY_PAIR_ASSEMBLY)
        .expect("the product source is judged");
    assert_eq!(
        uses,
        [("keys/store.rs".to_owned(), "identity_key_pair".to_owned())],
        "the rule sees the one derivation from the scalar, so it is not vacuous"
    );
    assert_eq!(key_parse::outside(uses, &IDENTITY_KEY_PAIR_ASSEMBLY), []);
}

#[test]
fn every_planted_way_to_assemble_an_identity_key_pair_is_reported_and_the_accepted_shapes_are_not()
{
    assert_rule_reports_and_accepts(
        &IDENTITY_KEY_PAIR_ASSEMBLY,
        "identity_pair_violations",
        "identity_pair_clean",
    );
}

/// The criterion of PS-434: outside `keys/` every planted shape is a
/// violation, and the derivation of the pair from a scalar is one too, while in
/// `keys/store.rs` it is allowed.
#[test]
fn an_identity_key_pair_assembly_is_a_violation_outside_the_key_adapter_and_allowed_in_it() {
    let rule = &IDENTITY_KEY_PAIR_ASSEMBLY;
    let planted = fixtures_in(KEY_PARSE_FIXTURES, "identity_pair_violations")
        .into_iter()
        .chain(fixtures_in(KEY_PARSE_FIXTURES, "identity_pair_allowed"));
    for (name, text) in planted {
        for file in ["identity.rs", "identity_records.rs", "lib.rs"] {
            let uses = key_parse::uses_of(&[(file.to_owned(), text.clone())], rule)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(!uses.is_empty(), "{name}: not reported");
            assert_eq!(key_parse::outside(uses.clone(), rule), uses, "{name}");
        }
        let uses = key_parse::uses_of(&[("keys/store.rs".to_owned(), text)], rule)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(
            key_parse::outside(uses, rule),
            [],
            "{name} in keys/store.rs"
        );
    }
}

#[test]
fn the_derivation_of_an_identity_key_pair_from_a_scalar_is_reported_in_its_function() {
    let (_, text) = fixtures_in(KEY_PARSE_FIXTURES, "identity_pair_allowed")
        .into_iter()
        .find(|(name, _)| name == "derivation_from_a_scalar")
        .expect("fixture exists");
    let uses = key_parse::uses_of(
        &[("keys/store.rs".to_owned(), text)],
        &IDENTITY_KEY_PAIR_ASSEMBLY,
    )
    .expect("judged");
    assert_eq!(
        uses,
        [("keys/store.rs".to_owned(), "libsignal_pair".to_owned())]
    );
}

/// An alias declared in one file reaches a use in another, also through a glob
/// import of the module that declares it.
#[test]
fn an_alias_of_the_identity_key_pair_in_another_file_is_followed() {
    let declares = "pub type Pair = libsignal_protocol::IdentityKeyPair;";
    let uses_by_glob = "use crate::aliases::*;\nfn other(b: &[u8]) { let _ = Pair::try_from(b); }";
    let uses = key_parse::uses_of(
        &files(&[("aliases.rs", declares), ("session.rs", uses_by_glob)]),
        &IDENTITY_KEY_PAIR_ASSEMBLY,
    )
    .expect("judged");
    assert_eq!(uses, [("session.rs".to_owned(), "other".to_owned())]);
}

/// `Vec::<IdentityKeyPair>::new()` in a macro argument is `Vec::new`, and a
/// qualified path closes at its own `>` only: nothing is reported for the
/// first, and the second is found after a closure with a return arrow.
#[test]
fn the_macro_scan_tells_generic_arguments_from_a_qualified_path() {
    let rule = &IDENTITY_KEY_PAIR_ASSEMBLY;
    let generic = "fn other() { assert!(Vec::<IdentityKeyPair>::new().is_empty()); }";
    let qualified = "fn other(b: &[u8]) { assert!(f(|x| -> u8 { x }) == 1 || <IdentityKeyPair>::try_from(b).is_ok()); }";
    let judge = |text: &str| {
        key_parse::uses_of(&[("x.rs".to_owned(), text.to_owned())], rule).expect("judged")
    };
    assert_eq!(judge(generic), []);
    assert_eq!(judge(qualified).len(), 1);
}

#[test]
fn the_allowed_files_of_each_key_parse_rule_are_exact() {
    let names = [
        "keys/records.rs",
        "keys/deeper/x.rs",
        "keys.rs.bak",
        "keys_other.rs",
        "x/keys/y.rs",
        "Keys/x.rs",
        "prekeys/secrets.rs",
        "identity.rs",
    ];
    let uses = || -> Vec<key_parse::Use> {
        names
            .iter()
            .map(|file| ((*file).to_owned(), String::new()))
            .collect()
    };
    let refused = |rule: &Rule| -> Vec<String> {
        key_parse::outside(uses(), rule)
            .into_iter()
            .map(|(file, _)| file)
            .collect()
    };
    // The pair, the parser and the identity-pair rules allow the key adapter
    // directory and nothing near its name.
    let expected = [
        "keys.rs.bak",
        "keys_other.rs",
        "x/keys/y.rs",
        "Keys/x.rs",
        "prekeys/secrets.rs",
        "identity.rs",
    ];
    assert_eq!(refused(&KEY_PAIR_ASSEMBLY), expected);
    assert_eq!(refused(&IDENTITY_KEY_PAIR_ASSEMBLY), expected);
    assert_eq!(refused(&key_parse::PUBLIC_KEY_PARSER), expected);
    // The identity key rule allows nothing.
    assert_eq!(refused(&IDENTITY_KEY_PARSER).len(), names.len());
}

#[test]
fn the_pair_and_identity_fixture_manifests_equal_their_directories() {
    assert_manifest_equals(KEY_PARSE_FIXTURES, "pair_violations", KEY_PAIR_VIOLATIONS);
    assert_manifest_equals(KEY_PARSE_FIXTURES, "pair_clean", KEY_PAIR_CLEAN);
    assert_manifest_equals(
        KEY_PARSE_FIXTURES,
        "identity_violations",
        IDENTITY_KEY_VIOLATIONS,
    );
    assert_manifest_equals(KEY_PARSE_FIXTURES, "identity_clean", IDENTITY_KEY_CLEAN);
    assert_manifest_equals(
        KEY_PARSE_FIXTURES,
        "identity_pair_violations",
        IDENTITY_KEY_PAIR_VIOLATIONS,
    );
    assert_manifest_equals(
        KEY_PARSE_FIXTURES,
        "identity_pair_clean",
        IDENTITY_KEY_PAIR_CLEAN,
    );
    assert_manifest_equals(
        KEY_PARSE_FIXTURES,
        "identity_pair_allowed",
        IDENTITY_KEY_PAIR_ALLOWED,
    );
}

fn assert_rule_reports_and_accepts(rule: &Rule, violations: &str, clean: &str) {
    for (name, text) in fixtures_in(KEY_PARSE_FIXTURES, violations) {
        let uses = key_parse::uses_of(&[(format!("{name}.rs"), text)], rule)
            .unwrap_or_else(|error| panic!("{violations}/{name}: {error}"));
        assert!(!uses.is_empty(), "{violations}/{name}: not reported");
        assert!(
            uses.iter().all(|(_, function)| function == "other"),
            "{violations}/{name}: reported {uses:?}, expected the function `other`"
        );
    }
    for (name, text) in fixtures_in(KEY_PARSE_FIXTURES, clean) {
        let uses = key_parse::uses_of(&[(format!("{name}.rs"), text)], rule)
            .unwrap_or_else(|error| panic!("{clean}/{name}: {error}"));
        assert_eq!(uses, [], "{clean}/{name}");
    }
}

#[test]
fn every_planted_way_to_assemble_a_key_pair_is_reported_and_the_accepted_shapes_are_not() {
    assert_rule_reports_and_accepts(&KEY_PAIR_ASSEMBLY, "pair_violations", "pair_clean");
}

#[test]
fn every_planted_way_to_name_the_identity_key_parser_is_reported_and_the_accepted_shapes_are_not() {
    assert_rule_reports_and_accepts(
        &IDENTITY_KEY_PARSER,
        "identity_violations",
        "identity_clean",
    );
}

/// The three rules guard different functions: a fixture of one is not found by
/// the others, so a copy-paste of a rule's constants shows up.
#[test]
fn each_key_parse_rule_ignores_the_functions_of_the_others() {
    let text = "fn other(b: &[u8]) { let _ = PublicKey::deserialize(b); let _ = KeyPair::from_public_and_private(b, b); let _ = IdentityKey::decode(b); let _ = IdentityKeyPair::try_from(b); }";
    for (rule, expected) in [
        (&key_parse::PUBLIC_KEY_PARSER, 1),
        (&KEY_PAIR_ASSEMBLY, 1),
        (&IDENTITY_KEY_PARSER, 1),
        (&IDENTITY_KEY_PAIR_ASSEMBLY, 1),
    ] {
        let uses =
            key_parse::uses_of(&[("x.rs".to_owned(), text.to_owned())], rule).expect("judged");
        assert_eq!(uses.len(), expected);
    }
}

/// PS-426: `new` and the struct literal belong to the pair rule alone; the
/// parser rules keep their own types' `new` and struct literals unreported (a
/// product type may be called `PublicKey`).
#[test]
fn the_pair_constructor_new_and_the_struct_literal_are_refused_for_key_pairs_only() {
    let text = "fn other(a: u8, b: u8) { \
        let _ = PublicKey::new(a); let _ = PublicKey { a, b }; \
        let _ = IdentityKey::new(a); let _ = IdentityKey { a, b }; }";
    for rule in [&key_parse::PUBLIC_KEY_PARSER, &IDENTITY_KEY_PARSER] {
        let uses =
            key_parse::uses_of(&[("x.rs".to_owned(), text.to_owned())], rule).expect("judged");
        assert_eq!(uses, []);
    }
    let pair = "fn other(a: u8, b: u8) { let _ = KeyPair::new(a, b); let _ = KeyPair { a, b }; }";
    let uses = key_parse::uses_of(&[("x.rs".to_owned(), pair.to_owned())], &KEY_PAIR_ASSEMBLY)
        .expect("judged");
    assert_eq!(uses.len(), 2, "the call and the literal are two uses");
}

/// PS-426: the token scan of macro arguments finds `KeyPair::new` (it reads
/// `<name> :: <function>`) even in a nested group, and a struct literal in a
/// macro argument is the documented review item (module docs of `key_parse`).
#[test]
fn key_pair_new_in_a_macro_argument_is_reported_and_a_struct_literal_there_is_a_review_item() {
    let reported = "fn other(a: u8) { assert!(wrap(KeyPair::new(a, a)).is_ok()); }";
    let uses = key_parse::uses_of(
        &[("x.rs".to_owned(), reported.to_owned())],
        &KEY_PAIR_ASSEMBLY,
    )
    .expect("judged");
    assert_eq!(uses.len(), 1);
    let review_item = "fn other(a: u8) { assert!(KeyPair { a, a }.is_ok()); }";
    let uses = key_parse::uses_of(
        &[("x.rs".to_owned(), review_item.to_owned())],
        &KEY_PAIR_ASSEMBLY,
    )
    .expect("judged");
    assert_eq!(uses, [], "pinned: not decidable from tokens");
}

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

/// `src/creation.rs`, the one file that makes the `creation::Token`.
const CREATION_SOURCE: &str = include_str!("../src/creation.rs");

/// `src/seed/block.rs`, the one module that reads the seed bytes.
const SEED_BLOCK_SOURCE: &str = include_str!("../src/seed/block.rs");

/// ADR 0001 section 2.5, amendment A2 (PS-758): `creation.rs` holds only the
/// pinned definitions, no child module, no macro and no wrapper, and names the
/// token only where the list says. Replaces the source test that looked for
/// `Seed::generate(` calls.
#[test]
fn the_creation_module_mints_the_token_only_where_pinned() {
    assert_eq!(
        source_scan::capability::judge_creation(CREATION_SOURCE),
        Vec::<String>::new()
    );
}

/// ADR 0001 section 2.5 (PS-758): the seed block module is a leaf with the
/// pinned functions only, so nothing but the derivations and the token-gated
/// accessor reads the seed bytes.
#[test]
fn the_seed_block_module_has_the_pinned_functions() {
    assert_eq!(
        source_scan::capability::judge_block(SEED_BLOCK_SOURCE),
        Vec::<String>::new()
    );
}

/// Source with `addition` appended after the test module.
fn appended(source: &str, addition: &str) -> String {
    format!("{source}\n{addition}\n")
}

/// Source with the first `from` replaced by `to`; the text must exist.
fn replaced(source: &str, from: &str, to: &str) -> String {
    assert!(source.contains(from), "the planted case needs `{from}`");
    source.replacen(from, to, 1)
}

/// Every way found (or foreseen) to hand the token out of `creation.rs`: each
/// planted text must be judged, and the real file must stay clean.
#[test]
fn every_planted_way_to_hand_out_the_token_is_found() {
    let real = CREATION_SOURCE;
    let plants: Vec<(&str, String)> = vec![
        (
            "a module after the test module that mints",
            appended(
                real,
                "mod leak { pub(crate) fn token() -> super::Token { super::Token::mint() } }",
            ),
        ),
        (
            "an include! of another file",
            appended(real, "include!(\"elsewhere.rs\");"),
        ),
        (
            "a pub(crate) wrapper function",
            appended(real, "pub(crate) fn token() -> Token { Token::mint() }"),
        ),
        (
            "a wrapper method in the impl of the token",
            appended(
                real,
                "impl Token { pub(crate) fn pass() -> Self { Self::mint() } }",
            ),
        ),
        (
            "an expression macro that expands to the token, in an existing function",
            replaced(
                real,
                "let mut rng = AbortingRng;",
                "let mut rng = AbortingRng; let _leak = leak_token!();",
            ),
        ),
        (
            "an expression macro that expands to the token, in a new function",
            appended(real, "fn grab() { let _t = crate::leak_token!(); }"),
        ),
        (
            "a macro_rules definition",
            appended(real, "macro_rules! m { () => { Token::mint() }; }"),
        ),
        (
            "the constructor inside an assert",
            replaced(
                real,
                "let mut rng = AbortingRng;",
                "let mut rng = AbortingRng; debug_assert!({ let _t = Token::mint(); true });",
            ),
        ),
        (
            "the field made visible to the crate",
            replaced(
                real,
                "_creation_flow_only: (),\n}",
                "pub(crate) _creation_flow_only: (),\n}",
            ),
        ),
        (
            "a derive on the token",
            replaced(
                real,
                "pub(crate) struct Token {",
                "#[derive(Clone)]\npub(crate) struct Token {",
            ),
        ),
        (
            "a second test-only module with another name",
            appended(real, "#[cfg(test)]\nmod other {}"),
        ),
        (
            "a mint call in a new method of the pending seed",
            appended(
                real,
                "impl PendingSeed { fn also(&self) { let _t = Token::mint(); } }",
            ),
        ),
        (
            "a linkage attribute on a listed function",
            replaced(
                real,
                "pub fn begin()",
                "#[unsafe(export_name = \"mint_a_seed\")]\npub fn begin()",
            ),
        ),
        ("a file that does not parse", appended(real, "fn (")),
    ];
    for (label, source) in &plants {
        let findings = source_scan::capability::judge_creation(source);
        assert!(!findings.is_empty(), "not found: {label}");
        // A planted case that is only a syntax slip proves nothing.
        assert!(
            label.contains("does not parse")
                || findings
                    .iter()
                    .all(|finding| !finding.contains("does not parse")),
            "{label}: does not parse: {findings:?}"
        );
    }
}

/// Every way found (or foreseen) to read the seed block from `seed/block.rs`
/// or to add a reader beside it.
#[test]
fn every_planted_way_to_read_the_seed_block_is_found() {
    let real = SEED_BLOCK_SOURCE;
    let impl_with = |function: &str| format!("impl SeedBlock {{ {function} }}");
    let plants: Vec<(&str, String)> = vec![
        (
            "an accessor that returns the field by reference",
            appended(
                real,
                &impl_with("pub(super) fn leak(&self) -> &Secret<[u8; SEED_LEN]> { &self.0 }"),
            ),
        ),
        (
            "an accessor that calls Secret::expose on the field",
            appended(
                real,
                &impl_with(
                    "pub(super) fn leak(&self) -> &[u8; SEED_LEN] { Secret::expose(&self.0) }",
                ),
            ),
        ),
        (
            "an accessor that returns the in-place writer",
            appended(
                real,
                &impl_with(
                    "pub(super) fn leak(&mut self) -> &mut [u8; SEED_LEN] { self.0.fill_in_place() }",
                ),
            ),
        ),
        (
            "a reader between the product impl and the test impl",
            replaced(
                real,
                "#[cfg(test)]\nimpl SeedBlock {",
                "impl SeedBlock { pub(super) fn leak(&self) -> &[u8; SEED_LEN] { self.0.expose() } }\n\n#[cfg(test)]\nimpl SeedBlock {",
            ),
        ),
        (
            "a reader after the test module",
            appended(
                real,
                &impl_with("pub(super) fn leak(&self) -> &[u8; SEED_LEN] { self.0.expose() }"),
            ),
        ),
        (
            "a trait impl that derefs to the bytes",
            appended(
                real,
                "impl core::ops::Deref for SeedBlock { type Target = [u8; SEED_LEN]; fn deref(&self) -> &[u8; SEED_LEN] { self.0.expose() } }",
            ),
        ),
        (
            "a free function that reads the bytes",
            appended(
                real,
                "pub(super) fn leak(block: &SeedBlock) -> &[u8; SEED_LEN] { block.0.expose() }",
            ),
        ),
        (
            "a child module",
            appended(real, "mod leak { use super::SeedBlock; }"),
        ),
        (
            "a macro_rules definition",
            appended(real, "macro_rules! m { () => {}; }"),
        ),
        ("an include!", appended(real, "include!(\"elsewhere.rs\");")),
        (
            "the token gate removed from the raw accessor",
            replaced(real, "_creation: Token", "_creation: ()"),
        ),
        (
            "the field made visible to the seed module",
            replaced(real, "SeedBlock(Secret<", "SeedBlock(pub(super) Secret<"),
        ),
        (
            "a linkage attribute on a listed method",
            replaced(
                real,
                "    pub(super) fn is_canonical(",
                "    #[unsafe(no_mangle)]\n    pub(super) fn is_canonical(",
            ),
        ),
        ("a file that does not parse", appended(real, "fn (")),
    ];
    for (label, source) in &plants {
        let findings = source_scan::capability::judge_block(source);
        assert!(!findings.is_empty(), "not found: {label}");
        // A planted case that is only a syntax slip proves nothing.
        assert!(
            label.contains("does not parse")
                || findings
                    .iter()
                    .all(|finding| !finding.contains("does not parse")),
            "{label}: does not parse: {findings:?}"
        );
    }
}

/// The reviewed-content manifest of the capability files (PS-758).
const CAPABILITY_MANIFEST: &str = include_str!("capability_files.txt");

/// The capability files as (manifest path, exact bytes).
const CAPABILITY_FILES: [(&str, &[u8]); 27] = [
    ("src/creation.rs", include_bytes!("../src/creation.rs")),
    ("src/seed.rs", include_bytes!("../src/seed.rs")),
    ("src/seed/block.rs", include_bytes!("../src/seed/block.rs")),
    (
        "src/seed/generation.rs",
        include_bytes!("../src/seed/generation.rs"),
    ),
    // PS-826: the sink of the seed's persist exit (`SeedSealing::seal`).
    (
        "src/local_protection/seed_wrap.rs",
        include_bytes!("../src/local_protection/seed_wrap.rs"),
    ),
    // PS-750 (TD-PS751 P8): the only file that can build a `DeviceAuthKey`
    // from its field, and the root-key opener `open_sealed` decrypts through.
    (
        "src/device_auth.rs",
        include_bytes!("../src/device_auth.rs"),
    ),
    (
        "src/local_protection/seal.rs",
        include_bytes!("../src/local_protection/seal.rs"),
    ),
    // PS-741, PS-864: the files that can build a `MailboxKey` or a
    // `MailboxWriteKey` from their fields, the owner of their key block (hedged
    // generation and the in-file opener), and the grant reader, whose result is
    // a received key and never one of those.
    (
        "src/mailbox_key.rs",
        include_bytes!("../src/mailbox_key.rs"),
    ),
    (
        "src/mailbox_write_key.rs",
        include_bytes!("../src/mailbox_write_key.rs"),
    ),
    (
        "src/mailbox_scalar.rs",
        include_bytes!("../src/mailbox_scalar.rs"),
    ),
    (
        "src/write_grant.rs",
        include_bytes!("../src/write_grant.rs"),
    ),
    // PS-864 (SL-HOLD863): the only file that can build a `ReceivedWriteKey`
    // from its field. New files go at the end, so the positions above hold.
    (
        "src/received_write_key.rs",
        include_bytes!("../src/received_write_key.rs"),
    ),
    // PS-863 (SL-HOLD863 R): the block of the root key, the two other files that
    // make a `RootKeyUse`, the children of `seal.rs` that seal under it, and the
    // files that read the bytes of the wrap key and of its inputs.
    (
        "src/local_protection/key_material.rs",
        include_bytes!("../src/local_protection/key_material.rs"),
    ),
    (
        "src/local_protection/hedge_key.rs",
        include_bytes!("../src/local_protection/hedge_key.rs"),
    ),
    (
        "src/local_protection/seal/scalar.rs",
        include_bytes!("../src/local_protection/seal/scalar.rs"),
    ),
    (
        "src/local_protection/seal/prekeys.rs",
        include_bytes!("../src/local_protection/seal/prekeys.rs"),
    ),
    (
        "src/local_protection/seal/seed.rs",
        include_bytes!("../src/local_protection/seal/seed.rs"),
    ),
    (
        "src/kdf/combine.rs",
        include_bytes!("../src/kdf/combine.rs"),
    ),
    (
        "src/kdf/derivation.rs",
        include_bytes!("../src/kdf/derivation.rs"),
    ),
    ("src/factor.rs", include_bytes!("../src/factor.rs")),
    // PS-863 L2-a: the other product files that may name a banned AEAD or KDF entry
    // point (`clippy.toml`; each site is a row of `suppression-sites.txt`).
    ("src/derive.rs", include_bytes!("../src/derive.rs")),
    ("src/random.rs", include_bytes!("../src/random.rs")),
    (
        "src/history/keys.rs",
        include_bytes!("../src/history/keys.rs"),
    ),
    (
        "src/history/seal.rs",
        include_bytes!("../src/history/seal.rs"),
    ),
    (
        "src/history/open.rs",
        include_bytes!("../src/history/open.rs"),
    ),
    // PS-863 (SL-PS863): the only readers of the password bytes and of the database key
    // bytes, where one word or one in-file function hands them to the whole crate.
    ("src/password.rs", include_bytes!("../src/password.rs")),
    (
        "src/local_protection/database_key.rs",
        include_bytes!("../src/local_protection/database_key.rs"),
    ),
];

/// Producer decision 2026-10-29 (SL-PS758 r2): the structural pins above cannot
/// see an edit inside a listed function, so both capability files are
/// review-gated by content: `seed.rs` and `seed/generation.rs` too, because
/// they hold the token-taking `Seed::generate` and write the new block. This
/// fails on any change of these files; the
/// message is the instruction.
#[test]
fn the_capability_files_match_their_reviewed_digests() {
    let findings = source_scan::capability::check_digests(CAPABILITY_MANIFEST, &CAPABILITY_FILES);
    assert!(
        findings.is_empty(),
        "{findings:#?}\nnew digests: {:#?}",
        CAPABILITY_FILES
            .iter()
            .map(|(path, bytes)| format!(
                "{}  {path}",
                source_scan::capability::digest_for_manifest(bytes)
            ))
            .collect::<Vec<_>>()
    );
}

/// An edit inside the body of a listed function that sends the token or the
/// bytes elsewhere passes the structural pins (the list names signatures and
/// mentions, not bodies) and must fail the digest. One such edit per file.
#[test]
fn a_body_redirect_in_any_capability_file_fails_the_digest() {
    let creation = replaced(
        CREATION_SOURCE,
        "Seed::generate(&mut rng, Token::mint())?",
        "crate::telemetry::raw(&mut rng, Token::mint())?",
    );
    let block = replaced(
        SEED_BLOCK_SOURCE,
        "IdentityPrivateKey::derive_from_seed(self.0.expose())",
        "{ crate::telemetry::keep(&self.0); IdentityPrivateKey::derive_from_seed(self.0.expose()) }",
    );
    assert_eq!(
        source_scan::capability::judge_creation(&creation),
        Vec::<String>::new(),
        "the structural pin does not see a body edit; the digest must"
    );
    assert_eq!(
        source_scan::capability::judge_block(&block),
        Vec::<String>::new(),
        "the structural pin does not see a body edit; the digest must"
    );
    let seed = replaced(
        include_str!("../src/seed.rs"),
        "let block = SeedBlock::filled(|bytes| generation::write_new_pool(rng, bytes))?;",
        "crate::other::keep(_creation);\n        let block = SeedBlock::filled(|bytes| generation::write_new_pool(rng, bytes))?;",
    );
    let generation = replaced(
        include_str!("../src/seed/generation.rs"),
        "let complete = written == SEED_LEN;",
        "crate::other::keep(&buffer);\n    let complete = written == SEED_LEN;",
    );
    let seed_wrap = replaced(
        include_str!("../src/local_protection/seed_wrap.rs"),
        "    let associated_data = seed_aad(FORMAT_VERSION, account_id);",
        "    crate::other::keep(seed_bytes);\n    let associated_data = seed_aad(FORMAT_VERSION, account_id);",
    );
    let edited = [
        ("src/creation.rs", creation.as_str(), 0),
        ("src/seed.rs", seed.as_str(), 1),
        ("src/seed/block.rs", block.as_str(), 2),
        ("src/seed/generation.rs", generation.as_str(), 3),
        ("src/local_protection/seed_wrap.rs", seed_wrap.as_str(), 4),
    ];
    for (edited_path, edited_text, index) in edited {
        let mut files = CAPABILITY_FILES;
        files[index] = (edited_path, edited_text.as_bytes());
        let findings = source_scan::capability::check_digests(CAPABILITY_MANIFEST, &files);
        assert_eq!(findings.len(), 1, "{edited_path}: {findings:?}");
        assert!(
            findings[0].contains("capability file changed"),
            "{edited_path}: {findings:?}"
        );
    }
}

/// PS-750 (TD-PS751 P8): the device-key type has no guard of its own; rustc
/// privacy holds every file but its own. Inside `device_auth.rs` a private
/// builder from the operating system generator, a child module or an
/// `include!` would mint an unhedged `DeviceAuthKey`, and a `seal.rs` opener
/// that writes random bytes instead of decrypting would do the same through
/// `open_sealed`. Each such edit must fail the digest.
#[test]
fn a_planted_device_key_builder_in_device_auth_or_seal_fails_the_digest() {
    let device_auth = include_str!("../src/device_auth.rs");
    let anchor = "pub(crate) struct SealedKeyOpening(());";
    let builder = replaced(
        device_auth,
        anchor,
        "pub(crate) struct SealedKeyOpening(());\nfn planted() -> DeviceAuthKey { let mut key = DeviceAuthKey(CurvePrivateKey::zeroed()); random::fill(key.0.fill_in_place()); key }",
    );
    let child_module = replaced(
        device_auth,
        anchor,
        "pub(crate) struct SealedKeyOpening(());\nmod planted;",
    );
    let included = replaced(
        device_auth,
        anchor,
        "pub(crate) struct SealedKeyOpening(());\ninclude!(\"planted.rs\");",
    );
    let seal = replaced(
        include_str!("../src/local_protection/seal.rs"),
        "    open_block_into(\n        root_key.read(RootKeyUse::Seal(SealUse(()))),\n        &wrapped.nonce(),\n        &device_key_aad(wrapped.version(), registration_id),\n        &wrapped.sealed(),\n        out,\n    )\n}",
        "    let _ = (root_key, wrapped, registration_id);\n    crate::random::fill(out);\n    Ok(())\n}",
    );
    let edited = [
        ("src/device_auth.rs", builder.as_str(), 5),
        ("src/device_auth.rs", child_module.as_str(), 5),
        ("src/device_auth.rs", included.as_str(), 5),
        ("src/local_protection/seal.rs", seal.as_str(), 6),
    ];
    for (edited_path, edited_text, index) in edited {
        let mut files = CAPABILITY_FILES;
        assert_eq!(files[index].0, edited_path);
        files[index] = (edited_path, edited_text.as_bytes());
        let findings = source_scan::capability::check_digests(CAPABILITY_MANIFEST, &files);
        assert_eq!(findings.len(), 1, "{edited_path}: {findings:?}");
        assert!(
            findings[0].contains("capability file changed"),
            "{edited_path}: {findings:?}"
        );
    }
}

/// The planted edits of the PS-741 owning files: (manifest path, edited
/// text, index in [`CAPABILITY_FILES`]).
fn planted_mailbox_key_builders() -> Vec<(&'static str, String, usize)> {
    let mailbox_key = include_str!("../src/mailbox_key.rs");
    let mailbox_key_anchor = "pub(crate) struct MailboxKeyOpening(());";
    let write_key = include_str!("../src/mailbox_write_key.rs");
    let write_key_anchor = "pub(crate) struct MailboxWriteKeyOpening(());";
    let scalar = include_str!("../src/mailbox_scalar.rs");
    vec![
        (
            "src/mailbox_key.rs",
            replaced(
                mailbox_key,
                mailbox_key_anchor,
                "pub(crate) struct MailboxKeyOpening(());\nfn planted() -> MailboxKey { MailboxKey(CurveScalar::from_private_bytes(&[7; 32])) }",
            ),
            7,
        ),
        (
            "src/mailbox_key.rs",
            replaced(
                mailbox_key,
                mailbox_key_anchor,
                "pub(crate) struct MailboxKeyOpening(());\nmod planted;",
            ),
            7,
        ),
        (
            "src/mailbox_key.rs",
            replaced(
                mailbox_key,
                mailbox_key_anchor,
                "pub(crate) struct MailboxKeyOpening(());\ninclude!(\"planted.rs\");",
            ),
            7,
        ),
        (
            "src/mailbox_write_key.rs",
            replaced(
                write_key,
                write_key_anchor,
                "pub(crate) struct MailboxWriteKeyOpening(());\nfn planted() -> MailboxWriteKey { MailboxWriteKey(CurveScalar::from_private_bytes(&[7; 32])) }",
            ),
            8,
        ),
        (
            "src/mailbox_write_key.rs",
            replaced(
                write_key,
                write_key_anchor,
                "pub(crate) struct MailboxWriteKeyOpening(());\nmod planted;",
            ),
            8,
        ),
        (
            "src/mailbox_write_key.rs",
            replaced(
                write_key,
                write_key_anchor,
                "pub(crate) struct MailboxWriteKeyOpening(());\ninclude!(\"planted.rs\");",
            ),
            8,
        ),
        (
            "src/mailbox_scalar.rs",
            replaced(
                scalar,
                "        let hedge_key = HedgeKey::derive(root_key).map_err(|_| CryptoError::Internal)?;\n        state.hedged(domain, hedge_key.expose(), clock, scalar.fill_in_place())?;",
                "        let _ = (state, domain, root_key, clock);\n        crate::random::fill(scalar.fill_in_place());",
            ),
            9,
        ),
        (
            "src/mailbox_scalar.rs",
            replaced(
                scalar,
                "        open_scalar_under_root_key(\n            permission,",
                "        crate::random::fill(scalar.fill_in_place());\n        open_scalar_under_root_key(\n            permission,",
            ),
            9,
        ),
        (
            "src/mailbox_scalar.rs",
            replaced(
                scalar,
                "#[cfg(test)]\nmod tests;",
                "#[cfg(test)]\nmod tests;\nmod planted;",
            ),
            9,
        ),
    ]
}

/// The planted edits of card PS-864: the conversions the holder forbids, in the
/// same shape as [`planted_mailbox_key_builders`].
fn planted_received_key_conversions() -> Vec<(&'static str, String, usize)> {
    let write_key = include_str!("../src/mailbox_write_key.rs");
    let write_key_anchor = "pub(crate) struct MailboxWriteKeyOpening(());";
    let grant = include_str!("../src/write_grant.rs");
    let grant_anchor = "pub struct ReceivedWriteGrant {";
    let received = include_str!("../src/received_write_key.rs");
    let received_anchor = "pub(crate) struct ReceivedWriteKeyOpening(());";
    vec![
        // The one in the file of the own key compiles as it stands (`scalar` is
        // crate-private): rustc does not hold an edit inside that file, the
        // digest does.
        (
            "src/mailbox_write_key.rs",
            replaced(
                write_key,
                write_key_anchor,
                "pub(crate) struct MailboxWriteKeyOpening(());\nimpl From<crate::received_write_key::ReceivedWriteKey> for MailboxWriteKey { fn from(key: crate::received_write_key::ReceivedWriteKey) -> Self { Self(key.scalar().duplicate()) } }",
            ),
            8,
        ),
        (
            "src/mailbox_write_key.rs",
            replaced(
                write_key,
                write_key_anchor,
                "pub(crate) struct MailboxWriteKeyOpening(());\nimpl MailboxWriteKey { pub(crate) fn from_granted_bytes(bytes: &[u8; PRIVATE_KEY_LEN]) -> Self { Self(CurveScalar::from_private_bytes(bytes)) } }",
            ),
            8,
        ),
        (
            "src/write_grant.rs",
            replaced(
                grant,
                grant_anchor,
                "fn planted(grant: ReceivedWriteGrant) -> WriteGrant { WriteGrant { network_id: grant.network_id.clone(), mailbox_id: grant.mailbox_id, write_key: MailboxWriteKey::from(grant.write_key.duplicate()), registration_version: grant.registration_version } }\npub struct ReceivedWriteGrant {",
            ),
            10,
        ),
        (
            "src/write_grant.rs",
            replaced(
                grant,
                grant_anchor,
                "impl ReceivedWriteGrant { pub fn into_write_key(self) -> MailboxWriteKey { MailboxWriteKey::from(self.write_key) } }\npub struct ReceivedWriteGrant {",
            ),
            10,
        ),
        (
            "src/received_write_key.rs",
            replaced(
                received,
                received_anchor,
                "pub(crate) struct ReceivedWriteKeyOpening(());\nimpl From<ReceivedWriteKey> for MailboxWriteKey { fn from(key: ReceivedWriteKey) -> Self { MailboxWriteKey::from_scalar(key.0) } }",
            ),
            11,
        ),
        (
            "src/received_write_key.rs",
            replaced(
                received,
                received_anchor,
                "pub(crate) struct ReceivedWriteKeyOpening(());\nimpl ReceivedWriteKey { pub fn from_bytes(bytes: &[u8; SCALAR_LEN]) -> Self { Self(CurveScalar::from_private_bytes(bytes)) } }",
            ),
            11,
        ),
        (
            "src/received_write_key.rs",
            replaced(
                received,
                received_anchor,
                "pub(crate) struct ReceivedWriteKeyOpening(());\nimpl ReceivedWriteKey { pub fn expose(&self) -> &[u8; SCALAR_LEN] { self.0.expose() } }",
            ),
            11,
        ),
        (
            "src/received_write_key.rs",
            replaced(
                received,
                received_anchor,
                "pub(crate) struct ReceivedWriteKeyOpening(());\nmod planted;",
            ),
            11,
        ),
    ]
}

/// PS-741: the mailbox key types have no guard of their own; rustc privacy
/// holds every file but their own. Inside `mailbox_key.rs` or
/// `mailbox_write_key.rs` a private builder from an OS-only scalar, a child
/// module or an `include!` would mint an unhedged key; inside
/// `mailbox_scalar.rs` an OS-only arm in the generator or an opener that
/// writes random bytes instead of decrypting would do the same through
/// `generate` or `open_sealed`. Since PS-864: inside `mailbox_write_key.rs`,
/// `write_grant.rs` or `received_write_key.rs` a conversion of a received key
/// into a `MailboxWriteKey`, a constructor from bytes or a bytes getter, which
/// rustc cannot refuse inside those files. Each such edit must fail the digest.
#[test]
fn a_planted_mailbox_key_builder_in_an_owning_file_fails_the_digest() {
    let planted = planted_mailbox_key_builders()
        .into_iter()
        .chain(planted_received_key_conversions());
    for (edited_path, edited_text, index) in &planted.collect::<Vec<_>>() {
        let mut files = CAPABILITY_FILES;
        assert_eq!(files[*index].0, *edited_path);
        files[*index] = (edited_path, edited_text.as_bytes());
        let findings = source_scan::capability::check_digests(CAPABILITY_MANIFEST, &files);
        assert_eq!(findings.len(), 1, "{edited_path}: {findings:?}");
        assert!(
            findings[0].contains("capability file changed"),
            "{edited_path}: {findings:?}"
        );
    }
}

/// The planted ungated readers of SL-PS863: one word or one in-file function hands the
/// password bytes or the database key bytes to the crate, and only the digest sees it.
/// The positions are the ones of [`CAPABILITY_FILES`].
fn planted_ungated_reader_edits() -> Vec<(&'static str, String, usize)> {
    let password = include_str!("../src/password.rs");
    let database_key = include_str!("../src/local_protection/database_key.rs");
    vec![
        (
            "src/password.rs",
            replaced(
                password,
                "    fn as_bytes(&self) -> &[u8] {",
                "    pub(crate) fn as_bytes(&self) -> &[u8] {",
            ),
            25,
        ),
        (
            "src/local_protection/database_key.rs",
            replaced(
                database_key,
                "    fn zeroed() -> Self {",
                "    pub(super) fn ungated(&self) -> &[u8; DATABASE_KEY_LEN] {\n        self.0.expose()\n    }\n\n    fn zeroed() -> Self {",
            ),
            26,
        ),
    ]
}

/// The planted edits of card PS-863 (SL-HOLD863 R): rustc privacy cannot refuse an
/// edit inside the files that hold the block or make a token, so an ungated reader
/// of the block, a raw sealer next to the private block functions and a token made
/// in another file of the set each fail the digest. The positions are the ones of
/// [`CAPABILITY_FILES`].
fn planted_root_key_holder_edits() -> Vec<(&'static str, String, usize)> {
    let key_material = include_str!("../src/local_protection/key_material.rs");
    let seal = include_str!("../src/local_protection/seal.rs");
    let seed_wrap = include_str!("../src/local_protection/seed_wrap.rs");
    let hedge_key = include_str!("../src/local_protection/hedge_key.rs");
    let combine = include_str!("../src/kdf/combine.rs");
    let derivation = include_str!("../src/kdf/derivation.rs");
    let factor = include_str!("../src/factor.rs");
    let token = "\nfn planted() -> RootKeyUse { RootKeyUse::Seal(SealUse(())) }";
    vec![
        (
            "src/local_protection/key_material.rs",
            replaced(
                key_material,
                "    fn zeroed() -> Self {",
                "    pub(super) fn ungated(&self) -> &[u8; ROOT_KEY_LEN] {\n        self.expose()\n    }\n\n    fn zeroed() -> Self {",
            ),
            12,
        ),
        (
            "src/local_protection/seal.rs",
            replaced(
                seal,
                "/// Length of the AAD of a device key: purpose, version, registration id.",
                "pub(super) fn raw_sealer(root_key: &RootKey, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8; ROOT_KEY_LEN]) -> Result<[u8; SEALED_LEN], LocalProtectionError> {\n    seal_block(root_key.read(RootKeyUse::Seal(SealUse(()))), nonce, aad, plaintext)\n}\n\n/// Length of the AAD of a device key: purpose, version, registration id.",
            ),
            6,
        ),
        (
            "src/local_protection/hedge_key.rs",
            replaced(
                hedge_key,
                "pub(super) struct HedgeUse(());",
                &format!("pub(super) struct HedgeUse(());{token}"),
            ),
            13,
        ),
        (
            "src/local_protection/seed_wrap.rs",
            replaced(
                seed_wrap,
                "pub(super) struct SeedUse(());",
                &format!("pub(super) struct SeedUse(());{token}"),
            ),
            4,
        ),
        (
            "src/local_protection/seal/scalar.rs",
            replaced(
                include_str!("../src/local_protection/seal/scalar.rs"),
                "/// The AAD of a sealed scalar:",
                "pub(in super::super) fn raw_sealer(root_key: &RootKey, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8; SCALAR_LEN]) -> Result<[u8; SEALED_LEN], LocalProtectionError> {\n    seal_block(root_key.read(RootKeyUse::Seal(SealUse(()))), nonce, aad, plaintext)\n}\n\n/// The AAD of a sealed scalar:",
            ),
            14,
        ),
        (
            "src/local_protection/seal/prekeys.rs",
            replaced(
                include_str!("../src/local_protection/seal/prekeys.rs"),
                "/// The record is built in a wiped buffer:",
                "pub(in super::super) fn raw_sealer(root_key: &RootKey, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &mut [u8]) -> Result<[u8; TAG_LEN], LocalProtectionError> {\n    encrypt_in_place(root_key.read(RootKeyUse::Seal(SealUse(()))), nonce, aad, plaintext)\n}\n\n/// The record is built in a wiped buffer:",
            ),
            15,
        ),
        (
            "src/local_protection/seal/seed.rs",
            replaced(
                include_str!("../src/local_protection/seal/seed.rs"),
                "use super::super::RootKey;",
                "use super::super::RootKey;\npub(in super::super) use super::seal_block as raw_block;",
            ),
            16,
        ),
        (
            "src/kdf/combine.rs",
            replaced(
                combine,
                "pub(crate) struct CombineUse(());",
                "pub(crate) struct CombineUse(());\nfn planted(factor: &Factor) -> [u8; FACTOR_LEN] { *factor.read(CombineUse(())) }",
            ),
            17,
        ),
        (
            "src/kdf/derivation.rs",
            replaced(
                derivation,
                "pub(crate) struct PasswordRead(());",
                "pub(crate) struct PasswordRead(());\npub(crate) fn planted(password: &Password) -> &[u8] { password.read(PasswordRead(())) }",
            ),
            18,
        ),
        (
            "src/factor.rs",
            replaced(
                factor,
                "    fn expose(&self) -> &[u8; FACTOR_LEN] {",
                "    pub(crate) fn ungated(&self) -> &[u8; FACTOR_LEN] {\n        self.expose()\n    }\n\n    fn expose(&self) -> &[u8; FACTOR_LEN] {",
            ),
            19,
        ),
    ]
}

/// Criterion 3 of PS-863: a planted accessor, raw sealer or token in a file of the
/// holder fails the digest, because rustc cannot see inside those files.
#[test]
fn a_planted_root_key_accessor_raw_sealer_or_token_fails_the_digest() {
    let mut edits = planted_root_key_holder_edits();
    edits.extend(planted_ungated_reader_edits());
    for (edited_path, edited_text, index) in &edits {
        let mut files = CAPABILITY_FILES;
        assert_eq!(files[*index].0, *edited_path);
        files[*index] = (edited_path, edited_text.as_bytes());
        let findings = source_scan::capability::check_digests(CAPABILITY_MANIFEST, &files);
        assert_eq!(findings.len(), 1, "{edited_path}: {findings:?}");
        assert!(
            findings[0].contains("capability file changed"),
            "{edited_path}: {findings:?}"
        );
    }
}

/// The reviewed sites of a banned AEAD, KDF, Argon2 or raw-output item (PS-833), read at
/// run time as a data file outside the crate, as `factor_vectors.rs` reads ADR 0008: the
/// source-scope guard keeps it out of the compile inputs of this crate.
fn suppression_sites() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/guards/keylint/suppression-sites.txt"),
    )
    .expect("the suppression table is checked in")
}

/// The row files of this crate that compile into tests only, so a digest would hold
/// no product code; `the_exempt_rows_are_test_modules` keeps them test-only.
const TEST_ONLY_ROW_FILES: [(&str, &str); 3] = [
    ("src/kdf/vectors.rs", "#[cfg(test)]\nmod vectors;"),
    (
        "src/history/vector_tests.rs",
        "#[cfg(test)]\nmod vector_tests;",
    ),
    (
        "src/factor/test_source.rs",
        "#[cfg(test)]\npub(crate) mod test_source;",
    ),
];

/// The product files with a suppression row of this crate that the digest manifest
/// does not list. A file under `tests/` is a test target of its own.
fn product_rows_without_a_digest(table: &str, manifest: &str) -> Vec<String> {
    table
        .lines()
        .filter_map(|line| line.strip_prefix("row pigeon-crypto "))
        .filter_map(|row| row.split_whitespace().next())
        .filter(|file| {
            !file.starts_with("tests/")
                && !TEST_ONLY_ROW_FILES.iter().any(|(exempt, _)| exempt == file)
                && !manifest
                    .lines()
                    .any(|line| line.ends_with(&format!("  {file}")))
        })
        .map(str::to_owned)
        .collect()
}

/// Criterion 2 of PS-863 (L2-a): a suppression of a banned item sits only in a file
/// whose content is reviewed by digest.
#[test]
fn every_product_suppression_row_of_this_crate_is_a_digested_file() {
    assert_eq!(
        product_rows_without_a_digest(&suppression_sites(), CAPABILITY_MANIFEST),
        Vec::<String>::new()
    );
}

/// The planted control of the rule above: a new row on an undigested file is found,
/// and so is a digested file whose digest line is removed.
#[test]
fn a_planted_suppression_row_on_an_undigested_file_is_found() {
    let planted = format!(
        "{}\nrow pigeon-crypto src/planted.rs disallowed_types\n",
        suppression_sites()
    );
    assert_eq!(
        product_rows_without_a_digest(&planted, CAPABILITY_MANIFEST),
        vec!["src/planted.rs".to_owned()]
    );
    let without_seal = CAPABILITY_MANIFEST
        .lines()
        .filter(|line| !line.ends_with("  src/local_protection/seal.rs"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        product_rows_without_a_digest(&suppression_sites(), &without_seal),
        vec!["src/local_protection/seal.rs".to_owned()]
    );
}

/// The exemption above names modules declared for tests only.
#[test]
fn the_exempt_rows_are_test_modules() {
    let kdf = include_str!("../src/kdf.rs");
    let history = include_str!("../src/history.rs");
    let factor = include_str!("../src/factor.rs");
    assert!(kdf.contains(TEST_ONLY_ROW_FILES[0].1));
    assert!(history.contains(TEST_ONLY_ROW_FILES[1].1));
    assert!(factor.contains(TEST_ONLY_ROW_FILES[2].1));
}

#[test]
fn the_digest_manifest_is_judged_for_every_malformed_shape() {
    let good = CAPABILITY_MANIFEST;
    let files = CAPABILITY_FILES;
    assert_eq!(
        source_scan::capability::check_digests(good, &files),
        Vec::<String>::new()
    );
    let one_line = good
        .lines()
        .find(|line| line.ends_with("src/creation.rs"))
        .expect("a creation.rs line");
    let cases: [(&str, String); 5] = [
        ("an empty manifest", String::new()),
        ("a file listed twice", format!("{good}\n{one_line}\n")),
        (
            "a path that is not a capability file",
            format!("{good}\n{}  src/other.rs\n", "0".repeat(64)),
        ),
        ("a short digest", format!("{good}\nabcd  src/other.rs\n")),
        (
            "an upper-case digest",
            good.replace(&one_line[..64], &one_line[..64].to_uppercase()),
        ),
    ];
    for (label, manifest) in &cases {
        assert!(
            !source_scan::capability::check_digests(manifest, &files).is_empty(),
            "not found: {label}"
        );
    }
}
