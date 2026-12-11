// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the source rule tests share.

use super::source_scan::key_parse;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) const SRC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

/// The sources of the key adapter `pigeon-keys`.
pub(super) const ADAPTER_SRC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../keys/src");

/// Every `.rs` file below `dir` as (path, text).
pub(super) fn rust_sources(dir: &Path) -> Vec<(String, String)> {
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

/// The fixtures of one kind under `base` as (name without extension, text).
pub(super) fn fixtures_in(base: &str, kind: &str) -> Vec<(String, String)> {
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

/// Fails when the manifest and the directory under `base` differ, naming each difference.
pub(super) fn assert_manifest_equals(base: &str, kind: &str, manifest: &[&str]) {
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

/// The source path relative to `src/`, with `/` separators.
pub(super) fn relative_to_src(path: &str) -> String {
    Path::new(path)
        .strip_prefix(SRC)
        .expect("a path below src")
        .to_string_lossy()
        .replace('\\', "/")
}

pub(super) const KEY_PARSE_FIXTURES: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/key_parse");

/// Ways to assemble a `KeyPair` (`from_public_and_private`, `new`, the struct
/// literal) that the pair rule must report. Checked against the directory.
pub(super) const KEY_PAIR_VIOLATIONS: &[&str] = &[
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
pub(super) const KEY_PAIR_CLEAN: &[&str] = &[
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

/// Ways to name `IdentityKey::decode` or `try_from` that the identity
/// rule must report.
pub(super) const IDENTITY_KEY_VIOLATIONS: &[&str] = &[
    "call_in_a_macro_argument",
    "decode_call",
    "full_path_call",
    "function_pointer_binding",
    "qualified_trait_call",
    "try_from_call",
    "use_rename_call",
];

/// Shapes the identity rule accepts.
pub(super) const IDENTITY_KEY_CLEAN: &[&str] = &[
    "identity_key_pair_try_from",
    "other_functions_of_identity_key",
    "test_function_with_the_identity_parser",
];

/// Ways to name `IdentityKeyPair::new`, `try_from`, `from` or its struct literal
/// that the identity pair rule must report. Checked against the directory.
pub(super) const IDENTITY_KEY_PAIR_VIOLATIONS: &[&str] = &[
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

/// Shapes the identity pair rule accepts.
pub(super) const IDENTITY_KEY_PAIR_CLEAN: &[&str] = &[
    "generate_takes_no_bytes",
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
/// derivation of the pair from the stored scalar.
pub(super) const IDENTITY_KEY_PAIR_ALLOWED: &[&str] = &["derivation_from_a_scalar"];

pub(super) fn key_parse_uses_of(path: &str, text: &str) -> Result<Vec<key_parse::Use>, String> {
    key_parse::public_key_parse_uses(&[(path.to_owned(), text.to_owned())])
}

pub(super) fn files(sources: &[(&str, &str)]) -> Vec<(String, String)> {
    sources
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .collect()
}

/// The sources of this crate (relative to `src`) and of the key adapter
/// `pigeon-keys` (relative to its `src`, under `keys/`): the key rules allow
/// the adapter as a whole and pin the files inside it that name each parser.
pub(super) fn product_sources() -> Vec<(String, String)> {
    let adapter = Path::new(ADAPTER_SRC);
    rust_sources(Path::new(SRC))
        .into_iter()
        .map(|(path, text)| (relative_to_src(&path), text))
        .chain(rust_sources(adapter).into_iter().map(|(path, text)| {
            let relative = Path::new(&path)
                .strip_prefix(adapter)
                .expect("a path below the adapter's src")
                .to_string_lossy()
                .replace('\\', "/");
            (format!("keys/{relative}"), text)
        }))
        .collect()
}

/// `src/creation.rs`, the one file that makes the `creation::Token`.
pub(super) const CREATION_SOURCE: &str = include_str!("../../../src/creation.rs");

/// `src/seed/block.rs`, the one module that reads the seed bytes.
pub(super) const SEED_BLOCK_SOURCE: &str = include_str!("../../../src/seed/block.rs");

/// Source with the first `from` replaced by `to`; the text must exist.
pub(super) fn replaced(source: &str, from: &str, to: &str) -> String {
    assert!(source.contains(from), "the planted case needs `{from}`");
    source.replacen(from, to, 1)
}

/// The reviewed-content manifest of the capability files.
pub(super) const CAPABILITY_MANIFEST: &str = include_str!("../../capability_files.txt");

/// The capability files as (manifest path, exact bytes).
pub(super) const CAPABILITY_FILES: [(&str, &[u8]); 32] = [
    (
        "src/creation.rs",
        include_bytes!("../../../src/creation.rs"),
    ),
    ("src/seed.rs", include_bytes!("../../../src/seed.rs")),
    (
        "src/seed/block.rs",
        include_bytes!("../../../src/seed/block.rs"),
    ),
    (
        "src/seed/generation.rs",
        include_bytes!("../../../src/seed/generation.rs"),
    ),
    // The sink of the seed's persist exit (`SeedSealing::seal`).
    (
        "src/local_protection/seed_wrap.rs",
        include_bytes!("../../../src/local_protection/seed_wrap.rs"),
    ),
    // The only file that can build a `DeviceAuthKey`
    // from its field, and the root-key opener `open_sealed` decrypts through.
    (
        "src/device_auth.rs",
        include_bytes!("../../../src/device_auth.rs"),
    ),
    (
        "src/local_protection/seal.rs",
        include_bytes!("../../../src/local_protection/seal.rs"),
    ),
    // The files that can build a `MailboxKey` or a
    // `MailboxWriteKey` from their fields, the owner of their key block (hedged
    // generation and the in-file opener), and the grant reader, whose result is
    // a received key and never one of those.
    (
        "src/mailbox_key.rs",
        include_bytes!("../../../src/mailbox_key.rs"),
    ),
    (
        "src/mailbox_write_key.rs",
        include_bytes!("../../../src/mailbox_write_key.rs"),
    ),
    (
        "src/mailbox_scalar.rs",
        include_bytes!("../../../src/mailbox_scalar.rs"),
    ),
    (
        "src/write_grant.rs",
        include_bytes!("../../../src/write_grant.rs"),
    ),
    // The only file that can build a `ReceivedWriteKey`
    // from its field. New files go at the end, so the positions above hold.
    (
        "src/received_write_key.rs",
        include_bytes!("../../../src/received_write_key.rs"),
    ),
    // The block of the root key, the two other files that
    // make a `RootKeyUse`, the children of `seal.rs` that seal under it, and the
    // files that read the bytes of the wrap key and of its inputs.
    (
        "src/local_protection/key_material.rs",
        include_bytes!("../../../src/local_protection/key_material.rs"),
    ),
    (
        "src/local_protection/hedge_key.rs",
        include_bytes!("../../../src/local_protection/hedge_key.rs"),
    ),
    (
        "src/local_protection/seal/scalar.rs",
        include_bytes!("../../../src/local_protection/seal/scalar.rs"),
    ),
    (
        "src/local_protection/seal/prekeys.rs",
        include_bytes!("../../../src/local_protection/seal/prekeys.rs"),
    ),
    (
        "src/local_protection/seal/seed.rs",
        include_bytes!("../../../src/local_protection/seal/seed.rs"),
    ),
    (
        "src/kdf/combine.rs",
        include_bytes!("../../../src/kdf/combine.rs"),
    ),
    (
        "src/kdf/derivation.rs",
        include_bytes!("../../../src/kdf/derivation.rs"),
    ),
    ("src/factor.rs", include_bytes!("../../../src/factor.rs")),
    // The other product files that may name a banned AEAD or KDF entry
    // point (`clippy.toml`; each site is a row of `suppression-sites.txt`).
    ("src/derive.rs", include_bytes!("../../../src/derive.rs")),
    ("src/random.rs", include_bytes!("../../../src/random.rs")),
    (
        "src/history/keys.rs",
        include_bytes!("../../../src/history/keys.rs"),
    ),
    (
        "src/history/seal.rs",
        include_bytes!("../../../src/history/seal.rs"),
    ),
    (
        "src/history/open.rs",
        include_bytes!("../../../src/history/open.rs"),
    ),
    // The only readers of the password bytes and of the database key
    // bytes, where one word or one in-file function hands them to the whole crate.
    (
        "src/password.rs",
        include_bytes!("../../../src/password.rs"),
    ),
    (
        "src/local_protection/database_key.rs",
        include_bytes!("../../../src/local_protection/database_key.rs"),
    ),
    // A child of `random.rs` that draws through it reads
    // its private items without naming `OsRng`, which the file-scoped draw-site
    // rule does not see.
    (
        "src/random/padding_fresh.rs",
        include_bytes!("../../../src/random/padding_fresh.rs"),
    ),
    // ADR 0013 row 35: the id of a queued copy is a child of `random.rs` that
    // draws through it, held for the same reason.
    (
        "src/random/message_id.rs",
        include_bytes!("../../../src/random/message_id.rs"),
    ),
    // ADR 0013 rows 32 to 34 and 36: the uniform draw is a child of
    // `random.rs` that draws through `process_context`, held for the same reason.
    (
        "src/random/uniform.rs",
        include_bytes!("../../../src/random/uniform.rs"),
    ),
    // The test-support reader of the private bytes of the
    // three mailbox key types, where a second reader or a borrow would hand
    // them to every test crate.
    (
        "src/canary_bytes.rs",
        include_bytes!("../../../src/canary_bytes.rs"),
    ),
    // ADR 0002 section 2.12: the one HMAC site of the record tags and the
    // record-set sum, whose `expect` is a row of `suppression-sites.txt`.
    (
        "src/local_protection/record_tag.rs",
        include_bytes!("../../../src/local_protection/record_tag.rs"),
    ),
];
