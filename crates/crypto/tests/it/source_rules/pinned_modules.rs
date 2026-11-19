// SPDX-License-Identifier: AGPL-3.0-only
//! The creation and the seed block modules hand out the token and read the seed block only where pinned.

use super::source_scan;
use super::support::{CREATION_SOURCE, SEED_BLOCK_SOURCE, replaced};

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
