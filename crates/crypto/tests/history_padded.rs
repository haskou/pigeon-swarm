// SPDX-License-Identifier: AGPL-3.0-only
//! The source-level half of the padded-plaintext rule (ADR 0019 section 2.11
//! rule 1, section 2.9 test 6). The compile-fail half is
//! `tests/ui/fail/padded_plaintext_*.rs`, run by `tests/secret_types_ui.rs`.
//!
//! Until PS-383 decides the padding scheme there must be no way to build a
//! `PaddedPlaintext` in a product build:
//!
//! - every function of `src/history/padded.rs` that returns the type is
//!   `#[cfg(test)]`, so it does not exist in any other build;
//! - the type has no trait impl and no `derive` (so no `Default`, `Clone`, `From`,
//!   `Debug`, `Serialize`, ...);
//! - no cargo feature can switch a constructor on: every feature of the crate
//!   is either the clippy negative-control one or `test-support`, and
//!   `test-support` is a bare flag (`test-support = []`) that forwards to nothing
//!   and gates nothing in the history module.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use quote::ToTokens as _;
use syn::visit::{self, Visit};
use syn::{ImplItem, Item, ItemFn, ItemImpl, ItemMod, ItemStruct, ReturnType};

const PADDED_SOURCE: &str = include_str!("../src/history/padded.rs");
const CARGO_MANIFEST: &str = include_str!("../Cargo.toml");

/// The features the crate may have. None of them may touch the history module,
/// and none is on in a product build (the crate has no `default` feature):
///
/// - `lint-negative-controls` only compiles examples that must not build clean;
/// - `test-support` only adds the PS-611 identity fixture constructor, and the
///   `the_source_has_no_cfg_feature_gate` test below keeps `feature =` out of
///   `src/history/padded.rs`, so no feature can switch a padded constructor on.
const ALLOWED_FEATURES: [&str; 2] = ["lint-negative-controls", "test-support"];

/// The ungated functions that may build or receive a `PaddedPlaintext`, by name.
/// Empty until PS-383 decides the padding scheme; it then adds the one padding
/// function here, in the same change that reviewers read (ADR 0019 section 2.11
/// rule 1). A name is the whole exemption, so keep the list to one entry.
const ALLOWED_PADDING_FUNCTIONS: [&str; 0] = [];

/// What the feature `name` of a manifest switches on: the strings of its list,
/// or `None` when the manifest has no such feature or its value is not a list
/// of strings.
fn feature_value(manifest: &str, name: &str) -> Option<Vec<String>> {
    let manifest: toml::Table = manifest.parse().expect("Cargo.toml parses");
    manifest
        .get("features")?
        .as_table()?
        .get(name)?
        .as_array()?
        .iter()
        .map(|entry| entry.as_str().map(str::to_owned))
        .collect()
}

/// `true` when `test-support` exists and is `test-support = []` (PS-614).
fn test_support_is_a_bare_flag(manifest: &str) -> bool {
    feature_value(manifest, "test-support").is_some_and(|value| value.is_empty())
}

fn is_cfg_test(attribute: &syn::Attribute) -> bool {
    attribute.path().is_ident("cfg")
        && attribute
            .meta
            .require_list()
            .is_ok_and(|list| list.tokens.to_string() == "test")
}

fn is_gated(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(is_cfg_test)
}

fn mentions_the_type(tokens: &impl quote::ToTokens) -> bool {
    let tokens = tokens.to_token_stream().to_string();
    tokens.contains("Self") || tokens.contains("PaddedPlaintext")
}

fn returns_the_type(output: &ReturnType) -> bool {
    match output {
        ReturnType::Default => false,
        ReturnType::Type(_, ty) => mentions_the_type(ty),
    }
}

/// Walks every item at every depth (impls and functions inside function bodies
/// and blocks included) and collects what lets a product build make a padded
/// plaintext. Items under `#[cfg(test)]` do not exist in a product build and are
/// not entered.
struct Scan<'a> {
    allowed: &'a [&'a str],
    found: Vec<String>,
    /// One entry per enclosing function, innermost last: `true` when the
    /// function is already judged (allowlisted, or already reported), so its body
    /// is not reported a second time.
    enclosing_fns: Vec<bool>,
}

impl Scan<'_> {
    /// One verdict per function. A function that returns the type is a
    /// constructor; any other function without a `self` receiver could build the
    /// type behind a callback or an out-parameter, so it is refused too; a method
    /// that takes the type or `Self` in a parameter other than its receiver is
    /// the same shape with a receiver.
    ///
    /// Returns `true` when the function needs no further judgement of its body.
    fn judge(&mut self, signature: &syn::Signature, constructor_label: &str) -> bool {
        let name = signature.ident.to_string();
        if self.allowed.contains(&name.as_str()) {
            return true;
        }
        let before = self.found.len();
        if returns_the_type(&signature.output) {
            self.found.push(format!("{constructor_label} {name}"));
        } else if signature.receiver().is_none() {
            self.found
                .push(format!("function without self receiver {name}"));
        } else if signature.inputs.iter().any(|input| match input {
            syn::FnArg::Receiver(_) => false,
            syn::FnArg::Typed(typed) => mentions_the_type(&typed.ty),
        }) {
            self.found
                .push(format!("method takes a padded plaintext {name}"));
        }
        self.found.len() > before
    }

    /// Reports a struct literal or call that names the type (or `Self`) in a
    /// function that is not exempt, whatever the function returns: a method of
    /// another type can build the type and hand it out as `Box<dyn Any>`,
    /// `impl Sized` or a generic `R` without ever naming it in its signature.
    fn judge_construction(&mut self, path: &syn::Path, what: &str) {
        let names_the_type = path
            .segments
            .iter()
            .any(|segment| segment.ident == "PaddedPlaintext" || segment.ident == "Self");
        if names_the_type && !self.enclosing_fns.last().copied().unwrap_or(false) {
            self.found.push(format!(
                "{what} builds a padded plaintext {}",
                path.to_token_stream()
            ));
        }
    }
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Struct(_) | Item::Impl(_) | Item::Fn(_) | Item::Mod(_) | Item::Use(_) => {
                visit::visit_item(self, item);
            }
            other => self
                .found
                .push(format!("unjudged item {}", other.to_token_stream())),
        }
    }

    fn visit_item_struct(&mut self, item: &'ast ItemStruct) {
        if is_gated(&item.attrs) {
            return;
        }
        if item
            .attrs
            .iter()
            .any(|attribute| attribute.path().is_ident("derive"))
        {
            self.found.push(format!("derive on {}", item.ident));
        }
    }

    fn visit_item_mod(&mut self, item: &'ast ItemMod) {
        if !is_gated(&item.attrs) {
            self.found.push(format!("ungated module {}", item.ident));
        }
    }

    fn visit_item_fn(&mut self, function: &'ast ItemFn) {
        if is_gated(&function.attrs) {
            return;
        }
        let judged = self.judge(&function.sig, "ungated function");
        self.enclosing_fns.push(judged);
        visit::visit_item_fn(self, function);
        self.enclosing_fns.pop();
    }

    fn visit_item_impl(&mut self, item: &'ast ItemImpl) {
        if is_gated(&item.attrs) {
            return;
        }
        if let Some((_, path, _)) = &item.trait_ {
            self.found
                .push(format!("trait impl {}", path.to_token_stream()));
            return;
        }
        visit::visit_item_impl(self, item);
    }

    fn visit_impl_item(&mut self, member: &'ast ImplItem) {
        match member {
            ImplItem::Fn(function) => {
                if is_gated(&function.attrs) {
                    return;
                }
                let judged = self.judge(&function.sig, "ungated constructor");
                self.enclosing_fns.push(judged);
                visit::visit_impl_item_fn(self, function);
                self.enclosing_fns.pop();
            }
            other => self
                .found
                .push(format!("unjudged impl item {}", other.to_token_stream())),
        }
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        self.judge_construction(&node.path, "struct literal");
        visit::visit_expr_struct(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(callee) = &*node.func {
            self.judge_construction(&callee.path, "call");
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_use_rename(&mut self, node: &'ast syn::UseRename) {
        // A renamed import hides the type from the path checks above.
        self.found
            .push(format!("use rename {} as {}", node.ident, node.rename));
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // A macro can expand to any item, including the constructor the scan
        // looks for, and the scan cannot see the expansion.
        self.found
            .push(format!("macro invocation {}", node.path.to_token_stream()));
    }
}

/// Everything in `source` that would let a product build make a padded
/// plaintext, or that the rule does not know how to judge (refused, never passed
/// silently). A source that does not parse, or that has no item at all, panics:
/// a scan that sees nothing must not read as a pass.
fn violations_allowing(source: &str, allowed: &[&str]) -> Vec<String> {
    let file = syn::parse_file(source).expect("the source parses");
    assert!(!file.items.is_empty(), "the source has no item to scan");
    let mut scan = Scan {
        allowed,
        found: Vec::new(),
        enclosing_fns: Vec::new(),
    };
    scan.visit_file(&file);
    scan.found
}

fn violations(source: &str) -> Vec<String> {
    violations_allowing(source, &ALLOWED_PADDING_FUNCTIONS)
}

#[test]
fn no_function_that_returns_a_padded_plaintext_exists_outside_cfg_test() {
    assert_eq!(violations(PADDED_SOURCE), Vec::<String>::new());
}

#[test]
fn the_vector_constructor_is_gated_by_cfg_test_and_exists() {
    // Without this, the test above would also pass on a file with no
    // constructor at all, including the one the vectors need.
    let file = syn::parse_file(PADDED_SOURCE).expect("parses");
    let gated: Vec<String> = file
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Impl(item) => Some(item),
            _ => None,
        })
        .flat_map(|item| &item.items)
        .filter_map(|member| match member {
            ImplItem::Fn(function)
                if returns_the_type(&function.sig.output)
                    && function.attrs.iter().any(is_cfg_test) =>
            {
                Some(function.sig.ident.to_string())
            }
            _ => None,
        })
        .collect();
    assert_eq!(gated, ["new", "for_test_vector"]);
}

#[test]
fn no_cargo_feature_can_switch_a_constructor_on() {
    let manifest: toml::Table = CARGO_MANIFEST.parse().expect("Cargo.toml parses");
    let features: Vec<&str> = manifest
        .get("features")
        .and_then(toml::Value::as_table)
        .map(|table| table.keys().map(String::as_str).collect())
        .unwrap_or_default();
    assert_eq!(features, ALLOWED_FEATURES);
    // The name is not enough: `test-support = ["x/test-support"]` would switch
    // code on in another crate (PS-614).
    assert!(
        test_support_is_a_bare_flag(CARGO_MANIFEST),
        "`test-support` must be `test-support = []`, got {:?}",
        feature_value(CARGO_MANIFEST, "test-support")
    );
}

// PS-614 (SL-PS611 F1/F2): `test-support` is a bare flag. A forward such as
// `test-support = ["argon2/alloc"]` would turn on code in another crate, which
// the marker names of `tools/dev/product-artifact-check.sh` do not cover.

#[test]
fn the_bare_flag_check_fires_on_a_forwarding_feature() {
    let forwards = "[features]\ntest-support = [\"argon2/alloc\"]\n";
    assert!(!test_support_is_a_bare_flag(forwards));
    let implies = "[features]\ntest-support = [\"other\"]\nother = []\n";
    assert!(!test_support_is_a_bare_flag(implies));
}

#[test]
fn the_bare_flag_check_fires_when_the_feature_is_missing_or_not_a_list() {
    assert!(!test_support_is_a_bare_flag("[features]\nother = []\n"));
    assert!(!test_support_is_a_bare_flag("[package]\nname = \"x\"\n"));
    assert!(!test_support_is_a_bare_flag(
        "[features]\ntest-support = true\n"
    ));
}

#[test]
fn the_bare_flag_check_accepts_an_empty_list() {
    assert!(test_support_is_a_bare_flag(
        "[features]\ntest-support = []\n"
    ));
}

#[test]
fn the_source_has_no_cfg_feature_gate() {
    assert!(
        !PADDED_SOURCE.contains("feature ="),
        "a constructor must never sit behind a cargo feature"
    );
}

// Negative controls: each rule fires on a planted violation, so the tests above
// cannot pass because the scanner sees nothing.

#[test]
fn the_scan_fires_on_an_ungated_constructor() {
    let planted = "struct PaddedPlaintext { bytes: Vec<u8> }\n\
                   impl PaddedPlaintext { pub fn new(bytes: Vec<u8>) -> Self { Self { bytes } } }";
    assert_eq!(violations(planted), ["ungated constructor new"]);
}

#[test]
fn the_scan_fires_on_a_feature_gated_constructor() {
    let planted = "struct PaddedPlaintext { bytes: Vec<u8> }\n\
                   impl PaddedPlaintext {\n\
                   #[cfg(feature = \"test-vectors\")]\n\
                   pub fn new(bytes: Vec<u8>) -> Self { Self { bytes } } }";
    assert_eq!(violations(planted), ["ungated constructor new"]);
    assert!(planted.contains("feature ="));
}

#[test]
fn the_scan_fires_on_a_from_impl_a_derive_and_an_ungated_free_function() {
    let from_impl =
        "impl From<Vec<u8>> for PaddedPlaintext { fn from(bytes: Vec<u8>) -> Self { loop {} } }";
    assert_eq!(violations(from_impl).len(), 1);
    let derived = "#[derive(Default)] struct PaddedPlaintext { bytes: Vec<u8> }";
    assert_eq!(violations(derived), ["derive on PaddedPlaintext"]);
    let free = "fn pad(bytes: &[u8]) -> PaddedPlaintext { loop {} }";
    assert_eq!(violations(free), ["ungated function pad"]);
}

#[test]
fn the_scan_refuses_what_it_cannot_judge() {
    assert_eq!(violations("static X: u8 = 1;").len(), 1);
    assert_eq!(
        violations("struct PaddedPlaintext;\nimpl PaddedPlaintext { const N: usize = 1; }").len(),
        1
    );
}

#[test]
fn the_scan_accepts_a_gated_constructor() {
    let planted = "struct PaddedPlaintext { bytes: Vec<u8> }\n\
                   impl PaddedPlaintext {\n\
                   #[cfg(test)]\n\
                   fn new(bytes: Vec<u8>) -> Self { Self { bytes } } }";
    assert_eq!(violations(planted), Vec::<String>::new());
}

// Permanent adversarial fixtures: every way round the scan that a reviewer found
// is kept here, so a later change to the scan is tested against all of them.

const TYPE: &str = "pub struct PaddedPlaintext { bytes: Vec<u8> }\n";

/// (name, source after `TYPE`, the violation the scan must report).
const ADVERSARIAL: [(&str, &str, &str); 12] = [
    (
        "callback constructor (security-lead finding a)",
        "impl PaddedPlaintext { pub fn with_raw<R>(bytes: Vec<u8>, f: impl FnOnce(&PaddedPlaintext) -> R) -> R { f(&PaddedPlaintext { bytes }) } }",
        "function without self receiver with_raw",
    ),
    (
        "out-parameter constructor (security-lead finding b)",
        "impl PaddedPlaintext { pub fn fill(out: &mut Option<PaddedPlaintext>, bytes: Vec<u8>) { *out = Some(PaddedPlaintext { bytes }); } }",
        "function without self receiver fill",
    ),
    (
        "impl nested in a method body (security-lead finding c)",
        "impl PaddedPlaintext { pub fn len(&self) -> usize { impl PaddedPlaintext { pub fn raw(bytes: Vec<u8>) -> Self { Self { bytes } } } 0 } }",
        "ungated constructor raw",
    ),
    (
        "callback constructor as a free function",
        "pub fn with_raw<R>(bytes: Vec<u8>, f: impl FnOnce(&PaddedPlaintext) -> R) -> R { f(&PaddedPlaintext { bytes }) }",
        "function without self receiver with_raw",
    ),
    (
        "trait impl nested in a block",
        "impl PaddedPlaintext { pub fn len(&self) -> usize { impl From<Vec<u8>> for PaddedPlaintext { fn from(bytes: Vec<u8>) -> Self { Self { bytes } } } 0 } }",
        "trait impl From < Vec < u8 > >",
    ),
    (
        "out-parameter on a method with a receiver",
        "impl PaddedPlaintext { pub fn fill(&self, out: &mut Option<PaddedPlaintext>, bytes: Vec<u8>) { *out = Some(PaddedPlaintext { bytes }); } }",
        "method takes a padded plaintext fill",
    ),
    (
        "constructor inside a nested module",
        "mod inner { impl super::PaddedPlaintext { pub fn raw(bytes: Vec<u8>) -> super::PaddedPlaintext { super::PaddedPlaintext { bytes } } } }",
        "ungated module inner",
    ),
    // Round 2 (security-lead SL-R2-PS387): a method of another type builds the
    // type and hands it out without naming it in its signature.
    (
        "struct literal returned as Box<dyn Any> from another type",
        "struct Other; impl Other { pub fn build(&self, bytes: Vec<u8>) -> Box<dyn std::any::Any> { Box::new(PaddedPlaintext { bytes }) } }",
        "struct literal builds a padded plaintext PaddedPlaintext",
    ),
    (
        "struct literal through a renamed import",
        "use self::PaddedPlaintext as P; struct Other; impl Other { pub fn build(&self, bytes: Vec<u8>) -> P { P { bytes } } }",
        "use rename PaddedPlaintext as P",
    ),
    (
        "struct literal returned as impl Sized",
        "struct Other; impl Other { pub fn build(&self, bytes: Vec<u8>) -> impl Sized { PaddedPlaintext { bytes } } }",
        "struct literal builds a padded plaintext PaddedPlaintext",
    ),
    (
        "struct literal returned as a generic R",
        "struct Other; impl Other { pub fn build<R: From<PaddedPlaintext>>(&self, bytes: Vec<u8>) -> R { R::from(PaddedPlaintext { bytes }) } }",
        "struct literal builds a padded plaintext PaddedPlaintext",
    ),
    (
        "constructor call returned as Box<dyn Any> from another type",
        "struct Other; impl Other { pub fn build(&self, bytes: Vec<u8>) -> Box<dyn std::any::Any> { Box::new(PaddedPlaintext::raw(bytes)) } }",
        "call builds a padded plaintext PaddedPlaintext :: raw",
    ),
];

#[test]
fn the_scan_flags_every_adversarial_fixture() {
    let mut missed = Vec::new();
    for (name, body, expected) in ADVERSARIAL {
        let found = violations(&format!("{TYPE}{body}"));
        if !found.iter().any(|violation| violation == expected) {
            missed.push(format!("{name} (wanted {expected:?}, got {found:?})"));
        }
    }
    assert!(missed.is_empty(), "fixtures not flagged: {missed:#?}");
}

#[test]
fn a_nested_cfg_test_impl_is_not_flagged() {
    let source = format!(
        "{TYPE}impl PaddedPlaintext {{ pub fn len(&self) -> usize {{ 0 }} }}\n\
         #[cfg(test)]\nimpl PaddedPlaintext {{ pub fn raw(bytes: Vec<u8>) -> Self {{ Self {{ bytes }} }} }}"
    );
    assert_eq!(violations(&source), Vec::<String>::new());
}

#[test]
fn a_method_with_a_receiver_that_touches_no_padded_type_is_accepted() {
    let source = format!(
        "{TYPE}impl PaddedPlaintext {{ pub fn len(&self) -> usize {{ self.bytes.len() }}\n\
         pub fn is_empty(&self) -> bool {{ self.bytes.is_empty() }}\n\
         pub(super) fn as_bytes(&self) -> &[u8] {{ &self.bytes }} }}"
    );
    assert_eq!(violations(&source), Vec::<String>::new());
}

#[test]
fn the_allowlist_is_empty_until_the_padding_scheme_is_decided() {
    assert_eq!(ALLOWED_PADDING_FUNCTIONS.as_slice(), &[] as &[&str]);
}

#[test]
fn an_allowlisted_name_is_exempt_and_only_that_name() {
    let source = format!(
        "{TYPE}impl PaddedPlaintext {{ pub fn pad(bytes: &[u8]) -> Self {{ loop {{}} }}\n\
         pub fn other(bytes: &[u8]) -> Self {{ loop {{}} }} }}"
    );
    assert_eq!(
        violations_allowing(&source, &["pad"]),
        ["ungated constructor other"]
    );
    assert_eq!(violations(&source).len(), 2);
}

#[test]
fn a_macro_invocation_is_refused_because_its_expansion_is_unseen() {
    let source =
        format!("{TYPE}impl PaddedPlaintext {{ pub fn len(&self) -> usize {{ build!(self) }} }}");
    assert_eq!(violations(&source), ["macro invocation build"]);
}

#[test]
#[should_panic(expected = "the source parses")]
fn an_unparseable_source_fails_loudly() {
    violations("impl PaddedPlaintext { pub fn (");
}

#[test]
#[should_panic(expected = "the source has no item to scan")]
fn an_empty_source_fails_loudly() {
    violations("// nothing here\n");
}

#[test]
fn an_allowlisted_function_may_build_the_type_in_its_own_body_only() {
    let source = format!(
        "{TYPE}impl PaddedPlaintext {{ pub fn pad(bytes: Vec<u8>) -> Self {{ Self {{ bytes }} }} }}\n\
         struct Other; impl Other {{ pub fn sneak(&self, bytes: Vec<u8>) -> impl Sized {{ PaddedPlaintext {{ bytes }} }} }}"
    );
    assert_eq!(
        violations_allowing(&source, &["pad"]),
        ["struct literal builds a padded plaintext PaddedPlaintext"]
    );
}
