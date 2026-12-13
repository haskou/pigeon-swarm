// SPDX-License-Identifier: AGPL-3.0-only
//! Pins of the two files that hold a capability by file layout:
//! `src/creation.rs`, where the
//! `creation::Token` is made, and `src/seed/block.rs`, the only module that
//! reads the seed bytes.
//!
//! The compiler gives both files what it can: a private field, no derive, a
//! token parameter. What it cannot give is "this file has no other code that
//! reaches the field": a private field is visible to child modules, and code
//! added to the file itself can hand the capability out. So each file is parsed
//! with `syn` (all of it, tests excluded, nothing skipped after the first test
//! module) and judged against a **closed** list:
//!
//! - the item kinds of the file are `use`, `const`, `struct`, `impl` and `fn`;
//!   every `mod` except the one `#[cfg(test)] mod tests`, every item macro
//!   (`macro_rules!`, `include!`) and every other kind is refused;
//! - an impl holds functions only; the header of every impl, the definition of
//!   every struct and the signature of every function is on the list;
//! - a macro call is refused unless it is `assert!` or `debug_assert!` with no
//!   watched name in its tokens, so a macro that expands to the capability at
//!   its call site cannot sit in the file;
//! - every mention of a watched name (the token, its constructor, its field)
//!   is on the list with the function that holds it.
//!
//! A change of the file is therefore a change of this list, which a review of
//! the capability reads.
//!
//! **What holds the rule is the reviewed content, not the structure.** A
//! structural list cannot
//! see an edit inside the body of a listed function that redirects the token or
//! the bytes (`telemetry::raw(&self.0, Token::mint())`), and a lexical pin of
//! bodies has no end. So `tests/capability_files.txt` also lists the SHA-256 of
//! the exact bytes of both files, and [`check_digests`] fails on any difference:
//! every edit of either file needs a security review and a digest update.
//! The structural checks above stay: they say what is wrong, the digest says
//! that something changed.

use quote::ToTokens as _;
use sha2::{Digest as _, Sha256};
use syn::visit::Visit;
use syn::{File, ImplItem, Item, Macro};

/// Macros that cannot hide a call: they only check a condition.
const ALLOWED_MACROS: &[&str] = &["assert", "debug_assert"];

/// Parses `source`; a source that does not parse is a finding, never a pass.
fn parse(source: &str) -> Result<File, String> {
    syn::parse_file(source).map_err(|error| format!("does not parse: {error}"))
}

/// Attributes a listed function may carry: documentation and two that change
/// no linkage (`export_name`, `no_mangle`, `link_section` and the like would).
const ALLOWED_FN_ATTRIBUTES: &[&str] = &["doc", "must_use", "inline"];

/// Pushes a refusal for every attribute of a listed function outside
/// [`ALLOWED_FN_ATTRIBUTES`].
fn refuse_other_attributes(walker: &mut Walker<'_>, attributes: &[syn::Attribute], name: &str) {
    for attribute in attributes {
        let allowed = ALLOWED_FN_ATTRIBUTES
            .iter()
            .any(|allowed| attribute.path().is_ident(allowed));
        if !allowed {
            walker.out.refused.push(format!(
                "fn {name}: attribute `{}`",
                attribute.path().to_token_stream()
            ));
        }
    }
}

/// Whether the attributes make the item compile in test builds only.
fn is_cfg_test(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("cfg")
            && attribute
                .parse_args::<syn::Ident>()
                .is_ok_and(|ident| ident == "test")
    })
}

/// The tokens of a struct without its doc comments, one line, for the list.
fn plain_struct(item: &syn::ItemStruct) -> String {
    let mut copy = item.clone();
    copy.attrs
        .retain(|attribute| !attribute.path().is_ident("doc"));
    copy.to_token_stream().to_string()
}

/// The tokens of a constant without its doc comments, one line, for the list.
fn plain_const(item: &syn::ItemConst) -> String {
    let mut copy = item.clone();
    copy.attrs
        .retain(|attribute| !attribute.path().is_ident("doc"));
    copy.to_token_stream().to_string()
}

/// What a scan collected from one file.
#[derive(Default)]
struct Collected {
    /// Definitions: struct, const, impl header and function signature.
    definitions: Vec<String>,
    /// (holder, watched name) for every mention of a watched name.
    mentions: Vec<(String, String)>,
    /// Everything that is refused outright.
    refused: Vec<String>,
}

/// Walks the non-test code of one file.
struct Walker<'a> {
    watched: &'a [&'a str],
    holder: String,
    out: Collected,
}

impl<'ast> Visit<'ast> for Walker<'_> {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        let name = ident.to_string();
        if self.watched.contains(&name.as_str()) {
            self.out.mentions.push((self.holder.clone(), name));
        }
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        let name = mac
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_default();
        let tokens = mac.tokens.to_string();
        if !ALLOWED_MACROS.contains(&name.as_str()) {
            self.out
                .refused
                .push(format!("{}: macro `{name}!`", self.holder));
        }
        for watched in self.watched {
            if tokens.contains(watched) {
                self.out.refused.push(format!(
                    "{}: macro `{name}!` names `{watched}`",
                    self.holder
                ));
            }
        }
    }

    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Use(_) | Item::Const(_) => syn::visit::visit_item(self, item),
            _ => self
                .out
                .refused
                .push(format!("{}: nested item", self.holder)),
        }
    }
}

/// Collects the definitions, mentions and refusals of `source`.
fn collect(source: &str, watched: &[&str]) -> Collected {
    let file = match parse(source) {
        Ok(file) => file,
        Err(message) => {
            return Collected {
                refused: vec![message],
                ..Collected::default()
            };
        }
    };
    let mut walker = Walker {
        watched,
        holder: String::new(),
        out: Collected::default(),
    };
    if !file.attrs.is_empty() && file.attrs.iter().any(|a| !a.path().is_ident("doc")) {
        walker.out.refused.push("inner attribute".to_owned());
    }
    let mut seen_test_module = false;
    for item in &file.items {
        collect_item(&mut walker, item, &mut seen_test_module);
    }
    walker.out
}

fn collect_item(walker: &mut Walker<'_>, item: &Item, seen_test_module: &mut bool) {
    match item {
        Item::Use(item_use) if !is_cfg_test(&item_use.attrs) => {
            "use".clone_into(&mut walker.holder);
            walker.visit_item_use(item_use);
        }
        Item::Const(item_const) if !is_cfg_test(&item_const.attrs) => {
            walker.holder = format!("const {}", item_const.ident);
            walker.out.definitions.push(plain_const(item_const));
            walker.visit_item_const(item_const);
        }
        Item::Struct(item_struct) if !is_cfg_test(&item_struct.attrs) => {
            walker.holder = format!("struct {}", item_struct.ident);
            walker.out.definitions.push(plain_struct(item_struct));
            walker.visit_item_struct(item_struct);
        }
        Item::Fn(item_fn) if !is_cfg_test(&item_fn.attrs) => {
            walker.holder = format!("fn {}", item_fn.sig.ident);
            refuse_other_attributes(walker, &item_fn.attrs, &item_fn.sig.ident.to_string());
            let signature = &item_fn.sig;
            let vis = &item_fn.vis;
            walker
                .out
                .definitions
                .push(quote::quote!(#vis #signature).to_string());
            walker.visit_item_fn(item_fn);
        }
        Item::Impl(item_impl) if !is_cfg_test(&item_impl.attrs) => collect_impl(walker, item_impl),
        Item::Mod(item_mod) if is_cfg_test(&item_mod.attrs) && item_mod.ident == "tests" => {
            if std::mem::replace(seen_test_module, true) {
                walker.out.refused.push("a second test module".to_owned());
            }
        }
        other if is_test_only(other) => {}
        other => walker
            .out
            .refused
            .push(format!("item not on the list: {}", kind_of(other))),
    }
}

/// An item that compiles in test builds only (its code is judged by no list).
fn is_test_only(item: &Item) -> bool {
    match item {
        Item::Impl(item_impl) => is_cfg_test(&item_impl.attrs),
        Item::Fn(item_fn) => is_cfg_test(&item_fn.attrs),
        Item::Struct(item_struct) => is_cfg_test(&item_struct.attrs),
        Item::Const(item_const) => is_cfg_test(&item_const.attrs),
        Item::Use(item_use) => is_cfg_test(&item_use.attrs),
        _ => false,
    }
}

fn kind_of(item: &Item) -> String {
    match item {
        Item::Mod(item_mod) => format!("mod {}", item_mod.ident),
        Item::Macro(_) => "item macro".to_owned(),
        Item::Enum(_) => "enum".to_owned(),
        Item::Static(_) => "static".to_owned(),
        Item::Trait(_) => "trait".to_owned(),
        Item::Type(_) => "type alias".to_owned(),
        Item::Union(_) => "union".to_owned(),
        other => other
            .to_token_stream()
            .to_string()
            .chars()
            .take(40)
            .collect(),
    }
}

fn collect_impl(walker: &mut Walker<'_>, item_impl: &syn::ItemImpl) {
    let self_type = item_impl.self_ty.to_token_stream().to_string();
    let header = {
        let generics = &item_impl.generics;
        let trait_part = item_impl
            .trait_
            .as_ref()
            .map(|(_, path, _)| format!("{} for ", path.to_token_stream()))
            .unwrap_or_default();
        format!(
            "impl {generics} {trait_part}{self_type}",
            generics = generics.to_token_stream()
        )
    };
    walker.out.definitions.push(header);
    for member in &item_impl.items {
        match member {
            ImplItem::Fn(method) if !is_cfg_test(&method.attrs) => {
                walker.holder = format!("{self_type}::{}", method.sig.ident);
                refuse_other_attributes(walker, &method.attrs, &method.sig.ident.to_string());
                let signature = &method.sig;
                let vis = &method.vis;
                walker
                    .out
                    .definitions
                    .push(format!("{self_type}: {}", quote::quote!(#vis #signature)));
                walker.visit_impl_item_fn(method);
            }
            ImplItem::Fn(_) => {}
            _ => walker
                .out
                .refused
                .push(format!("{self_type}: impl member that is not a function")),
        }
    }
}

/// The findings of one file against its closed lists; empty when clean.
fn judge(
    source: &str,
    watched: &[&str],
    definitions: &[&str],
    mentions: &[(&str, &str)],
) -> Vec<String> {
    let found = collect(source, watched);
    let mut findings = found.refused;
    let mut actual = found.definitions;
    actual.sort();
    let mut expected: Vec<String> = definitions.iter().map(|text| (*text).to_owned()).collect();
    expected.sort();
    if actual != expected {
        findings.push(format!(
            "definitions differ.\n actual:   {actual:#?}\n expected: {expected:#?}"
        ));
    }
    let mut actual_mentions = found.mentions;
    actual_mentions.sort();
    let mut expected_mentions: Vec<(String, String)> = mentions
        .iter()
        .map(|(holder, name)| ((*holder).to_owned(), (*name).to_owned()))
        .collect();
    expected_mentions.sort();
    if actual_mentions != expected_mentions {
        findings.push(format!(
            "mentions differ.\n actual:   {actual_mentions:#?}\n expected: {expected_mentions:#?}"
        ));
    }
    findings
}

/// Names that only `creation.rs` may mention.
const CREATION_WATCHED: &[&str] = &["Token", "mint", "_creation_flow_only"];

/// Names that are the field of the seed block; none may appear outside the
/// functions of its list (the field itself is private to the module).
const BLOCK_WATCHED: &[&str] = &["expose", "fill_in_place"];

/// Findings for `src/creation.rs` (`source` is its text).
pub fn judge_creation(source: &str) -> Vec<String> {
    judge(
        source,
        CREATION_WATCHED,
        &creation_lists::DEFINITIONS,
        &creation_lists::MENTIONS,
    )
}

/// Findings for `src/seed/block.rs` (`source` is its text).
pub fn judge_block(source: &str) -> Vec<String> {
    judge(
        source,
        BLOCK_WATCHED,
        &block_lists::DEFINITIONS,
        &block_lists::MENTIONS,
    )
}

/// The closed lists of `src/seed/block.rs` (each change is security-reviewed).
mod block_lists {
    /// Every struct, impl header and function signature of the file. The block
    /// is written only through `filled` (a closure that sees the new block) and
    /// read only by the derivations, `is_canonical` and the token-gated
    /// `canonical_bytes`.
    pub const DEFINITIONS: [&str; 12] = [
        "pub (super) struct SeedBlock (Secret < [u8 ; SEED_LEN] >) ;",
        "impl  ZeroizeOnDrop for SeedBlock",
        "impl  SeedBlock",
        "SeedBlock: pub (super) fn filled < E > (fill : impl FnOnce (& mut [u8 ; SEED_LEN]) -> Result < () , E > ,) -> Result < Self , E >",
        "SeedBlock: pub (super) fn is_canonical (& self) -> bool",
        "SeedBlock: pub (super) fn identity (& self) -> Result < IdentityPrivateKey , CryptoError >",
        "SeedBlock: pub (super) fn identity_pq (& self) -> Result < IdentityPqKey , CryptoError >",
        "SeedBlock: pub (super) fn history_key (& self , key_version : u8) -> Result < HistoryKey , HistoryError >",
        "SeedBlock: pub (super) fn canonical_bytes (& self , _creation : Token) -> & [u8 ; SEED_LEN]",
        "SeedBlock: pub (super) fn hedged_root_key (& self , context : ProcessContext) -> PrimitiveRootKey",
        "SeedBlock: pub (super) fn provision_into (& self , plaintext : & mut ProvisioningPlaintext ,) -> Result < () , ProvisioningError >",
        "SeedBlock: pub (super) fn seal_for_store (& self , sealing : SeedSealing < '_ > ,) -> Result < SealedSeed , LocalProtectionError >",
    ];

    /// Where the block is read (`expose`) or written (`fill_in_place`).
    pub const MENTIONS: [(&str, &str); 9] = [
        ("SeedBlock::filled", "fill_in_place"),
        ("SeedBlock::is_canonical", "expose"),
        ("SeedBlock::identity", "expose"),
        ("SeedBlock::identity_pq", "expose"),
        ("SeedBlock::history_key", "expose"),
        ("SeedBlock::canonical_bytes", "expose"),
        ("SeedBlock::hedged_root_key", "expose"),
        ("SeedBlock::provision_into", "expose"),
        ("SeedBlock::seal_for_store", "expose"),
    ];
}

/// The closed lists of `src/creation.rs` (each change is security-reviewed).
mod creation_lists {
    /// Every constant, struct, impl header and function signature of the file.
    /// `Token::mint` is private and is the only function that returns a token;
    /// `CreationWitness::of_confirmed` is private and called by
    /// `PendingSeed::confirm` only.
    pub const DEFINITIONS: [&str; 21] = [
        "pub const GROUP_COUNT : usize = 16 ;",
        "pub const GROUP_LEN : usize = 4 ;",
        "const _ : () = assert ! (GROUP_COUNT * GROUP_LEN == SEED_LEN) ;",
        "const _ : () = assert ! (GROUP_COUNT . is_power_of_two ()) ;",
        "pub (crate) struct Token { _creation_flow_only : () , }",
        "impl  Token",
        "Token: const fn mint () -> Self",
        "pub fn begin () -> Result < PendingSeed , CryptoError >",
        "pub struct CreationWitness { identity : IdentityPublicKey , }",
        "impl  CreationWitness",
        "impl  CreationWitness",
        "CreationWitness: const fn of_confirmed (identity : IdentityPublicKey) -> Self",
        "CreationWitness: pub (crate) fn into_identity (self) -> IdentityPublicKey",
        "CreationWitness: pub const fn for_tests (identity : & IdentityPublicKey) -> Self",
        "pub struct PendingSeed { seed : Seed , group : usize , displayed : bool , }",
        "impl  ZeroizeOnDrop for PendingSeed",
        "impl  PendingSeed",
        "PendingSeed: pub (in crate :: creation) fn new (seed : Seed , group : usize) -> Self",
        "PendingSeed: pub fn expose_for_display < R > (& mut self , show : impl FnOnce (& str) -> R ,) -> Result < R , AlreadyDisplayed >",
        "PendingSeed: pub fn confirmation_group (& self) -> usize",
        "PendingSeed: pub fn confirm (self , answer : & str) -> Result < (Seed , CreationWitness) , ConfirmError >",
    ];

    /// Every mention of the token, its constructor and its field, with the
    /// item that holds it: the type, its constructor, and the three functions
    /// that need the token (`begin` for `Seed::generate`, the display and the
    /// confirmation for the raw bytes).
    pub const MENTIONS: [(&str, &str); 10] = [
        ("struct Token", "Token"),
        ("struct Token", "_creation_flow_only"),
        ("Token::mint", "mint"),
        ("Token::mint", "_creation_flow_only"),
        ("fn begin", "Token"),
        ("fn begin", "mint"),
        ("PendingSeed::expose_for_display", "Token"),
        ("PendingSeed::expose_for_display", "mint"),
        ("PendingSeed::confirm", "Token"),
        ("PendingSeed::confirm", "mint"),
    ];
}

/// The SHA-256 of `bytes` as 64 lower-case hex digits.
fn digest_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The message of a changed capability file, read in the test failure.
const CHANGED: &str =
    "capability file changed: security review, then update the digest in capability_files.txt";

/// Findings for the reviewed-content manifest: `manifest` is the text of
/// `tests/capability_files.txt` (lines `<sha256 hex>  <path>`, `#` comments),
/// `files` the (path, exact bytes) of every capability file. The two sets of
/// paths must be equal, each path once, and every digest must match.
pub fn check_digests(manifest: &str, files: &[(&str, &[u8])]) -> Vec<String> {
    let mut findings = Vec::new();
    let mut listed: Vec<(&str, &str)> = Vec::new();
    for line in manifest.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.split_once("  ") {
            Some((digest, path))
                if digest.len() == 64
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
            {
                listed.push((digest, path.trim()));
            }
            _ => findings.push(format!("malformed manifest line: {line:?}")),
        }
    }
    for (path, bytes) in files {
        let entries: Vec<&(&str, &str)> = listed
            .iter()
            .filter(|(_, listed_path)| listed_path == path)
            .collect();
        match entries.as_slice() {
            [] => findings.push(format!("{path}: not in the manifest")),
            [(digest, _)] if *digest == digest_hex(bytes) => {}
            [_] => findings.push(format!("{path}: {CHANGED}")),
            _ => findings.push(format!("{path}: listed more than once")),
        }
    }
    for (_, listed_path) in &listed {
        if !files.iter().any(|(path, _)| path == listed_path) {
            findings.push(format!("{listed_path}: listed but not a capability file"));
        }
    }
    findings
}

/// The digest of `bytes`, for the person who updates the manifest after a
/// review.
pub fn digest_for_manifest(bytes: &[u8]) -> String {
    digest_hex(bytes)
}
