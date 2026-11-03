// SPDX-License-Identifier: AGPL-3.0-only
//! The rule "public key bytes are parsed in one place" (PS-425; ADR 0001
//! section 2.9): `PublicKey::deserialize` and `kem::PublicKey::deserialize` are
//! named only in `keys`, the adapter whose newtypes check the
//! canonical form first. libsignal's own parser keeps trailing bytes and bit 255
//! and accepts non-canonical aliases, so a third caller would be a second,
//! weaker parser.
//!
//! Syntax-based (`syn`), over the whole parsed crate. A use is a path whose last
//! segment is `deserialize` and whose type is `PublicKey` or an alias of it:
//!
//! - in a call or as a value (`.map(PublicKey::deserialize)`), with any path in
//!   front, spaced, with generic arguments or raw identifiers;
//! - through `use ... PublicKey as Alias` (also in a group, and an alias of an
//!   alias) and `type Alias = ...PublicKey;`, collected over all files first;
//! - through a qualified path (`<PublicKey>::deserialize`,
//!   `<PublicKey as Trait>::deserialize`);
//! - inside any macro invocation, found in its tokens (`assert!(..)`).
//!
//! The same libsignal parser is also reached by the name `try_from`
//! (`PublicKey::try_from(bytes)`), so that name is protected for the key types
//! exactly like `deserialize`.
//!
//! Items under `#[cfg(test)]`, and the files they load (`#[cfg(test)] mod x;`),
//! are test code and are not product code: the scan skips them. A file that
//! another declaration loads without exactly `#[cfg(test)]` (for example
//! `#[cfg(not(test))] mod x;` next to `#[cfg(test)] mod x;`) is compiled in
//! production, so that pair is an `Err`. A `#[path]` attribute on a module is
//! refused, because the file it names cannot be told from the file layout, and
//! so is every `include!` macro, because it pulls in a file the layout does not
//! show. Anything the scan cannot judge is an `Err`, never a pass: a file that
//! does not parse, no files at all, an item kind it does not know, an unparsed
//! `Verbatim` item or expression.
//!
//! A second rule of the same scan covers `KeyPair::from_public_and_private`
//! (`KeyPair` and `kem::KeyPair`, with aliases), which parses both halves through
//! the same libsignal code and checks that they belong together not at all. It is
//! named only in `keys/records.rs`, whose builders run on values
//! that `prekeys/secrets/codec.rs` (or key generation) already made, and nowhere
//! else (PS-426). The two rules share every other mechanism ([`Rule`]).
//!
//! The pair rule also refuses `KeyPair::new(public, private)` and the struct
//! literal `KeyPair { public_key, private_key }` (`secret_key` for `kem`): the
//! fields are public, so both pair two keys with no check, exactly like
//! `from_public_and_private`. A struct *pattern* (`let KeyPair { .. } = pair`)
//! takes a pair apart and is not refused.
//!
//! `Self` is followed too: inside `impl Trait for KeyPair` (or for an alias of it,
//! or for a reference to it) `Self::new(..)`, `Self { .. }` and `<Self>::..` name
//! the watched type. A trait definition and an impl of another type do not turn
//! it on (a stack of impl self types).
//!
//! A third rule covers `IdentityKey::decode` and `IdentityKey::try_from`
//! ([`IDENTITY_KEY_PARSER`]): they reach the same libsignal parser, and no file
//! of the crate may name them.
//!
//! A fourth rule covers the ways to assemble an `IdentityKeyPair`
//! ([`IDENTITY_KEY_PAIR_ASSEMBLY`], PS-434): `new` pairs two parsed keys with no
//! check, `try_from(&[u8])` parses a serialized pair through the same libsignal
//! parser, `try_from(PrivateKey)` derives the public half, and `from(KeyPair)`
//! converts a pair. A syntax scan cannot tell a 32-byte scalar from the bytes of
//! a serialized pair (both are an argument to `try_from`), so the rule does not
//! try: it allows the key adapter `keys/`, whose `store.rs` derives the pair from
//! the stored scalar, and a test pins that the rule sees that file.
//!
//! A path that names a watched type is found however it is written: with any
//! prefix in front (`libsignal_protocol::`, `crate::`, `super::`, `self::`, a
//! leading `::`); through `use ... as Alias` (also in a group, inside a function
//! body, an alias of an alias, and an alias declared in another file, which a
//! glob import reaches); through `type Alias = ...;`; as `<T>::f`,
//! `<&T>::f` and `<T as Trait>::f`, in code and in the tokens of a macro
//! argument; as `Self::f` and `<Self>::f` inside an impl for the type, an alias
//! or a reference to it; and as a value (`.map(T::f)`).
//!
//! # Conversions the compiler picks, and review items
//!
//! A syntax scan cannot see a conversion whose target the compiler infers
//! (`let key: PublicKey = bytes.try_into()?`, `.into()` on a `KeyPair`,
//! `TryFrom::try_from(bytes)`), a path assembled by `macro_rules!`
//! (`$type::deserialize`), or a turbofish between the tokens of a macro argument.
//! The key-type lint closes those (`tools/guards/keylint`, PS-785, PS-796, PS-447):
//! it judges the type the compiler assigned to every expression, so it needs no
//! type name in the source. Its cases, one per `From` and `TryFrom` impl that has a
//! key type as its target, are in
//! `tools/guards/keylint/fixtures/violations/crates/crypto/src/cases/conversions.rs`.
//!
//! One shape stays a review item for the security review of any change that
//! touches key bytes (PS-426); PS-439 owns it:
//!
//! - a struct literal of the pair type between the tokens of a macro argument
//!   (`assert!(KeyPair { public_key, private_key }.is_ok())`): the scan sees
//!   `KeyPair::new` and the like in macro tokens, but a brace group after a
//!   type name is not told from a block there.
//!
//! A libsignal bump is held by the `currency` stage of
//! `tools/guards/keylint/run.sh` (ADR 0001 section 2.9): a public type of the key
//! modules that nobody classified fails it, and the lint judges types, not impls,
//! so a conversion impl added by a bump needs no new row.
//!
//! The key-type lint does not run inside `src/keys`. There `tests/keys_digest.rs` holds
//! these shapes (an inferred `try_into`, a second parser that accepts a non-canonical
//! alias), and a digest update is read for them.

use std::collections::BTreeSet;
use std::path::Path;

use syn::buffer::{Cursor, TokenBuffer};
use syn::ext::IdentExt as _;
use syn::visit::Visit;

/// One rule of the scan: a type, the functions of it that are refused, and the
/// only files that may name them.
pub struct Rule {
    /// The type name whose functions the rule protects; aliases are followed.
    type_name: &'static str,
    /// The function names the rule protects.
    functions: &'static [&'static str],
    /// The files that may use them (paths relative to `src`): a file named
    /// with its `.rs`, or a module name for the file of that name and anything
    /// below a directory of that name.
    allowed: &'static [&'static str],
    /// Whether a struct literal of the type (`KeyPair { public_key, .. }`) is
    /// refused like the functions: for a type whose fields are public, it
    /// builds a value with no check at all.
    struct_literal: bool,
}

/// Libsignal's public key parser and the `TryFrom` entry to the same parser
/// (ADR 0001 section 2.9): only the key adapter (`src/keys/`, PS-785), whose
/// newtypes check the canonical form first, may name them.
pub const PUBLIC_KEY_PARSER: Rule = Rule {
    type_name: "PublicKey",
    functions: &["deserialize", "try_from"],
    allowed: &["keys"],
    struct_literal: false,
};

/// The libsignal identity key parsers (`IdentityKey::decode`, and `try_from`
/// which calls it): the crate parses identity keys through the validated
/// `CurvePublicKey` only, so no file may name them (PS-426).
pub const IDENTITY_KEY_PARSER: Rule = Rule {
    type_name: "IdentityKey",
    functions: &["decode", "try_from"],
    allowed: &[],
    struct_literal: false,
};

/// The pair constructors that check nothing (PS-425, PS-426): `keys/records.rs`
/// builds libsignal records from pairs that the codec already checked. `from_public_and_private` parses both halves and `new`
/// takes two parsed keys; both pair them without asking that they belong
/// together, and so does the struct literal (the fields are public).
pub const KEY_PAIR_ASSEMBLY: Rule = Rule {
    type_name: "KeyPair",
    functions: &["from_public_and_private", "new"],
    allowed: &["keys"],
    struct_literal: true,
};

/// The ways to assemble libsignal's `IdentityKeyPair` (PS-434): `new` pairs two
/// parsed keys, `try_from` parses a serialized pair (`&[u8]`) or derives the
/// public half of a `PrivateKey`, and `from` converts a `KeyPair`. Only
/// the key adapter may (`keys/store.rs` derives the pair from the stored scalar
/// for the length of one store callback). `generate` takes no bytes and is not refused. The
/// fields of the type are private in libsignal; the struct literal is refused
/// anyway, so a future public field cannot open a way around the rule.
pub const IDENTITY_KEY_PAIR_ASSEMBLY: Rule = Rule {
    type_name: "IdentityKeyPair",
    functions: &["new", "try_from", "from"],
    allowed: &["keys"],
    struct_literal: true,
};

/// The name of the type an impl is for, inside the impl.
const SELF_TYPE: &str = "Self";

/// The macro the rule refuses: it loads a file the module layout does not show.
const INCLUDE_MACRO: &str = "include";

/// One place that names the parser: (file, enclosing function).
pub type Use = (String, String);

/// Every use of the public key parser in `files` (path relative to `src`,
/// text), with the name of the function that contains it (empty outside one).
///
/// # Errors
///
/// A description of what the scan cannot judge (see the module documentation).
pub fn public_key_parse_uses(files: &[(String, String)]) -> Result<Vec<Use>, String> {
    uses_of(files, &PUBLIC_KEY_PARSER)
}

/// Every use of the functions that `rule` refuses in `files`, found as
/// [`public_key_parse_uses`] finds the parser's.
///
/// # Errors
///
/// A description of what the scan cannot judge (see the module documentation).
pub fn uses_of(files: &[(String, String)], rule: &Rule) -> Result<Vec<Use>, String> {
    if files.is_empty() {
        return Err("no source files to scan".to_owned());
    }
    let mut parsed = Vec::with_capacity(files.len());
    for (file, text) in files {
        let syntax =
            syn::parse_file(text).map_err(|error| format!("{file}: does not parse: {error}"))?;
        parsed.push((file.as_str(), syntax));
    }
    let test_files = test_only_files(&parsed)?;
    let product: Vec<(&str, &syn::File)> = parsed
        .iter()
        .filter(|(file, _)| !test_files.iter().any(|test| is_in_test_file(file, test)))
        .map(|(file, syntax)| (*file, syntax))
        .collect();
    let names = key_type_names(&product, rule.type_name);
    let mut uses = Vec::new();
    for (file, syntax) in product {
        let mut finder = UseFinder::new(&names, rule);
        finder.visit_file(syntax);
        if let Some(error) = finder.error {
            return Err(format!("{file}: {error}"));
        }
        uses.extend(
            finder
                .found
                .into_iter()
                .map(|function| (file.to_owned(), function)),
        );
    }
    Ok(uses)
}

/// The uses that are not in a [`PUBLIC_KEY_PARSER`] module: the violations.
pub fn outside_the_parser_modules(uses: Vec<Use>) -> Vec<Use> {
    outside(uses, &PUBLIC_KEY_PARSER)
}

/// The uses that are not in a file `rule` allows: the violations.
pub fn outside(uses: Vec<Use>, rule: &Rule) -> Vec<Use> {
    uses.into_iter()
        .filter(|(file, _)| !rule.allowed.iter().any(|module| in_module(file, module)))
        .collect()
}

fn in_module(file: &str, module: &str) -> bool {
    file == module || file == format!("{module}.rs") || file.starts_with(&format!("{module}/"))
}

// ---------------------------------------------------------------- test code

/// A file (or a directory prefix) that a `#[cfg(test)] mod x;` loads.
struct TestFile {
    /// The `x.rs` candidate.
    file: String,
    /// The `x/mod.rs` candidate; also the prefix of the modules below it.
    directory: String,
}

fn is_in_test_file(file: &str, test: &TestFile) -> bool {
    file == test.file
        || file == format!("{}/mod.rs", test.directory)
        || file.starts_with(&format!("{}/", test.directory))
}

/// The files that `#[cfg(test)] mod x;` declarations load, from the files'
/// own place in the module tree (`lib.rs`, `main.rs` and `mod.rs` own their
/// directory; `a.rs` owns `a/`).
///
/// # Errors
///
/// A `#[path]` module, or a file that is declared both as `#[cfg(test)]` and
/// by a declaration that is not exactly that: it is compiled in production.
fn test_only_files(parsed: &[(&str, syn::File)]) -> Result<Vec<TestFile>, String> {
    let mut found = Vec::new();
    let mut product = Vec::new();
    for (file, syntax) in parsed {
        let mut finder = TestModuleFinder {
            directory: module_directory(file),
            inline: Vec::new(),
            found: Vec::new(),
            product: Vec::new(),
            error: None,
        };
        finder.visit_file(syntax);
        if let Some(error) = finder.error {
            return Err(format!("{file}: {error}"));
        }
        found.extend(finder.found);
        product.extend(finder.product.into_iter().map(|module| (*file, module)));
    }
    for (declaring_file, module) in &product {
        // A declaration inside a test file is test code itself.
        let declared_by_test_code = found
            .iter()
            .any(|test| is_in_test_file(declaring_file, test));
        let loaded = [module.file.clone(), format!("{}/mod.rs", module.directory)];
        let is_test_file = |loaded: &String| found.iter().any(|test| is_in_test_file(loaded, test));
        if !declared_by_test_code && loaded.iter().any(is_test_file) {
            return Err(format!(
                "{declaring_file}: `{}` is loaded as cfg(test) and as product code",
                module.directory
            ));
        }
    }
    Ok(found)
}

/// The directory in which the child modules of `file` live.
fn module_directory(file: &str) -> String {
    let path = Path::new(file);
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let name = path.file_name().map(|name| name.to_string_lossy());
    let own = matches!(name.as_deref(), Some("lib.rs" | "main.rs" | "mod.rs"));
    let directory = if own {
        parent.to_path_buf()
    } else {
        parent.join(path.file_stem().unwrap_or_default())
    };
    directory.to_string_lossy().replace('\\', "/")
}

struct TestModuleFinder {
    directory: String,
    /// Names of the inline modules around the current item.
    inline: Vec<String>,
    /// Files loaded by `#[cfg(test)] mod x;`.
    found: Vec<TestFile>,
    /// Files loaded by any other `mod x;`.
    product: Vec<TestFile>,
    error: Option<String>,
}

impl TestModuleFinder {
    fn child_directory(&self, name: &str) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if !self.directory.is_empty() {
            parts.push(&self.directory);
        }
        parts.extend(self.inline.iter().map(String::as_str));
        parts.push(name);
        parts.join("/")
    }
}

impl<'ast> Visit<'ast> for TestModuleFinder {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let name = item.ident.unraw().to_string();
        if item
            .attrs
            .iter()
            .any(|attribute| attribute.path().is_ident("path"))
        {
            self.error = Some(format!("module `{name}` has a #[path] attribute"));
            return;
        }
        match &item.content {
            None => {
                let directory = self.child_directory(&name);
                let module = TestFile {
                    file: format!("{directory}.rs"),
                    directory,
                };
                if is_cfg_test(&item.attrs) {
                    self.found.push(module);
                } else {
                    self.product.push(module);
                }
            }
            Some(_) if is_cfg_test(&item.attrs) => {}
            Some(_) => {
                self.inline.push(name);
                syn::visit::visit_item_mod(self, item);
                self.inline.pop();
            }
        }
    }
}

/// Whether `attributes` hold exactly `#[cfg(test)]`. `cfg(all(test, ..))` and
/// `cfg(not(test))` are not: they stay in the scan (fail closed).
fn is_cfg_test(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        matches!(&attribute.meta, syn::Meta::List(list)
            if list.path.is_ident("cfg") && list.tokens.to_string() == "test")
    })
}

/// The attributes of every kind of item; an unknown kind is an error.
fn item_attributes(item: &syn::Item) -> Result<&[syn::Attribute], String> {
    match item {
        syn::Item::Const(item) => Ok(&item.attrs),
        syn::Item::Enum(item) => Ok(&item.attrs),
        syn::Item::ExternCrate(item) => Ok(&item.attrs),
        syn::Item::Fn(item) => Ok(&item.attrs),
        syn::Item::ForeignMod(item) => Ok(&item.attrs),
        syn::Item::Impl(item) => Ok(&item.attrs),
        syn::Item::Macro(item) => Ok(&item.attrs),
        syn::Item::Mod(item) => Ok(&item.attrs),
        syn::Item::Static(item) => Ok(&item.attrs),
        syn::Item::Struct(item) => Ok(&item.attrs),
        syn::Item::Trait(item) => Ok(&item.attrs),
        syn::Item::TraitAlias(item) => Ok(&item.attrs),
        syn::Item::Type(item) => Ok(&item.attrs),
        syn::Item::Union(item) => Ok(&item.attrs),
        syn::Item::Use(item) => Ok(&item.attrs),
        syn::Item::Verbatim(_) => Err("an item syn did not parse (Verbatim)".to_owned()),
        _ => Err("an item kind the rule does not know".to_owned()),
    }
}

/// The attributes of every kind of impl item; an unknown kind is an error.
fn impl_item_attributes(item: &syn::ImplItem) -> Result<&[syn::Attribute], String> {
    match item {
        syn::ImplItem::Const(item) => Ok(&item.attrs),
        syn::ImplItem::Fn(item) => Ok(&item.attrs),
        syn::ImplItem::Type(item) => Ok(&item.attrs),
        syn::ImplItem::Macro(item) => Ok(&item.attrs),
        syn::ImplItem::Verbatim(_) => Err("an impl item syn did not parse (Verbatim)".to_owned()),
        _ => Err("an impl item kind the rule does not know".to_owned()),
    }
}

/// The attributes of every kind of trait item; an unknown kind is an error.
fn trait_item_attributes(item: &syn::TraitItem) -> Result<&[syn::Attribute], String> {
    match item {
        syn::TraitItem::Const(item) => Ok(&item.attrs),
        syn::TraitItem::Fn(item) => Ok(&item.attrs),
        syn::TraitItem::Type(item) => Ok(&item.attrs),
        syn::TraitItem::Macro(item) => Ok(&item.attrs),
        syn::TraitItem::Verbatim(_) => Err("a trait item syn did not parse (Verbatim)".to_owned()),
        _ => Err("a trait item kind the rule does not know".to_owned()),
    }
}

// ------------------------------------------------------------------ aliases

/// `type_name` and every alias of it (or of an alias) declared in `files`.
fn key_type_names(files: &[(&str, &syn::File)], type_name: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::from([type_name.to_owned()]);
    loop {
        let before = names.len();
        for (_, syntax) in files {
            let mut finder = AliasFinder {
                names: &names,
                found: BTreeSet::new(),
            };
            finder.visit_file(syntax);
            let found = finder.found;
            names.extend(found);
        }
        if names.len() == before {
            return names;
        }
    }
}

struct AliasFinder<'names> {
    names: &'names BTreeSet<String>,
    found: BTreeSet<String>,
}

impl AliasFinder<'_> {
    fn use_tree(&mut self, tree: &syn::UseTree, last_segment: Option<&str>) {
        match tree {
            syn::UseTree::Path(path) => {
                let segment = path.ident.unraw().to_string();
                self.use_tree(&path.tree, Some(&segment));
            }
            syn::UseTree::Name(_) | syn::UseTree::Glob(_) => {}
            syn::UseTree::Rename(rename) => {
                let original = rename.ident.unraw().to_string();
                // `use a::PublicKey::{self as Alias}` renames the previous segment.
                let target = if original == "self" {
                    last_segment.unwrap_or_default().to_owned()
                } else {
                    original
                };
                if self.names.contains(&target) {
                    self.found.insert(rename.rename.unraw().to_string());
                }
            }
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.use_tree(item, last_segment);
                }
            }
        }
    }

    fn type_alias(&mut self, alias: &syn::Ident, target: &syn::Type) {
        if type_name(target).is_some_and(|name| self.names.contains(&name)) {
            self.found.insert(alias.unraw().to_string());
        }
    }
}

impl<'ast> Visit<'ast> for AliasFinder<'_> {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.use_tree(&item.tree, None);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        self.type_alias(&item.ident, &item.ty);
        syn::visit::visit_item_type(self, item);
    }

    fn visit_impl_item_type(&mut self, item: &'ast syn::ImplItemType) {
        self.type_alias(&item.ident, &item.ty);
        syn::visit::visit_impl_item_type(self, item);
    }
}

/// The last path segment of a type, looking through parentheses and groups.
fn type_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(path) => path
            .path
            .segments
            .last()
            .map(|segment| segment.ident.unraw().to_string()),
        syn::Type::Paren(paren) => type_name(&paren.elem),
        syn::Type::Group(group) => type_name(&group.elem),
        _ => None,
    }
}

/// The type an impl or a qualified path is for, looking through references
/// (`impl Ext for &KeyPair`, `<&KeyPair>::f`).
fn impl_self_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Reference(reference) => impl_self_name(&reference.elem),
        _ => type_name(ty),
    }
}

// --------------------------------------------------------------------- uses

struct UseFinder<'rule> {
    names: &'rule BTreeSet<String>,
    functions_refused: &'static [&'static str],
    struct_literal_refused: bool,
    /// The self type of each impl around the current item, innermost last; a
    /// trait definition pushes `None` (its `Self` is no concrete type).
    self_types: Vec<Option<String>>,
    functions: Vec<String>,
    found: Vec<String>,
    error: Option<String>,
}

impl<'rule> UseFinder<'rule> {
    const fn new(names: &'rule BTreeSet<String>, rule: &Rule) -> Self {
        Self {
            names,
            functions_refused: rule.functions,
            struct_literal_refused: rule.struct_literal,
            self_types: Vec::new(),
            functions: Vec::new(),
            found: Vec::new(),
            error: None,
        }
    }

    fn report(&mut self) {
        self.found
            .push(self.functions.last().cloned().unwrap_or_default());
    }

    /// Whether the attributes make the item test code (skipped) or the kind
    /// is unknown (an error is recorded and the item is skipped).
    fn skipped(&mut self, attributes: Result<&[syn::Attribute], String>) -> bool {
        match attributes {
            Ok(attributes) => is_cfg_test(attributes),
            Err(error) => {
                self.error.get_or_insert(error);
                true
            }
        }
    }

    /// Whether the innermost impl is for a watched type or an alias of it, so
    /// that `Self` there names the watched type (`impl Ext for KeyPair`).
    fn self_is_watched(&self) -> bool {
        matches!(self.self_types.last(), Some(Some(name)) if self.names.contains(name))
    }

    /// Whether `name` is a watched type name, or `Self` inside an impl of one.
    fn is_watched_name(&self, name: &str) -> bool {
        self.names.contains(name) || (name == SELF_TYPE && self.self_is_watched())
    }

    fn with_self_type(&mut self, name: Option<String>, visit: impl FnOnce(&mut Self)) {
        self.self_types.push(name);
        visit(self);
        self.self_types.pop();
    }

    fn is_parser_path(&self, qself: Option<&syn::QSelf>, path: &syn::Path) -> bool {
        let mut segments = path.segments.iter().rev();
        let Some(last) = segments.next() else {
            return false;
        };
        if !self
            .functions_refused
            .contains(&last.ident.unraw().to_string().as_str())
        {
            return false;
        }
        let before = segments
            .next()
            .map(|segment| segment.ident.unraw().to_string());
        let qualified = qself.and_then(|qself| impl_self_name(&qself.ty));
        before
            .into_iter()
            .chain(qualified)
            .any(|name| self.is_watched_name(&name))
    }

    /// Whether `path` names a watched type (or an alias of it) as the type of
    /// a struct literal.
    fn is_watched_struct(&self, path: &syn::Path) -> bool {
        self.struct_literal_refused
            && path
                .segments
                .last()
                .is_some_and(|last| self.is_watched_name(&last.ident.unraw().to_string()))
    }

    fn function(&mut self, name: &syn::Ident, visit: impl FnOnce(&mut Self)) {
        self.functions.push(name.unraw().to_string());
        visit(self);
        self.functions.pop();
    }
}

impl<'ast> Visit<'ast> for UseFinder<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if !self.skipped(item_attributes(item)) {
            syn::visit::visit_item(self, item);
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        self.with_self_type(impl_self_name(&item.self_ty), |finder| {
            syn::visit::visit_item_impl(finder, item);
        });
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        self.with_self_type(None, |finder| {
            syn::visit::visit_item_trait(finder, item);
        });
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        if !self.skipped(impl_item_attributes(item)) {
            syn::visit::visit_impl_item(self, item);
        }
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        if !self.skipped(trait_item_attributes(item)) {
            syn::visit::visit_trait_item(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.function(&item.sig.ident, |finder| {
            syn::visit::visit_item_fn(finder, item);
        });
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.function(&item.sig.ident, |finder| {
            syn::visit::visit_impl_item_fn(finder, item);
        });
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        self.function(&item.sig.ident, |finder| {
            syn::visit::visit_trait_item_fn(finder, item);
        });
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        if matches!(expr, syn::Expr::Verbatim(_)) {
            self.error
                .get_or_insert_with(|| "an expression syn did not parse (Verbatim)".to_owned());
        }
        syn::visit::visit_expr(self, expr);
    }

    fn visit_expr_path(&mut self, expr: &'ast syn::ExprPath) {
        if self.is_parser_path(expr.qself.as_ref(), &expr.path) {
            self.report();
        }
        syn::visit::visit_expr_path(self, expr);
    }

    fn visit_expr_struct(&mut self, expr: &'ast syn::ExprStruct) {
        if self.is_watched_struct(&expr.path) {
            self.report();
        }
        syn::visit::visit_expr_struct(self, expr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let buffer = TokenBuffer::new2(mac.tokens.clone());
        let includes = mac
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident.unraw() == INCLUDE_MACRO)
            || names_the_include_macro(buffer.begin());
        if includes {
            self.error.get_or_insert_with(|| {
                "an include! macro loads a file the scan cannot see".to_owned()
            });
        }
        let mut names = self.names.clone();
        if self.self_is_watched() {
            names.insert(SELF_TYPE.to_owned());
        }
        if names_the_parser(buffer.begin(), &names, self.functions_refused) {
            self.report();
        }
        syn::visit::visit_macro(self, mac);
    }
}

/// What the macro scan remembers of one token.
#[derive(Clone, PartialEq, Eq)]
enum Token {
    Name(String),
    Colon,
    /// A `>` that closed an angle bracket; true when the type named first inside
    /// that bracket is a watched one (`<KeyPair>`, `<KeyPair as Trait<X>>`).
    Close(bool),
    Other,
}

/// The last four tokens the macro scan passed.
struct Recent([Token; 4]);

impl Recent {
    const fn new() -> Self {
        Self([Token::Other, Token::Other, Token::Other, Token::Other])
    }

    fn push(&mut self, token: Token) {
        self.0.rotate_left(1);
        self.0[3] = token;
    }

    /// Whether the last four tokens are `<watched name> :: <protected function>`
    /// or `<..watched name..> :: <protected function>` (a qualified path).
    fn names_the_parser(&self, names: &BTreeSet<String>, functions: &[&str]) -> bool {
        match &self.0 {
            [
                Token::Name(owner),
                Token::Colon,
                Token::Colon,
                Token::Name(function),
            ] => functions.contains(&function.as_str()) && names.contains(owner),
            [
                Token::Close(true),
                Token::Colon,
                Token::Colon,
                Token::Name(function),
            ] => functions.contains(&function.as_str()),
            _ => false,
        }
    }
}

/// The scan of one token stream for `<name> :: <protected function>`, with the
/// angle brackets of a qualified path followed (`<KeyPair as Trait>::new`).
struct MacroScan<'rule> {
    names: &'rule BTreeSet<String>,
    functions: &'rule [&'rule str],
    recent: Recent,
    /// One entry per open `<`, innermost last.
    angles: Vec<Angle>,
}

/// An open `<` of the macro scan.
struct Angle {
    /// Whether it follows `::` (`Vec::<KeyPair>::new`): generic arguments, not
    /// the type of a qualified path. A single `:` (`key: <KeyPair>::new(..)`, a
    /// field or a type ascription) is no `::`.
    generic_arguments: bool,
    /// Whether a watched name was seen directly inside it (not inside a nested
    /// `<..>`, which is another type).
    watched: bool,
}

impl<'rule> MacroScan<'rule> {
    const fn new(names: &'rule BTreeSet<String>, functions: &'rule [&'rule str]) -> Self {
        Self {
            names,
            functions,
            recent: Recent::new(),
            angles: Vec::new(),
        }
    }

    fn name(&mut self, name: String) {
        let watched = self.names.contains(&name);
        if let Some(angle) = self.angles.last_mut() {
            angle.watched |= watched;
        }
        self.recent.push(Token::Name(name));
    }

    fn punct(&mut self, character: char) {
        let token = match character {
            ':' => Token::Colon,
            '<' => {
                let generic_arguments =
                    self.recent.0[2] == Token::Colon && self.recent.0[3] == Token::Colon;
                self.angles.push(Angle {
                    generic_arguments,
                    watched: false,
                });
                Token::Other
            }
            '>' => Token::Close(
                self.angles
                    .pop()
                    .is_some_and(|angle| angle.watched && !angle.generic_arguments),
            ),
            _ => Token::Other,
        };
        self.recent.push(token);
    }

    fn other(&mut self) {
        self.recent.push(Token::Other);
    }

    /// A nested group went by. When it is a parenthesised watched type
    /// (`<(KeyPair)>::new`), the open `<` has a watched name directly inside.
    fn group(&mut self, parenthesised_watched_type: bool) {
        if let Some(angle) = self.angles.last_mut() {
            angle.watched |= parenthesised_watched_type;
        }
        self.recent.push(Token::Other);
    }

    fn names_the_parser(&self) -> bool {
        self.recent.names_the_parser(self.names, self.functions)
    }
}

/// Whether the tokens hold `include !`, in the stream or inside any group
/// nested in it (a macro argument or a `macro_rules!` body).
fn names_the_include_macro(mut cursor: Cursor<'_>) -> bool {
    let mut previous_is_include = false;
    while !cursor.eof() {
        if let Some((ident, next)) = cursor.ident() {
            previous_is_include = ident.unraw() == INCLUDE_MACRO;
            cursor = next;
        } else if let Some((punct, next)) = cursor.punct() {
            if previous_is_include && punct.as_char() == '!' {
                return true;
            }
            previous_is_include = false;
            cursor = next;
        } else if let Some((inside, _, _, next)) = cursor.any_group() {
            if names_the_include_macro(inside) {
                return true;
            }
            previous_is_include = false;
            cursor = next;
        } else if let Some((_, next)) = cursor.token_tree() {
            previous_is_include = false;
            cursor = next;
        } else {
            return false;
        }
    }
    false
}

/// Whether the tokens hold `<name> :: <protected function>` for a watched `name`
/// (also `<name as Trait>::<protected function>`), in the stream or inside any
/// group nested in it.
fn names_the_parser(mut cursor: Cursor<'_>, names: &BTreeSet<String>, functions: &[&str]) -> bool {
    let mut scan = MacroScan::new(names, functions);
    while !cursor.eof() {
        if let Some((ident, next)) = cursor.ident() {
            scan.name(ident.unraw().to_string());
            cursor = next;
        } else if let Some((punct, next)) = cursor.punct() {
            let character = punct.as_char();
            cursor = next;
            // `->` and `=>` close no angle bracket: take both chars as one token.
            let arrow_head = cursor
                .punct()
                .filter(|(head, _)| matches!(character, '-' | '=') && head.as_char() == '>');
            if let Some((_, after)) = arrow_head {
                scan.other();
                cursor = after;
                continue;
            }
            scan.punct(character);
        } else if let Some((inside, delimiter, _, next)) = cursor.any_group() {
            if names_the_parser(inside, names, functions) {
                return true;
            }
            scan.group(is_parenthesised_watched_type(
                inside,
                &format!("{delimiter:?}"),
                names,
            ));
            cursor = next;
        } else if let Some((_, next)) = cursor.literal() {
            scan.other();
            cursor = next;
        } else if let Some((_, next)) = cursor.lifetime() {
            scan.other();
            cursor = next;
        } else {
            return true; // A token kind this scan does not know: fail closed.
        }
        if scan.names_the_parser() {
            return true;
        }
    }
    false
}

/// Whether a group is a parenthesised type that is a watched name, as in
/// `<(KeyPair)>::new`: round brackets, no comma (a tuple is another type), and a
/// watched name directly inside or in a parenthesised group inside. The
/// delimiter is told by its `Debug` name (`proc_macro2` is not a dependency of
/// the crate); the fixture `qualified_type_in_parentheses_in_a_macro_argument`
/// fails if that name ever changes.
fn is_parenthesised_watched_type(
    mut cursor: Cursor<'_>,
    delimiter: &str,
    names: &BTreeSet<String>,
) -> bool {
    if delimiter != "Parenthesis" {
        return false;
    }
    let mut watched = false;
    while !cursor.eof() {
        if let Some((ident, next)) = cursor.ident() {
            watched |= names.contains(&ident.unraw().to_string());
            cursor = next;
        } else if let Some((punct, next)) = cursor.punct() {
            if punct.as_char() == ',' {
                return false;
            }
            cursor = next;
        } else if let Some((inside, inner, _, next)) = cursor.any_group() {
            watched |= is_parenthesised_watched_type(inside, &format!("{inner:?}"), names);
            cursor = next;
        } else if let Some((_, next)) = cursor.token_tree() {
            cursor = next;
        } else {
            return false;
        }
    }
    watched
}
