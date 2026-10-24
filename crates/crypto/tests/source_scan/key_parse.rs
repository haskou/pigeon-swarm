// SPDX-License-Identifier: AGPL-3.0-only
//! The rule "public key bytes are parsed in one place" (PS-425; ADR 0001
//! section 2.9): `PublicKey::deserialize` and `kem::PublicKey::deserialize` are
//! named only in `curve_key` and `bundle_wire`, the two modules that check the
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
//! Known escapes (follow-ups for a compiler-based check, handbook review
//! stopping rule; permanent `clean/known_escape_*` fixtures): a path assembled
//! by `macro_rules!` from separate fragments (`$t::deserialize`), a turbofish
//! between the tokens of a macro argument, and
//! `KeyPair::from_public_and_private`, which parses through the same libsignal
//! code but is another function name.

use std::collections::BTreeSet;
use std::path::Path;

use syn::buffer::{Cursor, TokenBuffer};
use syn::ext::IdentExt as _;
use syn::visit::Visit;

/// The type name whose parser the rule protects.
const KEY_TYPE: &str = "PublicKey";

/// The function names the rule protects: libsignal's parser and the
/// `TryFrom` entry to the same parser.
const PARSERS: &[&str] = &["deserialize", "try_from"];

/// The macro the rule refuses: it loads a file the module layout does not show.
const INCLUDE_MACRO: &str = "include";

/// The modules that may call the parser (paths relative to `src`): the file of
/// that name and anything below a directory of that name.
const PARSER_MODULES: &[&str] = &["curve_key", "bundle_wire"];

/// One place that names the parser: (file, enclosing function).
pub type Use = (String, String);

/// Every use of the public key parser in `files` (path relative to `src`,
/// text), with the name of the function that contains it (empty outside one).
///
/// # Errors
///
/// A description of what the scan cannot judge (see the module documentation).
pub fn public_key_parse_uses(files: &[(String, String)]) -> Result<Vec<Use>, String> {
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
    let names = key_type_names(&product);
    let mut uses = Vec::new();
    for (file, syntax) in product {
        let mut finder = UseFinder::new(&names);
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

/// The uses that are not in a [`PARSER_MODULES`] module: the violations.
pub fn outside_the_parser_modules(uses: Vec<Use>) -> Vec<Use> {
    uses.into_iter()
        .filter(|(file, _)| !PARSER_MODULES.iter().any(|module| in_module(file, module)))
        .collect()
}

fn in_module(file: &str, module: &str) -> bool {
    file == format!("{module}.rs") || file.starts_with(&format!("{module}/"))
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

/// `PublicKey` and every alias of it (or of an alias) declared in `files`.
fn key_type_names(files: &[(&str, &syn::File)]) -> BTreeSet<String> {
    let mut names = BTreeSet::from([KEY_TYPE.to_owned()]);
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

// --------------------------------------------------------------------- uses

struct UseFinder<'names> {
    names: &'names BTreeSet<String>,
    functions: Vec<String>,
    found: Vec<String>,
    error: Option<String>,
}

impl<'names> UseFinder<'names> {
    const fn new(names: &'names BTreeSet<String>) -> Self {
        Self {
            names,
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

    fn is_parser_path(&self, qself: Option<&syn::QSelf>, path: &syn::Path) -> bool {
        let mut segments = path.segments.iter().rev();
        let Some(last) = segments.next() else {
            return false;
        };
        if !PARSERS.contains(&last.ident.unraw().to_string().as_str()) {
            return false;
        }
        let before = segments
            .next()
            .map(|segment| segment.ident.unraw().to_string());
        let qualified = qself.and_then(|qself| type_name(&qself.ty));
        before
            .into_iter()
            .chain(qualified)
            .any(|name| self.names.contains(&name))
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
        if names_the_parser(buffer.begin(), self.names) {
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

    /// Whether the last four tokens are `<watched name> :: <protected function>`.
    fn names_the_parser(&self, names: &BTreeSet<String>) -> bool {
        matches!(&self.0, [Token::Name(owner), Token::Colon, Token::Colon, Token::Name(function)]
            if PARSERS.contains(&function.as_str()) && names.contains(owner))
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

/// Whether the tokens hold `<name> :: <protected function>` for a watched `name`, in the
/// stream or inside any group nested in it.
fn names_the_parser(mut cursor: Cursor<'_>, names: &BTreeSet<String>) -> bool {
    let mut recent = Recent::new();
    while !cursor.eof() {
        if let Some((ident, next)) = cursor.ident() {
            recent.push(Token::Name(ident.unraw().to_string()));
            cursor = next;
        } else if let Some((punct, next)) = cursor.punct() {
            recent.push(if punct.as_char() == ':' {
                Token::Colon
            } else {
                Token::Other
            });
            cursor = next;
        } else if let Some((inside, _, _, next)) = cursor.any_group() {
            if names_the_parser(inside, names) {
                return true;
            }
            recent.push(Token::Other);
            cursor = next;
        } else if let Some((_, next)) = cursor.literal() {
            recent.push(Token::Other);
            cursor = next;
        } else if let Some((_, next)) = cursor.lifetime() {
            recent.push(Token::Other);
            cursor = next;
        } else {
            return true; // A token kind this scan does not know: fail closed.
        }
        if recent.names_the_parser(names) {
            return true;
        }
    }
    false
}
