// SPDX-License-Identifier: AGPL-3.0-only
//! Reads the source of `crates/node/src` into **units** the rules of
//! `tests/integration/surface_guards/mod.rs` match over: every function, every impl header and
//! associated item, every type, constant, trait, `use` and macro, each as the
//! flat list of its tokens.
//!
//! The scan works on tokens and not on text: a comment is not a token and a
//! string is one opaque literal, so a name inside either never counts; and a
//! name inside a macro body, a pattern, a generic argument or an attribute is a
//! token like any other, so it always counts. Every `syn::Item` variant is
//! handled or refused with an error; there is no arm that passes an unknown
//! item silently (handbook: guards and source rules).

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;
use syn::{Attribute, ImplItem, Item};

/// The placeholder every literal becomes: no string, number or byte string can
/// spell a name.
pub const LITERAL: &str = "<literal>";

/// One source file: the path relative to the crate root (`src/linking.rs`)
/// and its text.
pub struct SourceFile {
    pub path: String,
    pub text: String,
}

/// What a unit is. Rules use it to tell a `use` (where a glob is a shape of
/// its own) from the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    FileAttributes,
    Function,
    ImplHeader,
    ImplConst,
    ImplType,
    ImplMacro,
    Module,
    Struct,
    Enum,
    Union,
    TypeAlias,
    Const,
    Static,
    Trait,
    TraitAlias,
    Use,
    Macro,
    ExternCrate,
    ForeignModule,
}

/// A piece of source a rule judges as a whole.
pub struct Unit {
    /// The file, relative to the crate root.
    pub file: String,
    /// A stable name: `Type::function` for an associated function,
    /// `<Type as Trait>::function` in a trait impl, `function` for a free
    /// function, `struct Name` and so on for the other kinds.
    pub name: String,
    pub kind: Kind,
    /// The flat tokens: identifiers, one character per punctuation mark,
    /// delimiters, and [`LITERAL`] for every literal.
    pub tokens: Vec<String>,
    /// The body of a function, for the rules that read its syntax.
    pub body: Option<syn::Block>,
}

/// A `mod name;` declaration: the files it can be read from, and whether it is
/// gated by exactly `#[cfg(test)]`.
pub struct DeclaredModule {
    pub candidates: Vec<String>,
    pub cfg_test_only: bool,
}

/// Everything the scan found.
pub struct Scan {
    pub units: Vec<Unit>,
    pub declared_modules: Vec<DeclaredModule>,
}

/// Why a source could not be scanned. A rule never runs over a half-read tree.
#[derive(Debug)]
pub enum ScanError {
    /// No file at all: a rule over nothing forbids nothing.
    NoSources,
    /// A file that does not parse as Rust.
    Parse { file: String, message: String },
    /// An item or associated item this scanner does not model.
    Unsupported { file: String, what: &'static str },
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSources => formatter.write_str("no source file was given"),
            Self::Parse { file, message } => write!(formatter, "{file} does not parse: {message}"),
            Self::Unsupported { file, what } => {
                write!(
                    formatter,
                    "{file} holds {what}, which the scanner does not model"
                )
            }
        }
    }
}

/// Scans `files`.
///
/// # Errors
/// [`ScanError`] for an empty list, an unparseable file or an unmodelled item.
pub fn scan(files: &[SourceFile]) -> Result<Scan, ScanError> {
    if files.is_empty() {
        return Err(ScanError::NoSources);
    }
    let mut result = Scan {
        units: Vec::new(),
        declared_modules: Vec::new(),
    };
    for file in files {
        let parsed = syn::parse_file(&file.text).map_err(|error| ScanError::Parse {
            file: file.path.clone(),
            message: error.to_string(),
        })?;
        let first_unit = result.units.len();
        let mut context = Context {
            file: &file.path,
            directory: module_directory(&file.path),
            result: &mut result,
        };
        if !parsed.attrs.is_empty() {
            context.push_tokens(
                "file attributes".to_owned(),
                Kind::FileAttributes,
                attribute_tokens(&parsed.attrs),
            );
        }
        context.items(&parsed.items)?;
        refuse_unfollowed_source(&file.path, &result.units[first_unit..])?;
    }
    Ok(result)
}

/// A scan reads the files it is given and follows `mod name;` to them. Two
/// things move code into a module without a file the scan can see: a `#[path]`
/// attribute (it can make a reviewed test-only file product code) and an
/// `include!` (it can read text that is not a `.rs` file). Both are refused
/// wherever they hide, as tokens: in an item, a function body, a macro body or
/// an attribute. `include_str!` and `include_bytes!` give a string and stay
/// allowed. The real tree uses neither, so there is no list (PS-615, SL-R615).
fn refuse_unfollowed_source(file: &str, units: &[Unit]) -> Result<(), ScanError> {
    for unit in units {
        let what = if has_path_attribute(&unit.tokens) {
            "a `#[path]` attribute (the module tree would not follow the files)"
        } else if has_use_of_include(&unit.tokens) {
            // `use std::include as source; source!(..)` is an `include!` under
            // another name, so no `use` may bring the macro in at all.
            "a `use` of `include` (a renamed `include!` is not scanned)"
        } else if has_include_macro(&unit.tokens) {
            "an `include!` macro (the text it reads is not scanned)"
        } else {
            continue;
        };
        return Err(ScanError::Unsupported {
            file: file.to_owned(),
            what,
        });
    }
    Ok(())
}

/// A `use` whose path holds `include`, at any depth: in a `use` item, in a
/// function body, in a macro body.
fn has_use_of_include(tokens: &[String]) -> bool {
    let mut index = 0;
    while let Some(offset) = tokens[index..].iter().position(|token| token == "use") {
        let start = index + offset + 1;
        let end = tokens[start..]
            .iter()
            .position(|token| token == ";")
            .map_or(tokens.len(), |at| start + at);
        if tokens[start..end].iter().any(|token| token == "include") {
            return true;
        }
        index = end;
    }
    false
}

/// `include ! (` : the macro, bare or behind any path.
fn has_include_macro(tokens: &[String]) -> bool {
    // Punctuation is one token per character: `include != x` is not a macro.
    tokens.windows(3).any(|window| {
        window[0] == "include" && window[1] == "!" && matches!(window[2].as_str(), "(" | "[" | "{")
    })
}

/// An attribute (`#[..]` or `#![..]`) that holds `path =` at any depth, so
/// `#[path = ".."]` and `#[cfg_attr(.., path = "..")]` are both found, in a
/// macro body too. A variable called `path` is not inside an attribute.
fn has_path_attribute(tokens: &[String]) -> bool {
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index] != "#" {
            index += 1;
            continue;
        }
        let mut open = index + 1;
        if tokens.get(open).is_some_and(|token| token == "!") {
            open += 1;
        }
        if tokens.get(open).is_none_or(|token| token != "[") {
            index += 1;
            continue;
        }
        let mut depth = 0_usize;
        for (offset, token) in tokens[open..].iter().enumerate() {
            match token.as_str() {
                "[" => depth += 1,
                "]" => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                "path"
                    if tokens
                        .get(open + offset + 1)
                        .is_some_and(|next| next == "=") =>
                {
                    return true;
                }
                _ => {}
            }
        }
        index = open;
    }
    false
}

/// The directory a `mod name;` of `path` is read from.
fn module_directory(path: &str) -> String {
    let (parent, file) = path.rsplit_once('/').unwrap_or(("", path));
    match file {
        "lib.rs" | "main.rs" | "mod.rs" => parent.to_owned(),
        _ => {
            let stem = file.strip_suffix(".rs").unwrap_or(file);
            if parent.is_empty() {
                stem.to_owned()
            } else {
                format!("{parent}/{stem}")
            }
        }
    }
}

struct Context<'a> {
    file: &'a str,
    directory: String,
    result: &'a mut Scan,
}

impl Context<'_> {
    fn push_tokens(&mut self, name: String, kind: Kind, tokens: Vec<String>) {
        self.result.units.push(Unit {
            file: self.file.to_owned(),
            name,
            kind,
            tokens,
            body: None,
        });
    }

    fn push(&mut self, name: String, kind: Kind, tokens: &impl ToTokens) {
        self.push_tokens(name, kind, flatten(tokens.to_token_stream()));
    }

    fn unsupported(&self, what: &'static str) -> ScanError {
        ScanError::Unsupported {
            file: self.file.to_owned(),
            what,
        }
    }

    fn items(&mut self, items: &[Item]) -> Result<(), ScanError> {
        for item in items {
            self.item(item)?;
        }
        Ok(())
    }

    fn item(&mut self, item: &Item) -> Result<(), ScanError> {
        match item {
            Item::Fn(function) => {
                self.result.units.push(Unit {
                    file: self.file.to_owned(),
                    name: function.sig.ident.to_string(),
                    kind: Kind::Function,
                    tokens: flatten(function.to_token_stream()),
                    body: Some((*function.block).clone()),
                });
            }
            Item::Impl(implementation) => self.implementation(implementation)?,
            Item::Mod(module) => self.module(module)?,
            Item::Struct(item) => self.push(format!("struct {}", item.ident), Kind::Struct, item),
            Item::Enum(item) => self.push(format!("enum {}", item.ident), Kind::Enum, item),
            Item::Union(item) => self.push(format!("union {}", item.ident), Kind::Union, item),
            Item::Type(item) => self.push(format!("type {}", item.ident), Kind::TypeAlias, item),
            Item::Const(item) => self.push(format!("const {}", item.ident), Kind::Const, item),
            Item::Static(item) => self.push(format!("static {}", item.ident), Kind::Static, item),
            Item::Trait(item) => self.push(format!("trait {}", item.ident), Kind::Trait, item),
            Item::TraitAlias(item) => {
                self.push(format!("trait {}", item.ident), Kind::TraitAlias, item);
            }
            Item::Use(item) => {
                let tokens = flatten(item.to_token_stream());
                self.push_tokens(readable(&tokens), Kind::Use, tokens);
            }
            Item::Macro(item) => {
                let name = item.ident.as_ref().map_or_else(
                    || format!("macro {}", path_text(&item.mac.path)),
                    |ident| format!("macro_rules {ident}"),
                );
                self.push(name, Kind::Macro, item);
            }
            Item::ExternCrate(item) => {
                self.push(
                    format!("extern crate {}", item.ident),
                    Kind::ExternCrate,
                    item,
                );
            }
            Item::ForeignMod(item) => {
                self.push("extern block".to_owned(), Kind::ForeignModule, item);
            }
            Item::Verbatim(_) => return Err(self.unsupported("verbatim item")),
            _ => return Err(self.unsupported("an item kind newer than this scanner")),
        }
        Ok(())
    }

    fn module(&mut self, module: &syn::ItemMod) -> Result<(), ScanError> {
        let name = module.ident.to_string();
        self.push_tokens(
            format!("mod {name}"),
            Kind::Module,
            attribute_tokens(&module.attrs),
        );
        let Some((_, items)) = &module.content else {
            self.result.declared_modules.push(DeclaredModule {
                candidates: vec![
                    format!("{}/{name}.rs", self.directory),
                    format!("{}/{name}/mod.rs", self.directory),
                ],
                cfg_test_only: is_exactly_cfg_test(&module.attrs),
            });
            return Ok(());
        };
        let outer = std::mem::take(&mut self.directory);
        self.directory = format!("{outer}/{name}");
        let inner = self.items(items);
        self.directory = outer;
        inner
    }

    fn implementation(&mut self, implementation: &syn::ItemImpl) -> Result<(), ScanError> {
        let self_type = compact(&implementation.self_ty.to_token_stream());
        let owner = implementation.trait_.as_ref().map_or_else(
            || self_type.clone(),
            |(_, path, _)| format!("<{self_type} as {}>", path_text(path)),
        );
        let mut header = implementation.generics.to_token_stream();
        header.extend(implementation.self_ty.to_token_stream());
        if let Some((_, path, _)) = &implementation.trait_ {
            header.extend(path.to_token_stream());
        }
        self.push_tokens(format!("impl {owner}"), Kind::ImplHeader, flatten(header));
        for member in &implementation.items {
            match member {
                ImplItem::Fn(function) => self.result.units.push(Unit {
                    file: self.file.to_owned(),
                    name: format!("{owner}::{}", function.sig.ident),
                    kind: Kind::Function,
                    tokens: flatten(function.to_token_stream()),
                    body: Some(function.block.clone()),
                }),
                ImplItem::Const(item) => {
                    self.push(format!("{owner}::{}", item.ident), Kind::ImplConst, item);
                }
                ImplItem::Type(item) => {
                    self.push(format!("{owner}::{}", item.ident), Kind::ImplType, item);
                }
                ImplItem::Macro(item) => {
                    self.push(format!("{owner}::macro"), Kind::ImplMacro, item);
                }
                ImplItem::Verbatim(_) => return Err(self.unsupported("verbatim impl item")),
                _ => return Err(self.unsupported("an impl item kind newer than this scanner")),
            }
        }
        Ok(())
    }
}

/// Whether the attributes hold exactly `#[cfg(test)]` and nothing that widens
/// it (`cfg(all(test, ..))`, `cfg(any(test, ..))`, `cfg(not(test))` are not it).
fn is_exactly_cfg_test(attrs: &[Attribute]) -> bool {
    let cfgs: Vec<&Attribute> = attrs
        .iter()
        .filter(|attribute| attribute.path().is_ident("cfg"))
        .collect();
    let [only] = cfgs.as_slice() else {
        return false;
    };
    only.meta
        .require_list()
        .is_ok_and(|list| compact(&list.tokens) == "test")
}

fn attribute_tokens(attrs: &[Attribute]) -> Vec<String> {
    let mut tokens = Vec::new();
    for attribute in attrs {
        tokens.extend(flatten(attribute.to_token_stream()));
    }
    tokens
}

fn path_text(path: &syn::Path) -> String {
    compact(&path.to_token_stream())
}

fn compact(stream: &TokenStream) -> String {
    stream.to_string().split_whitespace().collect()
}

/// The flat tokens of `stream` (see [`Unit::tokens`]).
pub fn flatten(stream: TokenStream) -> Vec<String> {
    let mut out = Vec::new();
    flatten_into(stream, &mut out);
    out
}

fn flatten_into(stream: TokenStream, out: &mut Vec<String>) {
    for tree in stream {
        match tree {
            // A raw identifier names the same thing: `r#Name` is `Name`.
            TokenTree::Ident(ident) => out.push(ident.to_string().replace("r#", "")),
            TokenTree::Punct(punct) => out.push(punct.as_char().to_string()),
            TokenTree::Literal(_) => out.push(LITERAL.to_owned()),
            TokenTree::Group(group) => {
                let (open, close) = match group.delimiter() {
                    Delimiter::Parenthesis => ("(", ")"),
                    Delimiter::Brace => ("{", "}"),
                    Delimiter::Bracket => ("[", "]"),
                    Delimiter::None => ("", ""),
                };
                if !open.is_empty() {
                    out.push(open.to_owned());
                }
                flatten_into(group.stream(), out);
                if !close.is_empty() {
                    out.push(close.to_owned());
                }
            }
        }
    }
}

/// The tokens as source text without the layout: a space only between two
/// words, so a `use` reads `pub use a::B as C` and stays one stable name for
/// the reviewed lists.
pub fn readable(tokens: &[String]) -> String {
    let is_word = |token: &str| {
        token
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
    };
    let mut text = String::new();
    let mut previous_word = false;
    for token in tokens {
        let word = is_word(token);
        if word && previous_word {
            text.push(' ');
        }
        text.push_str(token);
        previous_word = word;
    }
    text.trim_end_matches(';').to_owned()
}
