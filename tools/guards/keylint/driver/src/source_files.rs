// SPDX-License-Identifier: AGPL-3.0-only
//! The parser pass over `crates/crypto/src/keys` (PS-796 criterion 11, SL-PS785-rescope amendments a, b).
//!
//! Every `.rs` file of the folder is read with the compiler's own parser, loaded by a unit or not and
//! whatever its `cfg`, and two things are taken from the syntax:
//!
//! - every `cfg(...)`, `cfg_attr(...)` and `cfg!(...)` (on any node, inside macro arguments and in the
//!   bodies of `macro_rules!`) must stay in the closed set of [`pigeon_keylint_support::cfg_rules`];
//!   `pigeon_keys_audit` may appear only in the one `#![cfg_attr(not(pigeon_keys_audit), allow(...))]`
//!   at the top of `keys/mod.rs`, and `cfg_select!` is refused because its arms are not attributes;
//! - the adapter defines no macro (criterion 16): `macro_rules!` and `macro` items are errors wherever
//!   the parser finds them, in every `cfg` branch, and so are the tokens `macro_rules` and `macro` in any
//!   token stream (attribute and macro arguments, bodies of other macros). A macro written in the adapter
//!   can split a `cfg` identifier from its group and join them again at the call, which no reading of the
//!   macro body or of the call can see; a class rule, not a list of those shapes;
//! - every macro invocation (bang macro, derive or attribute macro) is listed with its position, so the
//!   run can check that the expansion data of the analysed units accounts for each one
//!   ([`pigeon_keylint_support::coverage::adapter_site_problems`]). A hole in the compiler's data then
//!   fails closed instead of hiding an invocation.

use crate::keys::Reporter;
use crate::scope::Scope;
use pigeon_keylint_support::cfg_rules::{self, Follower, Predicate};
use rustc_ast::token::{Delimiter, TokenKind};
use rustc_ast::tokenstream::{TokenStream, TokenTree};
use rustc_ast::visit::{self, Visitor};
use rustc_ast::{AttrArgs, AttrKind, Attribute, Item, ItemKind, MacCall};
use rustc_ast_pretty::pprust;
use rustc_middle::ty::TyCtxt;
use rustc_parse::lexer::StripTokens;
use rustc_span::{Span, Symbol};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The attributes that are macros although the compiler lists them as built in.
const BUILTIN_MACRO_ATTRIBUTES: [&str; 6] = [
    "derive",
    "test",
    "bench",
    "test_case",
    "global_allocator",
    "cfg_eval",
];

/// The first path segments of tool attributes (`#[rustfmt::skip]`, `#[clippy::...]`).
const TOOLS: [&str; 6] = [
    "rustfmt",
    "clippy",
    "rustdoc",
    "miri",
    "rust_analyzer",
    "diagnostic",
];

/// What the pass found: the invocation positions, to be matched with the expansions.
pub struct Parsed {
    /// `file:offset` of every macro invocation in every file.
    pub sites: BTreeSet<String>,
}

/// Parses the files of the adapter folder and applies the cfg rules.
pub fn scan<'tcx>(tcx: TyCtxt<'tcx>, scope: &Scope, reporter: &mut Reporter<'tcx>) -> Parsed {
    let mut parsed = Parsed {
        sites: BTreeSet::new(),
    };
    let Some(directory) = scope.directory() else {
        return parsed;
    };
    let files = match source_files(directory) {
        Ok(files) => files,
        Err(message) => {
            reporter.fatal(format!(
                "keylint: cannot list the files of src/keys: {message}"
            ));
            return parsed;
        }
    };
    let mut gates = 0_u32;
    for file in files {
        let krate = match parse(tcx, &file) {
            Ok(krate) => krate,
            Err(message) => {
                reporter.fatal(format!("keylint: {message}"));
                continue;
            }
        };
        let is_module_root = file.file_name().is_some_and(|name| name == "mod.rs")
            && file.parent() == Some(directory);
        let mut walker = Walker {
            tcx,
            scope,
            reporter,
            sites: &mut parsed.sites,
        };
        for attribute in &krate.attrs {
            if is_module_root && Walker::is_gate(attribute) {
                gates += 1;
            } else {
                walker.attribute(attribute);
            }
        }
        for item in &krate.items {
            walker.visit_item(item);
        }
    }
    if gates != 1 {
        reporter.fatal(format!("keylint: src/keys/mod.rs must carry the audit gate `#![cfg_attr(not({}), allow(clippy::disallowed_types, clippy::disallowed_methods, reason = \"...\"))]` exactly once at its top, found {gates}", cfg_rules::AUDIT_ATOM));
    }
    parsed
}

/// Parses one file of the adapter as a module root, without loading its submodules.
fn parse(tcx: TyCtxt<'_>, file: &Path) -> Result<rustc_ast::Crate, String> {
    let psess = &tcx.sess.psess;
    let mut parser = rustc_parse::new_parser_from_file(psess, file, StripTokens::Nothing, None)
        .map_err(|diagnostics| {
            let count = diagnostics.len();
            for diagnostic in diagnostics {
                diagnostic.emit();
            }
            format!("{} cannot be parsed ({count} errors)", file.display())
        })?;
    parser.parse_crate_mod().map_err(|diagnostic| {
        diagnostic.emit();
        format!("{} cannot be parsed", file.display())
    })
}

/// Every `.rs` file below `directory`, sorted; a symbolic link or an entry that is neither a file nor
/// a folder is an error (the digest refuses them too, this keeps the two reads the same).
fn source_files(directory: &Path) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(folder) = pending.pop() {
        let entries =
            fs::read_dir(&folder).map_err(|error| format!("{}: {error}", folder.display()))?;
        for entry in entries {
            let entry = entry.map_err(|error| format!("{}: {error}", folder.display()))?;
            let path = entry.path();
            let kind = fs::symlink_metadata(&path)
                .map_err(|error| format!("{}: {error}", path.display()))?
                .file_type();
            if kind.is_symlink() {
                return Err(format!("{} is a symbolic link", path.display()));
            } else if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file() {
                if path.extension().is_some_and(|extension| extension == "rs") {
                    found.push(path);
                }
            } else {
                return Err(format!("{} is not a file or a folder", path.display()));
            }
        }
    }
    found.sort();
    Ok(found)
}

struct Walker<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    scope: &'a Scope,
    reporter: &'a mut Reporter<'tcx>,
    sites: &'a mut BTreeSet<String>,
}

/// The last segment of an attribute or macro path.
fn last_segment(path: &rustc_ast::Path) -> Symbol {
    path.segments
        .last()
        .map_or(Symbol::intern(""), |segment| segment.ident.name)
}

impl Walker<'_, '_> {
    fn record(&mut self, span: Span) {
        if let Some(site) = self.scope.site(self.tcx, span) {
            self.sites.insert(site);
        }
    }

    fn error(&mut self, span: Span, message: &str) {
        self.reporter.error(span, format!("keylint: {message}"));
    }

    /// True for `#![cfg_attr(not(pigeon_keys_audit), allow(<the two lints>, reason = "..."))]`.
    fn is_gate(attribute: &Attribute) -> bool {
        let AttrKind::Normal(normal) = &attribute.kind else {
            return false;
        };
        if last_segment(&normal.item.path).as_str() != "cfg_attr" {
            return false;
        }
        let AttrArgs::Delimited(arguments) = &normal.item.args else {
            return false;
        };
        let text = pprust::tts_to_string(&arguments.tokens);
        let parts = cfg_rules::split_top_level(&text);
        let [predicate, allow] = parts.as_slice() else {
            return false;
        };
        cfg_rules::is_audit_gate(&cfg_rules::parse(predicate)) && cfg_rules::is_gate_allow(allow)
    }

    fn judge(&mut self, span: Span, predicate: &str) {
        let parsed: Predicate = cfg_rules::parse(predicate);
        for problem in cfg_rules::problems(&parsed) {
            self.error(span, &problem);
        }
    }

    fn attribute(&mut self, attribute: &Attribute) {
        let AttrKind::Normal(normal) = &attribute.kind else {
            return;
        };
        let path = &normal.item.path;
        let name = last_segment(path);
        let tokens = match &normal.item.args {
            AttrArgs::Delimited(arguments) => Some(&arguments.tokens),
            AttrArgs::Empty | AttrArgs::Eq { .. } => None,
        };
        match (name.as_str(), tokens) {
            ("cfg", Some(tokens)) => self.judge(attribute.span, &pprust::tts_to_string(tokens)),
            ("cfg_attr", Some(tokens)) => {
                let text = pprust::tts_to_string(tokens);
                self.judge(attribute.span, cfg_rules::split_top_level(&text)[0]);
            }
            _ => {}
        }
        if let Some(tokens) = tokens {
            self.tokens(tokens);
        }
        if is_macro_attribute(path) {
            self.record(attribute.span);
        }
    }

    /// Finds `cfg(...)`, `cfg_attr(...)`, `cfg!(...)` and `cfg_select` in token trees, recursively.
    fn tokens(&mut self, stream: &TokenStream) {
        let trees: Vec<&TokenTree> = stream.iter().collect();
        for (index, tree) in trees.iter().enumerate() {
            match tree {
                TokenTree::Delimited(_, _, _, inner) => self.tokens(inner),
                TokenTree::Token(token, _) => {
                    let TokenKind::Ident(name, _) = token.kind else {
                        continue;
                    };
                    match name.as_str() {
                        "macro_rules" | "macro" => self.error(token.span, "the token `macro_rules`/`macro` in a token stream of src/keys is refused: the adapter defines no macro"),
                        "cfg_select" => self.error(token.span, "`cfg_select!` in src/keys is refused: its arms are cfg predicates the lint cannot read"),
                        "cfg" | "cfg_attr" => {
                            self.cfg_group(&trees, index, name.as_str(), token.span);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// The rule for the identifier `cfg` or `cfg_attr` at `trees[index]`: a readable group must follow
    /// (`cfg_rules::follower_problem`), and its predicate must be in the closed set.
    fn cfg_group(&mut self, trees: &[&TokenTree], index: usize, name: &str, name_span: Span) {
        let after = &trees[index + 1..];
        let (follower, group) = match after {
            [
                TokenTree::Delimited(span, _, Delimiter::Parenthesis, inner),
                ..,
            ] => (Follower::ParenthesisGroup, Some((span.open, inner))),
            [
                TokenTree::Token(bang, _),
                TokenTree::Delimited(span, _, Delimiter::Parenthesis, inner),
                ..,
            ] if bang.kind == TokenKind::Bang => {
                (Follower::BangThenParenthesisGroup, Some((span.open, inner)))
            }
            [] => (Follower::End, None),
            [TokenTree::Token(_, _) | TokenTree::Delimited(..), ..] => (Follower::Other, None),
        };
        if let Some(problem) = cfg_rules::follower_problem(name, follower) {
            self.error(name_span, &problem);
            return;
        }
        let Some((span, group)) = group else {
            return;
        };
        let text = pprust::tts_to_string(group);
        let predicate = if name == "cfg_attr" {
            cfg_rules::split_top_level(&text)[0].to_owned()
        } else {
            text
        };
        self.judge(span, &predicate);
    }

    /// The attributes written in a `macro_rules!` body or matcher: `#[...]` and `#![...]` whose path
    /// starts with `$` are errors, in every nested group.
    fn body_attributes(&mut self, stream: &TokenStream) {
        let trees: Vec<&TokenTree> = stream.iter().collect();
        for (index, tree) in trees.iter().enumerate() {
            let TokenTree::Delimited(span, _, delimiter, inner) = tree else {
                continue;
            };
            self.body_attributes(inner);
            if *delimiter != Delimiter::Bracket || !Self::follows_pound(&trees[..index]) {
                continue;
            }
            let starts_with_dollar = matches!(
                inner.iter().next(),
                Some(TokenTree::Token(token, _)) if token.kind == TokenKind::Dollar
            );
            if let Some(problem) = cfg_rules::body_attribute_problem(starts_with_dollar) {
                self.error(span.open, &problem);
            }
        }
    }

    /// True when the trees before a `[...]` group end in `#` or `#!`.
    fn follows_pound(before: &[&TokenTree]) -> bool {
        let is = |tree: Option<&&TokenTree>, kind: TokenKind| matches!(tree, Some(TokenTree::Token(token, _)) if token.kind == kind);
        match before {
            [.., pound, bang] if is(Some(bang), TokenKind::Bang) => {
                is(Some(pound), TokenKind::Pound)
            }
            [.., pound] => is(Some(pound), TokenKind::Pound),
            [] => false,
        }
    }
}

/// True when the attribute is expanded by a macro: a built-in macro attribute, or a path the compiler
/// does not know as a plain attribute or a tool.
fn is_macro_attribute(path: &rustc_ast::Path) -> bool {
    let segments: Vec<&str> = path
        .segments
        .iter()
        .map(|s| s.ident.name.as_str())
        .collect();
    match segments.as_slice() {
        [name] => {
            BUILTIN_MACRO_ATTRIBUTES.contains(name)
                || !rustc_feature::is_builtin_attr_name(Symbol::intern(name))
        }
        [first, ..] => !TOOLS.contains(first),
        [] => false,
    }
}

impl<'ast> Visitor<'ast> for Walker<'_, '_> {
    fn visit_attribute(&mut self, attribute: &'ast Attribute) {
        self.attribute(attribute);
    }

    fn visit_mac_call(&mut self, call: &'ast MacCall) {
        let span = call.span();
        self.record(span);
        let name = last_segment(&call.path);
        if name.as_str() == "cfg" {
            self.judge(span, &pprust::tts_to_string(&call.args.tokens));
        }
        self.tokens(&call.args.tokens);
        visit::walk_mac(self, call);
    }

    fn visit_item(&mut self, item: &'ast Item) {
        if let ItemKind::MacroDef(ident, definition) = &item.kind {
            self.error(
                ident.span,
                "src/keys may define no macro (`macro_rules!` or `macro`): a macro of the adapter can rebuild a cfg predicate the lint cannot read",
            );
            self.tokens(&definition.body.tokens);
            self.body_attributes(&definition.body.tokens);
        }
        visit::walk_item(self, item);
    }
}
