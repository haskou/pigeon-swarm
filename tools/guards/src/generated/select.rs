// SPDX-License-Identifier: AGPL-3.0-only
//! The two selectors of a generated block: every method of a type or trait
//! (`methods-of`) and everything a module defines (`module-surface`, or only
//! its functions for `module-functions`).
//!
//! An entry is always the public path of the item (clippy cannot resolve a
//! path through a private module) and one name per item is enough: clippy
//! resolves a path to the item, so a re-exported name reaches the same entry
//! (spike G1 part 1, rows M23a to M23c).

use super::corpus::Corpus;
use super::error::GenError;
use super::exclusions::{Row, exclusion_reason};
use super::rustdoc::{Doc, Item, Stability, ids};
use serde_json::Value;

mod reach;
mod selection;
mod surface;

pub use reach::Scope;
pub use selection::Selection;

/// What a list entry names; the spelling is the `kind` of `[[ban]]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    /// A free function.
    Function,
    /// An inherent associated function or method.
    Method,
    /// An item of a trait; banned for every implementor.
    TraitMethod,
    /// A struct, enum or union.
    Type,
}

impl EntryKind {
    /// The `kind` spelling of the ban list.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            EntryKind::Function => "function",
            EntryKind::Method => "method",
            EntryKind::TraitMethod => "trait-method",
            EntryKind::Type => "type",
        }
    }
}

/// One generated entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    /// The clippy path.
    pub path: String,
    /// What it names.
    pub kind: EntryKind,
}

/// How much of a module a `module-*` selector reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    /// Only the functions defined in the module.
    Functions,
    /// Functions, types with their methods, and traits of the module.
    Items,
    /// As `Items`, and every public submodule the same way.
    Recursive,
}

/// A stable `major.minor.patch`, the product's toolchain (stability bound).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u64, pub u64, pub u64);

impl Version {
    /// Parses `1.99.1`.
    ///
    /// # Errors
    /// If `text` is not three dot-separated numbers.
    pub fn parse(text: &str) -> Result<Version, GenError> {
        let parts: Vec<u64> = text
            .split('.')
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map_err(|_| {
                GenError::malformed(format!("`{text}` is not a version major.minor.patch"))
            })?;
        match parts.as_slice() {
            [major, minor, patch] => Ok(Version(*major, *minor, *patch)),
            _ => Err(GenError::malformed(format!(
                "`{text}` is not a version major.minor.patch"
            ))),
        }
    }
}

/// What a selector reads and the toolchain it must fit.
pub struct Selector<'a> {
    /// The documents.
    pub corpus: &'a Corpus,
    /// The stable compiler of `rust-toolchain.toml`: sysroot items newer than
    /// it, or unstable, are not callable and not listed (C6).
    pub bound: Version,
    /// The traits whose impls become no entry (see [`super::exclusions`]).
    pub exclusions: &'a [Row],
}

fn function_name(item: &Item) -> Option<&str> {
    (item.kind == "function")
        .then_some(item.name.as_deref())
        .flatten()
}

fn path_text(segments: &[String]) -> String {
    segments.join("::")
}

impl Selector<'_> {
    /// Whether the first stability record along `chain` allows the item on
    /// `bound`. A sysroot item with no record anywhere on its chain stops the
    /// run (C6); other crates carry no stability and always pass.
    fn allowed(&self, index: usize, doc: &Doc, chain: &[u64]) -> Result<bool, GenError> {
        if !self.corpus.is_sysroot(index) {
            return Ok(true);
        }
        for id in chain {
            match doc.item(*id).and_then(|item| item.stability.as_ref()) {
                Some(Stability::Unstable) => return Ok(false),
                Some(Stability::Stable(since)) => {
                    return Ok(
                        since != "CURRENT_RUSTC_VERSION" && Version::parse(since)? <= self.bound
                    );
                }
                None => {}
            }
        }
        Err(GenError::malformed(format!(
            "no stability record for item {} of `{}` or its parents: the filter cannot decide, so the run stops",
            chain.first().copied().unwrap_or_default(),
            doc.crate_name
        )))
    }

    /// The `doc(cfg)` predicates an item of the sysroot document exists under:
    /// its own and those of the modules of its definition path, for every
    /// item of `chain`. Empty for any other crate (its documents are per triple).
    fn conditions(&self, index: usize, doc: &Doc, chain: &[u64]) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        if !self.corpus.is_sysroot(index) {
            return found;
        }
        let mut note = |id: u64| {
            for predicate in doc.item(id).map(|item| &item.cfgs).into_iter().flatten() {
                if !found.contains(predicate) {
                    found.push(predicate.clone());
                }
            }
        };
        for id in chain {
            note(*id);
            let Some(path) = doc.paths.get(id).map(|info| &info.path) else {
                continue;
            };
            for length in 1..path.len() {
                if let Some(module) = doc.by_definition.get(&path[..length]) {
                    note(*module);
                }
            }
        }
        found
    }

    /// Adds `entry` when the stability filter lets the item of `chain` through.
    fn admit(
        &self,
        index: usize,
        doc: &Doc,
        chain: &[u64],
        entry: Entry,
        out: &mut Selection,
    ) -> Result<bool, GenError> {
        if !self.allowed(index, doc, chain)? {
            return Ok(false);
        }
        out.insert(entry, self.conditions(index, doc, chain));
        Ok(true)
    }

    /// Every method of the type or trait whose public path is `item_path` in
    /// document `index`.
    ///
    /// # Errors
    /// If the path names nothing, an alias, or something that has no methods,
    /// or a document cannot be read.
    pub fn methods_of(&self, index: usize, item_path: &[String]) -> Result<Selection, GenError> {
        let doc = self.corpus.doc(index)?;
        let id = Self::named(doc, item_path)?;
        let mut selection = Selection::default();
        self.add_item_methods(index, id, &mut selection)?;
        if selection.entries.is_empty() {
            return Err(GenError::malformed(format!(
                "`{}` has no listed method: an empty block would forbid nothing",
                path_text(item_path)
            )));
        }
        Ok(selection)
    }

    fn named(doc: &Doc, path: &[String]) -> Result<u64, GenError> {
        doc.names().by_path.get(path).copied().ok_or_else(|| {
            GenError::malformed(format!(
                "`{}` is not a public path of crate `{}` (an item re-exported from another crate is named by its defining crate)",
                path_text(path),
                doc.crate_name
            ))
        })
    }

    fn add_item_methods(&self, index: usize, id: u64, out: &mut Selection) -> Result<(), GenError> {
        let doc = self.corpus.doc(index)?;
        let item = doc
            .item(id)
            .ok_or_else(|| GenError::malformed(format!("item {id} is not in the index")))?;
        match item.kind.as_str() {
            "trait" => self.add_trait_methods(index, id, out),
            "struct" | "enum" | "union" => self.add_type_methods(index, id, out),
            "type_alias" => Err(GenError::malformed(format!(
                "`{}` is a type alias, which clippy does not resolve: name the defining item",
                item.name.clone().unwrap_or_default()
            ))),
            other => Err(GenError::malformed(format!(
                "a {other} has no methods to list"
            ))),
        }
    }

    fn add_trait_methods(
        &self,
        index: usize,
        id: u64,
        out: &mut Selection,
    ) -> Result<(), GenError> {
        let doc = self.corpus.doc(index)?;
        let Some(item) = doc.item(id) else {
            return Ok(());
        };
        let Some(trait_path) = doc.names().shortest.get(&id) else {
            // A trait that is not `pub` (std's `AsInner`) cannot be named or imported downstream. A trait with
            // no method has nothing to ban (a sealed marker). A `pub` trait with methods and without a public
            // path stops the run if a glob of another crate might name it.
            let has_methods = ids(&item.inner, "items", "trait")?
                .into_iter()
                .any(|function| doc.item(function).and_then(function_name).is_some());
            if !item.public || !has_methods || doc.external_globs.is_empty() {
                return Ok(());
            }
            return doc.public_path(id).map(|_| ());
        };
        for function in ids(&item.inner, "items", "trait")? {
            let Some(name) = doc.item(function).and_then(function_name) else {
                continue;
            };
            let entry = Entry {
                path: format!("{}::{name}", path_text(trait_path)),
                kind: EntryKind::TraitMethod,
            };
            self.admit(index, doc, &[function, id], entry, out)?;
        }
        Ok(())
    }

    fn add_type_methods(&self, index: usize, id: u64, out: &mut Selection) -> Result<(), GenError> {
        let doc = self.corpus.doc(index)?;
        let Some(item) = doc.item(id) else {
            return Ok(());
        };
        let type_path = path_text(doc.public_path(id)?);
        // (definition path of the trait, the document that holds it)
        let mut traits: Vec<(Vec<String>, Option<usize>)> = Vec::new();
        for impl_id in ids(&item.inner, "impls", "type")? {
            let Some(block) = doc.item(impl_id).filter(|block| block.kind == "impl") else {
                return Err(GenError::malformed(format!(
                    "impl {impl_id} is not in the index"
                )));
            };
            match block.inner.get("trait").filter(|value| !value.is_null()) {
                Some(trait_ref) => traits.push(self.trait_of(index, doc, trait_ref)?),
                None => self.add_inherent(index, id, &type_path, impl_id, out)?,
            }
        }
        if let Some(definition) = doc.paths.get(&id).map(|info| info.path.as_slice()) {
            for fact in self.corpus.impl_facts()? {
                if fact.type_home == index && fact.type_path == definition {
                    traits.push((fact.trait_path.clone(), fact.trait_home));
                }
            }
        }
        for (definition, home) in traits {
            self.add_trait_impl(&definition, home, out)?;
        }
        Ok(())
    }

    fn trait_of(
        &self,
        index: usize,
        doc: &Doc,
        trait_ref: &Value,
    ) -> Result<(Vec<String>, Option<usize>), GenError> {
        let trait_id = trait_ref
            .get("id")
            .and_then(Value::as_u64)
            .ok_or_else(|| GenError::malformed("an impl names its trait without an id"))?;
        let info = doc.paths.get(&trait_id).ok_or_else(|| {
            GenError::malformed(format!(
                "trait {trait_id} of `{}` has no path entry",
                doc.crate_name
            ))
        })?;
        Ok((
            info.path.clone(),
            self.corpus.resolve(index, info.crate_id)?,
        ))
    }

    fn add_inherent(
        &self,
        index: usize,
        type_id: u64,
        type_path: &str,
        impl_id: u64,
        out: &mut Selection,
    ) -> Result<(), GenError> {
        let doc = self.corpus.doc(index)?;
        let Some(block) = doc.item(impl_id) else {
            return Ok(());
        };
        for function in ids(&block.inner, "items", "impl")? {
            let Some(item) = doc.item(function).filter(|item| item.public) else {
                continue;
            };
            let Some(name) = function_name(item) else {
                continue;
            };
            let entry = Entry {
                path: format!("{type_path}::{name}"),
                kind: EntryKind::Method,
            };
            self.admit(index, doc, &[function, impl_id, type_id], entry, out)?;
        }
        Ok(())
    }

    fn add_trait_impl(
        &self,
        definition: &[String],
        home: Option<usize>,
        out: &mut Selection,
    ) -> Result<(), GenError> {
        let text = path_text(definition);
        if exclusion_reason(self.exclusions, &text).is_some() {
            out.excluded.insert(text);
            return Ok(());
        }
        let home = home.ok_or_else(|| {
            GenError::malformed(format!(
                "trait `{text}` lives in a crate that was not documented, so its methods cannot be listed"
            ))
        })?;
        let home_doc = self.corpus.doc(home)?;
        let id = home_doc
            .by_definition
            .get(definition)
            .copied()
            .ok_or_else(|| {
                GenError::malformed(format!(
                    "trait `{text}` is not in the document of its crate"
                ))
            })?;
        self.add_trait_methods(home, id, out)
    }
}
