// SPDX-License-Identifier: AGPL-3.0-only
//! One pass over a rustdoc document that keeps what the cross-document
//! selectors need (PS-793): every callable function with the types its
//! signature names, the supertraits of every trait, the type aliases, and the
//! trait impls a crate writes for a type of another crate (N11).
//!
//! A document is large, so the pass keeps identities and short texts only and
//! the document is dropped afterwards. An identity names an item by the
//! document that defines it and its definition path, so the same type is the
//! same identity in every document that refers to it.

use super::corpus::{Corpus, ImplFact};
use super::error::GenError;
use super::rustdoc::{Doc, ids};
use super::select::EntryKind;
use super::signature::{Named, bounds_of, supertraits_of};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// An item, named by the document that defines it and its definition path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ident {
    /// The document of the defining crate, `None` if that crate was not documented.
    pub home: Option<usize>,
    /// The definition path, crate name first.
    pub path: Vec<String>,
}

/// A callable function and what its signature names.
#[derive(Debug, Clone)]
pub struct FnFact {
    /// The document the function is written in.
    pub document: usize,
    /// What the clippy entry would name; `TraitMethod` for a trait item.
    pub kind: EntryKind,
    /// The public path clippy resolves, `None` when the owner has no public
    /// path in this document (an impl of a primitive type, for instance).
    pub path: Option<String>,
    /// The method name.
    pub name: String,
    /// The items the return type names, with `Self` and `Self::Name` replaced
    /// by what the impl says. Aliases are not expanded.
    pub output: Vec<Ident>,
    /// The traits that bound the generic parameters and the `impl Trait` and
    /// `dyn Trait` parameters, receiver excluded.
    pub parameter_bounds: Vec<Ident>,
    /// For a method of `impl Trait for Type`: the trait. Such a method is
    /// reached through the trait's own item, never by a path of its own.
    pub implements: Option<Ident>,
    /// For an item of a trait declaration: the trait.
    pub declared_in: Option<Ident>,
    /// For a method of `impl Trait for Type`: the definition path of `Type`
    /// (or what kind of type it is), so a reviewed row names the implementor.
    pub self_type: Option<String>,
    /// The ids of the function, its owner and the owner's type, for the
    /// stability and `cfg` lookups of sysroot documents.
    pub chain: Vec<u64>,
}

/// What a pass over one document found.
#[derive(Debug, Default)]
pub struct DocFacts {
    /// The callable functions.
    pub functions: Vec<FnFact>,
    /// `trait -> its supertraits`.
    pub supertraits: Vec<(Ident, Vec<Ident>)>,
    /// `alias -> the items its target names`.
    pub aliases: Vec<(Ident, Vec<Ident>)>,
    /// Trait impls written here for a type of another document.
    pub impls: Vec<ImplFact>,
}

/// The merged facts of several documents.
#[derive(Debug, Default)]
pub struct Facts {
    /// The callable functions.
    pub functions: Vec<FnFact>,
    /// `trait -> its supertraits`.
    pub supertraits: BTreeMap<Ident, Vec<Ident>>,
    /// `alias -> the items its target names`.
    pub aliases: BTreeMap<Ident, Vec<Ident>>,
    /// Trait impls written for a type of another document.
    pub impls: Vec<ImplFact>,
}

impl Facts {
    /// Adds the facts of one document.
    pub fn merge(&mut self, found: DocFacts) {
        self.functions.extend(found.functions);
        self.supertraits.extend(found.supertraits);
        self.aliases.extend(found.aliases);
        self.impls.extend(found.impls);
    }

    /// `start` and everything it names through type aliases, transitively.
    #[must_use]
    pub fn expand_aliases(&self, start: &[Ident]) -> BTreeSet<Ident> {
        let mut seen: BTreeSet<Ident> = BTreeSet::new();
        let mut stack: Vec<&Ident> = start.iter().collect();
        while let Some(next) = stack.pop() {
            if !seen.insert(next.clone()) {
                continue;
            }
            if let Some(targets) = self.aliases.get(next) {
                stack.extend(targets);
            }
        }
        seen
    }

    /// `start` and all its supertraits, transitively.
    #[must_use]
    pub fn with_supertraits(&self, start: &Ident) -> BTreeSet<Ident> {
        let mut seen: BTreeSet<Ident> = BTreeSet::new();
        let mut stack = vec![start];
        while let Some(next) = stack.pop() {
            if !seen.insert(next.clone()) {
                continue;
            }
            if let Some(parents) = self.supertraits.get(next) {
                stack.extend(parents);
            }
        }
        seen
    }
}

/// How the owner of a function is reached, for its path.
enum Owner {
    /// A free function.
    Free,
    /// An inherent impl for the type with this id.
    Inherent { type_id: Option<u64> },
    /// A trait item.
    Trait { trait_id: u64 },
    /// An item of `impl Trait for Type`.
    TraitImpl,
}

struct Scan<'a> {
    corpus: &'a Corpus,
    source: usize,
    doc: &'a Doc,
}

impl Scan<'_> {
    fn ident(&self, id: u64) -> Option<Ident> {
        let info = self.doc.paths.get(&id)?;
        Some(Ident {
            home: self
                .corpus
                .resolve_from(self.source, self.doc, info.crate_id),
            path: info.path.clone(),
        })
    }

    /// The implementing type of an impl as a reviewed row names it: paths are
    /// definition paths, generic arguments follow, `&T` and tuples keep their
    /// shape, and a type the renderer does not know is its JSON kind.
    fn describe(&self, ty: &Value) -> String {
        if let Some(name) = ty.get("generic").and_then(Value::as_str) {
            return format!("generic {name}");
        }
        if let Some(name) = ty.get("primitive").and_then(Value::as_str) {
            return name.to_owned();
        }
        if let Some(path) = ty.get("resolved_path") {
            return self.describe_path(path);
        }
        if let Some(reference) = ty.get("borrowed_ref") {
            let mutable = reference.get("is_mutable").and_then(Value::as_bool) == Some(true);
            let inner = reference
                .get("type")
                .map_or_else(String::new, |t| self.describe(t));
            return format!("&{}{inner}", if mutable { "mut " } else { "" });
        }
        for (key, open, close) in [("tuple", "(", ")"), ("slice", "[", "]")] {
            if let Some(inner) = ty.get(key) {
                let parts: Vec<String> = inner.as_array().map_or_else(
                    || vec![self.describe(inner)],
                    |all| all.iter().map(|t| self.describe(t)).collect(),
                );
                return format!("{open}{}{close}", parts.join(", "));
            }
        }
        ty.as_object()
            .and_then(|object| object.keys().next().cloned())
            .or_else(|| ty.as_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".to_owned())
    }

    fn describe_path(&self, path: &Value) -> String {
        let name = path
            .get("id")
            .and_then(Value::as_u64)
            .and_then(|id| self.ident(id))
            .map_or_else(
                || {
                    path.get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned()
                },
                |ident| ident.path.join("::"),
            );
        let arguments: Vec<String> = path
            .get("args")
            .and_then(|args| args.get("angle_bracketed"))
            .and_then(|args| args.get("args"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|argument| argument.get("type"))
            .map(|ty| self.describe(ty))
            .collect();
        if arguments.is_empty() {
            name
        } else {
            format!("{name}<{}>", arguments.join(", "))
        }
    }

    fn idents(&self, named: &Named) -> Vec<Ident> {
        let mut found: Vec<Ident> = named
            .items
            .iter()
            .chain(&named.bounds)
            .filter_map(|id| self.ident(*id))
            .collect();
        found.sort();
        found.dedup();
        found
    }

    fn public_path(&self, id: u64) -> Option<String> {
        self.doc
            .names()
            .shortest
            .get(&id)
            .map(|path| path.join("::"))
    }

    /// The path clippy resolves for `id`: the shortest public path, or the
    /// definition path when the item is reachable only through a public type
    /// alias or an associated type (`pub type Clock = imp::Clock`). Clippy
    /// resolves a definition path through private modules, but not through a
    /// type alias (the stable-clippy fixture `alias_reach` proves both), so
    /// the definition path is the one entry that bans every route to the item.
    fn entry_path(&self, id: u64) -> Option<String> {
        self.public_path(id).or_else(|| {
            self.doc
                .paths
                .get(&id)
                .filter(|info| info.crate_id == 0)
                .map(|info| info.path.join("::"))
        })
    }
}

fn impl_context(doc: &Doc, body: &Value) -> Result<BTreeMap<String, Value>, GenError> {
    let mut assoc = BTreeMap::new();
    for id in ids(body, "items", "impl")? {
        let Some(item) = doc.item(id).filter(|item| item.kind == "assoc_type") else {
            continue;
        };
        let (Some(name), Some(ty)) = (
            item.name.clone(),
            item.inner.get("type").filter(|ty| !ty.is_null()),
        ) else {
            continue;
        };
        assoc.insert(name, ty.clone());
    }
    Ok(assoc)
}

/// What a function's own record and its owner say.
struct Surroundings<'a> {
    owner: Owner,
    self_type: Option<&'a Value>,
    assoc: &'a BTreeMap<String, Value>,
    owner_generics: Option<&'a Value>,
    implements: Option<Ident>,
    declared_in: Option<Ident>,
    chain_tail: Vec<u64>,
    self_name: Option<String>,
}

impl Scan<'_> {
    fn function(&self, id: u64, around: &Surroundings<'_>) -> Result<Option<FnFact>, GenError> {
        let Some(item) = self.doc.item(id).filter(|item| item.kind == "function") else {
            return Ok(None);
        };
        let Some(name) = item.name.clone() else {
            return Ok(None);
        };
        let (kind, path) = match &around.owner {
            Owner::Free => (EntryKind::Function, self.entry_path(id)),
            Owner::Inherent { type_id } => (
                EntryKind::Method,
                type_id
                    .and_then(|type_id| self.entry_path(type_id))
                    .map(|owner| format!("{owner}::{name}")),
            ),
            Owner::Trait { trait_id } => (
                EntryKind::TraitMethod,
                self.entry_path(*trait_id)
                    .map(|owner| format!("{owner}::{name}")),
            ),
            Owner::TraitImpl => (EntryKind::TraitMethod, None),
        };
        let signature = item
            .inner
            .get("sig")
            .ok_or_else(|| GenError::malformed(format!("function `{name}`: no sig")))?;
        let mut returned = Named::default();
        if let Some(output) = signature.get("output").filter(|output| !output.is_null()) {
            returned.add_type(output)?;
        }
        let mut output = self.idents(&returned);
        if let Some(self_type) = around.self_type {
            if returned.generics.iter().any(|generic| generic == "Self") {
                let mut named = Named::default();
                named.add_type(self_type)?;
                output.extend(self.idents(&named));
            }
            for projection in &returned.projections {
                if let Some(ty) = around.assoc.get(projection) {
                    let mut named = Named::default();
                    named.add_type(ty)?;
                    output.extend(self.idents(&named));
                }
            }
        }
        output.sort();
        output.dedup();
        let mut chain = vec![id];
        chain.extend(&around.chain_tail);
        Ok(Some(FnFact {
            document: self.source,
            kind,
            path,
            name,
            output,
            parameter_bounds: self.parameter_bounds(&item.inner, signature, around)?,
            implements: around.implements.clone(),
            declared_in: around.declared_in.clone(),
            self_type: around.self_name.clone(),
            chain,
        }))
    }

    fn parameter_bounds(
        &self,
        body: &Value,
        signature: &Value,
        around: &Surroundings<'_>,
    ) -> Result<Vec<Ident>, GenError> {
        let mut table = match body.get("generics") {
            Some(generics) => bounds_of(generics)?,
            None => BTreeMap::new(),
        };
        if let Some(generics) = around.owner_generics {
            for (name, bounds) in bounds_of(generics)? {
                table.entry(name).or_default().extend(bounds);
            }
        }
        let mut found: BTreeSet<Ident> = BTreeSet::new();
        for input in signature
            .get("inputs")
            .and_then(Value::as_array)
            .ok_or_else(|| GenError::malformed("function: `inputs` is not an array"))?
        {
            if input.get(0).and_then(Value::as_str) == Some("self") {
                continue;
            }
            let mut named = Named::default();
            named.add_type(
                input
                    .get(1)
                    .ok_or_else(|| GenError::malformed("function: an input without a type"))?,
            )?;
            for generic in named.generics.iter().filter(|generic| *generic != "Self") {
                for bound in table.get(generic).into_iter().flatten() {
                    found.extend(self.ident(*bound));
                }
            }
            found.extend(named.bounds.iter().filter_map(|bound| self.ident(*bound)));
        }
        Ok(found.into_iter().collect())
    }
}

/// Reads one document.
///
/// # Errors
/// On a shape of the JSON the reader does not know.
pub(super) fn scan_document(
    corpus: &Corpus,
    source: usize,
    doc: &Doc,
) -> Result<DocFacts, GenError> {
    let scan = Scan {
        corpus,
        source,
        doc,
    };
    let mut found = DocFacts::default();
    let mut owned: BTreeSet<u64> = BTreeSet::new();
    for (id, item) in &doc.items {
        match item.kind.as_str() {
            "impl" => scan.impl_block(*id, &item.inner, &mut owned, &mut found)?,
            "trait" => scan.trait_block(*id, item.public, &item.inner, &mut owned, &mut found)?,
            "type_alias" => {
                let (Some(ident), Some(target)) = (scan.ident(*id), item.inner.get("type")) else {
                    continue;
                };
                let mut named = Named::default();
                named.add_type(target)?;
                found.aliases.push((ident, scan.idents(&named)));
            }
            _ => {}
        }
    }
    let empty = BTreeMap::new();
    for (id, item) in &doc.items {
        if item.kind != "function" || !item.public || owned.contains(id) {
            continue;
        }
        let around = Surroundings {
            owner: Owner::Free,
            self_type: None,
            assoc: &empty,
            owner_generics: None,
            implements: None,
            declared_in: None,
            chain_tail: Vec::new(),
            self_name: None,
        };
        found.functions.extend(scan.function(*id, &around)?);
    }
    Ok(found)
}

impl Scan<'_> {
    fn trait_block(
        &self,
        id: u64,
        public: bool,
        body: &Value,
        owned: &mut BTreeSet<u64>,
        found: &mut DocFacts,
    ) -> Result<(), GenError> {
        let items = ids(body, "items", "trait")?;
        owned.extend(&items);
        let Some(ident) = self.ident(id) else {
            return Ok(());
        };
        let parents: Vec<Ident> = supertraits_of(body)?
            .into_iter()
            .filter_map(|parent| self.ident(parent))
            .collect();
        found.supertraits.push((ident.clone(), parents));
        if !public {
            return Ok(());
        }
        let assoc = BTreeMap::new();
        let around = Surroundings {
            owner: Owner::Trait { trait_id: id },
            self_type: None,
            assoc: &assoc,
            owner_generics: body.get("generics"),
            implements: None,
            declared_in: Some(ident),
            chain_tail: vec![id],
            self_name: None,
        };
        for function in items {
            found.functions.extend(self.function(function, &around)?);
        }
        Ok(())
    }

    fn impl_block(
        &self,
        id: u64,
        body: &Value,
        owned: &mut BTreeSet<u64>,
        found: &mut DocFacts,
    ) -> Result<(), GenError> {
        let items = ids(body, "items", "impl")?;
        owned.extend(&items);
        let for_type = body
            .get("for")
            .ok_or_else(|| GenError::malformed(format!("impl {id}: no `for`")))?;
        let for_id = for_type
            .get("resolved_path")
            .and_then(|path| path.get("id"))
            .and_then(Value::as_u64);
        let assoc = impl_context(self.doc, body)?;
        let chain_tail: Vec<u64> = std::iter::once(id).chain(for_id).collect();
        let trait_ref = body.get("trait").filter(|value| !value.is_null());
        if let Some(trait_ref) = trait_ref {
            self.trait_impl(for_id, trait_ref, found);
            // Blanket and synthetic impls are listed once per type by rustdoc and add
            // no signature of their own.
            let derived = body
                .get("blanket_impl")
                .is_some_and(|value| !value.is_null())
                || body.get("is_synthetic").and_then(Value::as_bool) == Some(true);
            let implements = trait_ref
                .get("id")
                .and_then(Value::as_u64)
                .and_then(|trait_id| self.ident(trait_id));
            if derived || implements.is_none() {
                return Ok(());
            }
            let around = Surroundings {
                owner: Owner::TraitImpl,
                self_type: Some(for_type),
                assoc: &assoc,
                owner_generics: body.get("generics"),
                implements,
                declared_in: None,
                chain_tail,
                self_name: Some(self.describe(for_type)),
            };
            for function in items {
                found.functions.extend(self.function(function, &around)?);
            }
            return Ok(());
        }
        let around = Surroundings {
            owner: Owner::Inherent {
                type_id: for_id.filter(|id| self.doc.item(*id).is_some()),
            },
            self_type: Some(for_type),
            assoc: &assoc,
            owner_generics: body.get("generics"),
            implements: None,
            declared_in: None,
            chain_tail,
            self_name: None,
        };
        for function in items {
            if self.doc.item(function).is_some_and(|item| item.public) {
                found.functions.extend(self.function(function, &around)?);
            }
        }
        Ok(())
    }

    /// A trait impl: the fact for a foreign type (N11).
    fn trait_impl(&self, for_id: Option<u64>, trait_ref: &Value, found: &mut DocFacts) {
        let Some(trait_id) = trait_ref.get("id").and_then(Value::as_u64) else {
            return;
        };
        let (Some(type_info), Some(trait_info)) = (
            for_id.and_then(|id| self.doc.paths.get(&id)),
            self.doc.paths.get(&trait_id),
        ) else {
            return;
        };
        let Some(type_home) = self
            .corpus
            .resolve_from(self.source, self.doc, type_info.crate_id)
            .filter(|home| *home != self.source)
        else {
            return;
        };
        found.impls.push(ImplFact {
            source: self.source,
            type_home,
            type_path: type_info.path.clone(),
            trait_home: self
                .corpus
                .resolve_from(self.source, self.doc, trait_info.crate_id),
            trait_path: trait_info.path.clone(),
        });
    }
}
