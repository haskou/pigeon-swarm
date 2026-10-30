// SPDX-License-Identifier: AGPL-3.0-only
//! The two selectors that read signatures across a whole closure
//! (PS-793): `returning` ("every function that returns type T") and
//! `taking-bound` ("every function that takes a parameter bounded by
//! generator trait X").
//!
//! Both read the facts of [`crate::generated::scan`]: one pass over every
//! dependency document of the corpus, restricted to the packages of the
//! locked closure of a workspace member ([`Scope`]). Workspace crates are not
//! listed: their own source is linted by the bans these blocks feed.
//!
//! The entry is the path clippy resolves for the function: the public path of
//! a free function, `Type::method` for an inherent method, `Trait::method` for
//! a trait item (banned for every implementor, like the `methods-of` entries).

use super::{Entry, Selection, Selector, path_text};
use crate::generated::error::GenError;
use crate::generated::scan::{FnFact, Ident};
use std::collections::BTreeSet;

/// The packages whose documents a selector reads: the registry and git crates
/// of one locked closure, as `(package, version)`.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    packages: BTreeSet<(String, String)>,
}

impl Scope {
    /// The scope of the `name version source` lines of a closure table; the
    /// workspace crates (source `path`) are left out.
    #[must_use]
    pub fn from_lines(lines: &[String]) -> Scope {
        let packages = lines
            .iter()
            .filter_map(|line| {
                let mut parts = line.split(' ');
                let (name, version, source) = (parts.next()?, parts.next()?, parts.next()?);
                (source != "path").then(|| (name.to_owned(), version.to_owned()))
            })
            .collect();
        Scope { packages }
    }

    /// Whether the unit of `document` is a package of the scope.
    fn admits(&self, selector: &Selector<'_>, document: usize) -> bool {
        selector.corpus.unit(document).is_some_and(|unit| {
            self.packages
                .contains(&(unit.package.clone(), unit.version.clone()))
        })
    }

    /// Whether the scope holds `package` at `version`.
    #[must_use]
    pub fn holds(&self, package: &str, version: &str) -> bool {
        self.packages
            .contains(&(package.to_owned(), version.to_owned()))
    }
}

/// The sysroot crates that can name a type defined in `home`: `core` types
/// appear in the signatures of `core`, `alloc` and `std`; `std` types in `std`.
fn sysroot_readers(home: &str) -> &'static [&'static str] {
    match home {
        "core" => &["core", "alloc", "std"],
        "alloc" => &["alloc", "std"],
        "std" => &["std"],
        _ => &[],
    }
}

impl Selector<'_> {
    /// The identity of the item at `item_path` in document `index`.
    fn ident_at(&self, index: usize, item_path: &[String]) -> Result<Ident, GenError> {
        let doc = self.corpus.doc(index)?;
        let id = Self::named(doc, item_path)?;
        let info = doc.paths.get(&id).ok_or_else(|| {
            GenError::malformed(format!(
                "`{}` has no definition path in crate `{}`",
                path_text(item_path),
                doc.crate_name
            ))
        })?;
        Ok(Ident {
            home: Some(index),
            path: info.path.clone(),
        })
    }

    /// Every function of the scope, and of the sysroot crates that can name a
    /// type of `home`.
    fn functions_in(&self, scope: &Scope, home: usize) -> Result<Vec<FnFact>, GenError> {
        let mut found: Vec<FnFact> = self
            .corpus
            .facts()?
            .functions
            .iter()
            .filter(|function| scope.admits(self, function.document))
            .cloned()
            .collect();
        if self.corpus.is_sysroot(home) {
            let name = self.corpus.doc(home)?.crate_name.clone();
            for reader in sysroot_readers(&name) {
                let index = self.corpus.find(reader, "")?;
                found.extend(self.corpus.sysroot_facts(index)?.functions.clone());
            }
        }
        Ok(found)
    }

    /// What a function that no clippy path names is called in a message and in
    /// the reviewed list: `crate::Owner::name`, or `crate::name`, followed by
    /// ` for <type>` when it is a method of a trait implementation.
    fn unnamed_description(&self, function: &FnFact) -> String {
        let owner = self.corpus.doc(function.document).ok().and_then(|doc| {
            function
                .chain
                .iter()
                .filter_map(|id| doc.paths.get(id))
                .map(|info| info.path.join("::"))
                .next()
        });
        let name = format!(
            "{}::{}",
            owner.unwrap_or_else(|| "an unnamed owner".to_owned()),
            function.name
        );
        Self::implementor_key(&name, function)
    }

    /// The reviewed-list key of a trait-implementation method: the trait item
    /// followed by the implementing type, so a new implementor needs its own
    /// reviewed row (PS-793 r2).
    fn implementor_key(item: &str, function: &FnFact) -> String {
        match &function.self_type {
            Some(self_type) => format!("{item} for {self_type}"),
            None => item.to_owned(),
        }
    }

    /// Adds `function` to `out`. A function whose owner is defined in the
    /// crate is an entry under its public path, or else under its definition
    /// path: clippy resolves a path through private modules, and a private
    /// owner can still be reached through a type alias or an associated type
    /// (PS-793 r2). One whose owner has no definition path in the crate (an
    /// impl on a primitive or a foreign type) cannot be named: it goes to
    /// [`Selection::indirect`] for the reviewed list to decide.
    fn admit_function(&self, function: &FnFact, out: &mut Selection) -> Result<(), GenError> {
        let Some(path) = function.path.clone() else {
            out.indirect.insert(self.unnamed_description(function));
            return Ok(());
        };
        let entry = Entry {
            path,
            kind: function.kind,
        };
        let doc = self.corpus.doc(function.document)?;
        self.admit(function.document, doc, &function.chain, entry, out)?;
        Ok(())
    }

    /// Every function in the scope that returns type `item_path` of document
    /// `index`: the type may be anywhere in the return type (`Option<T>`,
    /// `impl Future<Output = T>`, behind an alias, as `Self` of an impl for it).
    /// A method of `impl Trait for Type` whose signature reaches `T` only through the
    /// impl's `Self` or associated types is not listed (its trait item is the
    /// entry): it goes to [`Selection::indirect`] for the reviewed list to
    /// decide.
    ///
    /// # Errors
    /// If the path names nothing, a function that matches has no clippy path,
    /// or a document has a shape the pass does not know.
    pub fn returning(
        &self,
        index: usize,
        item_path: &[String],
        scope: &Scope,
    ) -> Result<Selection, GenError> {
        let target = self.ident_at(index, item_path)?;
        let facts = self.corpus.facts()?;
        let functions = self.functions_in(scope, index)?;
        let returns = |function: &FnFact| facts.expand_aliases(&function.output).contains(&target);
        let mut selection = Selection::default();
        for function in functions
            .iter()
            .filter(|function| function.implements.is_none())
        {
            if returns(function) {
                self.admit_function(function, &mut selection)?;
            }
        }
        for function in functions
            .iter()
            .filter(|function| function.implements.is_some())
        {
            if !returns(function) {
                continue;
            }
            let Some(trait_ident) = &function.implements else {
                continue;
            };
            let declared = functions.iter().any(|other| {
                other.declared_in.as_ref() == Some(trait_ident)
                    && other.name == function.name
                    && returns(other)
            });
            if !declared {
                selection.indirect.insert(Self::implementor_key(
                    &format!("{}::{}", trait_ident.path.join("::"), function.name),
                    function,
                ));
            }
        }
        if selection.entries.is_empty() {
            return Err(GenError::malformed(format!(
                "no function of the scope returns `{}`: an empty block would forbid nothing",
                path_text(item_path)
            )));
        }
        Ok(selection)
    }

    /// Every function in the scope with a parameter bounded by the trait at
    /// `item_path` of document `index` or by a trait that has it as a
    /// supertrait (`R: CryptoRng` takes an `RngCore`): generic parameters with
    /// the bound written on them or in a `where` clause (also those of the
    /// impl or trait), `impl Trait` and `dyn Trait` parameters. The receiver
    /// is not a parameter. A method of `impl Trait for Type` with such a
    /// bound that its trait item does not have (`impl<R: RngCore> From<R> for
    /// X`) goes to [`Selection::indirect`] for the reviewed list to decide.
    ///
    /// # Errors
    /// As [`Selector::returning`].
    pub fn taking_bound(
        &self,
        index: usize,
        item_path: &[String],
        scope: &Scope,
    ) -> Result<Selection, GenError> {
        let target = self.ident_at(index, item_path)?;
        let facts = self.corpus.facts()?;
        let mut selection = Selection::default();
        let functions = self.functions_in(scope, index)?;
        let takes = |function: &FnFact| {
            function
                .parameter_bounds
                .iter()
                .any(|bound| facts.with_supertraits(bound).contains(&target))
        };
        for function in functions
            .iter()
            .filter(|function| function.implements.is_none())
        {
            if takes(function) {
                self.admit_function(function, &mut selection)?;
            }
        }
        for function in functions
            .iter()
            .filter(|function| function.implements.is_some())
        {
            let Some(trait_ident) = &function.implements else {
                continue;
            };
            let declared = functions.iter().any(|other| {
                other.declared_in.as_ref() == Some(trait_ident)
                    && other.name == function.name
                    && takes(other)
            });
            if takes(function) && !declared {
                selection.indirect.insert(Self::implementor_key(
                    &format!("{}::{}", trait_ident.path.join("::"), function.name),
                    function,
                ));
            }
        }
        if selection.entries.is_empty() {
            return Err(GenError::malformed(format!(
                "no function of the scope takes a `{}` bound: an empty block would forbid nothing",
                path_text(item_path)
            )));
        }
        Ok(selection)
    }
}

#[cfg(test)]
mod tests;
