// SPDX-License-Identifier: AGPL-3.0-only
//! The module forms of the selectors (`module-functions`, `module-items`,
//! `module-surface`): what a public module defines, as far as the depth says.

use super::{Depth, Entry, EntryKind, Selection, Selector, path_text};
use crate::generated::error::GenError;
use crate::generated::rustdoc::{Doc, Item, ids};
use serde_json::Value;

/// What a `pub use` item points at.
enum UseTarget {
    /// An item of this crate.
    Local(u64),
    /// An item or crate of another crate: that crate's block lists it, since
    /// clippy resolves a path to the item (spike G1, M23).
    Foreign(String),
    /// A glob import, expanded by the public-path builder.
    Glob,
}

impl Selector<'_> {
    /// What the public module at `module_path` defines, as far as `depth` says.
    ///
    /// # Errors
    /// If the path names no module or the selection is empty. A re-export of
    /// another crate's item is recorded in `excluded`, not listed.
    pub fn module_surface(
        &self,
        index: usize,
        module_path: &[String],
        depth: Depth,
    ) -> Result<Selection, GenError> {
        let doc = self.corpus.doc(index)?;
        let module = Self::named(doc, module_path)?;
        let mut selection = Selection::default();
        self.add_module(index, module, depth, &mut selection)?;
        if selection.entries.is_empty() {
            return Err(GenError::malformed(format!(
                "module `{}` has no listed item: an empty block would forbid nothing",
                path_text(module_path)
            )));
        }
        Ok(selection)
    }

    fn add_module(
        &self,
        index: usize,
        module: u64,
        depth: Depth,
        out: &mut Selection,
    ) -> Result<(), GenError> {
        let doc = self.corpus.doc(index)?;
        let Some(item) = doc.item(module).filter(|item| item.kind == "module") else {
            return Err(GenError::malformed(format!(
                "item {module} is not a module"
            )));
        };
        for child in ids(&item.inner, "items", "module")? {
            let Some(child_item) = doc.item(child).filter(|child| child.public) else {
                continue;
            };
            let target = if child_item.kind == "use" {
                match Self::use_target(doc, child_item) {
                    UseTarget::Local(id) => id,
                    UseTarget::Foreign(source) => {
                        out.excluded.insert(format!(
                            "{}::{source} (re-export; listed by the block of its own crate)",
                            doc.crate_name
                        ));
                        continue;
                    }
                    UseTarget::Glob => continue,
                }
            } else {
                child
            };
            let Some(target_item) = doc.item(target) else {
                continue;
            };
            match target_item.kind.as_str() {
                "function" => self.add_function(index, doc, target, module, out)?,
                "struct" | "enum" | "union" if depth != Depth::Functions => {
                    self.add_type(index, doc, target, module, out)?;
                }
                "trait" if depth != Depth::Functions => {
                    self.add_trait_methods(index, target, out)?;
                }
                "module" if depth == Depth::Recursive => {
                    self.add_module(index, target, depth, out)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn use_target(doc: &Doc, item: &Item) -> UseTarget {
        let source = item
            .inner
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match item.inner.get("id").and_then(Value::as_u64) {
            Some(id) if doc.item(id).is_some() => UseTarget::Local(id),
            Some(_) => UseTarget::Foreign(source.to_owned()),
            None => UseTarget::Glob,
        }
    }

    fn add_function(
        &self,
        index: usize,
        doc: &Doc,
        id: u64,
        module: u64,
        out: &mut Selection,
    ) -> Result<(), GenError> {
        let entry = Entry {
            path: path_text(doc.public_path(id)?),
            kind: EntryKind::Function,
        };
        self.admit(index, doc, &[id, module], entry, out)?;
        Ok(())
    }

    fn add_type(
        &self,
        index: usize,
        doc: &Doc,
        id: u64,
        module: u64,
        out: &mut Selection,
    ) -> Result<(), GenError> {
        let entry = Entry {
            path: path_text(doc.public_path(id)?),
            kind: EntryKind::Type,
        };
        if !self.admit(index, doc, &[id, module], entry, out)? {
            return Ok(());
        }
        self.add_type_methods(index, id, out)
    }
}
