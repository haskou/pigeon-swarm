// SPDX-License-Identifier: AGPL-3.0-only
//! Public paths of a document's items, rebuilt from its module, `use` and glob
//! items (spike G1 part 2, N10 and N19).

use super::error::GenError;
use super::rustdoc::{Doc, Item, ids};
use serde_json::Value;
use std::collections::{BTreeSet, VecDeque};

/// A module on the way from the root, with the path it was reached by and
/// the modules above it (a module that re-exports an ancestor is not entered twice).
type Step = (u64, Vec<String>, Vec<u64>);

/// No real public path is this deep; a longer one is a re-export cycle.
const MAX_DEPTH: usize = 24;

fn field<'a>(value: &'a Value, key: &str, what: &str) -> Result<&'a Value, GenError> {
    value
        .get(key)
        .ok_or_else(|| GenError::malformed(format!("{what}: missing `{key}`")))
}

fn text<'a>(value: &'a Value, key: &str, what: &str) -> Result<&'a str, GenError> {
    field(value, key, what)?
        .as_str()
        .ok_or_else(|| GenError::malformed(format!("{what}: `{key}` is not a string")))
}

impl Doc {
    /// The shortest public path of `id`.
    ///
    /// # Errors
    /// If the item has no public path; when a glob from another crate exists
    /// the error says so, because that glob may be the missing name.
    pub fn public_path(&self, id: u64) -> Result<&[String], GenError> {
        self.names
            .shortest
            .get(&id)
            .map(Vec::as_slice)
            .ok_or_else(|| {
                let what = self
                    .item(id)
                    .and_then(|item| item.name.clone())
                    .unwrap_or_else(|| id.to_string());
                GenError::malformed(format!(
                    "`{what}` of crate `{}` has no public path{}",
                    self.crate_name,
                    if self.external_globs.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " (the crate re-exports a module of another crate by glob: {})",
                            self.external_globs.join(", ")
                        )
                    }
                ))
            })
    }

    fn record(&mut self, id: u64, path: Vec<String>) {
        let shorter = self
            .names
            .shortest
            .get(&id)
            .is_none_or(|known| (path.len(), &path) < (known.len(), known));
        if shorter {
            self.names.shortest.insert(id, path.clone());
        }
        self.names.by_path.insert(path, id);
    }

    /// Walks the public module tree from the root, following `use` items and
    /// expanding glob re-exports (N19). A module that re-exports one of its
    /// ancestors is not entered a second time on the same way down.
    pub(super) fn build_names(&mut self) -> Result<(), GenError> {
        let root_path = vec![self.crate_name.clone()];
        let mut queue: VecDeque<Step> =
            VecDeque::from([(self.root, root_path.clone(), vec![self.root])]);
        let mut done: BTreeSet<(u64, Vec<String>)> = BTreeSet::new();
        self.record(self.root, root_path);
        while let Some((module, prefix, chain)) = queue.pop_front() {
            if prefix.len() > MAX_DEPTH {
                return Err(GenError::malformed(format!(
                    "crate `{}`: a public path deeper than {MAX_DEPTH} segments ({}): a re-export cycle",
                    self.crate_name,
                    prefix.join("::")
                )));
            }
            if !done.insert((module, prefix.clone())) {
                continue;
            }
            let children = match self.item(module) {
                Some(item) if item.kind == "module" => ids(&item.inner, "items", "module")?,
                _ => Vec::new(),
            };
            for child in children {
                self.visit_child(child, &prefix, &chain, &mut queue)?;
            }
        }
        Ok(())
    }

    fn visit_child(
        &mut self,
        child: u64,
        prefix: &[String],
        chain: &[u64],
        queue: &mut VecDeque<Step>,
    ) -> Result<(), GenError> {
        let Some(item) = self.items.get(&child).filter(|item| item.public) else {
            return Ok(());
        };
        if item.kind == "use" {
            let reference = use_parts(item)?;
            self.visit_use(&reference, prefix, chain, queue);
            return Ok(());
        }
        let (Some(name), is_module) = (item.name.clone(), item.kind == "module") else {
            return Ok(());
        };
        let mut path = prefix.to_vec();
        path.push(name);
        self.record(child, path.clone());
        enter(queue, is_module, child, path, chain);
        Ok(())
    }

    fn visit_use(
        &mut self,
        reference: &UseRef,
        prefix: &[String],
        chain: &[u64],
        queue: &mut VecDeque<Step>,
    ) {
        let Some(target) = reference.target else {
            return;
        };
        let local = self
            .items
            .get(&target)
            .map(|found| found.kind.as_str() == "module");
        if reference.is_glob {
            match local {
                Some(is_module) => enter(queue, is_module, target, prefix.to_vec(), chain),
                None => self.external_globs.push(reference.source.clone()),
            }
            return;
        }
        let Some(is_module) = local else {
            return;
        };
        let mut path = prefix.to_vec();
        path.push(reference.name.clone());
        self.record(target, path.clone());
        enter(queue, is_module, target, path, chain);
    }
}

/// Queues `module` (when it is one) unless it is already above this point.
fn enter(
    queue: &mut VecDeque<Step>,
    is_module: bool,
    module: u64,
    path: Vec<String>,
    chain: &[u64],
) {
    if is_module && !chain.contains(&module) {
        let mut below = chain.to_vec();
        below.push(module);
        queue.push_back((module, path, below));
    }
}

/// What a `use` item points at.
struct UseRef {
    source: String,
    target: Option<u64>,
    is_glob: bool,
    name: String,
}

fn use_parts(item: &Item) -> Result<UseRef, GenError> {
    Ok(UseRef {
        source: text(&item.inner, "source", "use")?.to_owned(),
        target: item.inner.get("id").and_then(Value::as_u64),
        is_glob: field(&item.inner, "is_glob", "use")?.as_bool() == Some(true),
        name: text(&item.inner, "name", "use")
            .unwrap_or_default()
            .to_owned(),
    })
}
