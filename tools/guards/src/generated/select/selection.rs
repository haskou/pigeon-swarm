// SPDX-License-Identifier: AGPL-3.0-only
//! The entries a selector found, with the platform conditions of the sysroot ones.

use super::Entry;
use crate::generated::cfgs;
use std::collections::{BTreeMap, BTreeSet};

/// The result of a selector.
#[derive(Debug, Default, Clone)]
pub struct Selection {
    /// The entries.
    pub entries: BTreeSet<Entry>,
    /// Definition paths of the exclusion-list traits some impl hit.
    pub excluded: BTreeSet<String>,
    /// Functions the selector matches and no clippy path names: `Trait::method`
    /// of trait impls that return the type of a `returning` selector only through
    /// the impl's `Self` or associated types while the trait's own item does not
    /// (see [`super::Selector::returning`]), and methods of an owner with no
    /// public path.
    pub indirect: BTreeSet<String>,
    /// For a sysroot entry that exists on some platforms only: the
    /// alternatives, each a conjunction of `doc(cfg)` predicates (C3). An
    /// entry that is not here exists on every triple.
    pub conditions: BTreeMap<Entry, Vec<Vec<String>>>,
}

impl Selection {
    /// Adds `entry`, existing where the conjunction `condition` holds (always,
    /// when it is empty). Reaching an entry by two routes keeps both.
    pub fn insert(&mut self, entry: Entry, condition: Vec<String>) {
        if self.entries.insert(entry.clone()) {
            if !condition.is_empty() {
                self.conditions.insert(entry, vec![condition]);
            }
        } else if condition.is_empty() {
            self.conditions.remove(&entry);
        } else if let Some(alternatives) = self.conditions.get_mut(&entry)
            && !alternatives.contains(&condition)
        {
            alternatives.push(condition);
        }
    }

    /// The selection as it is on `triple`: the entries whose conditions hold there.
    ///
    /// # Errors
    /// If a condition cannot be decided.
    pub fn restrict_to(&self, triple: &str) -> Result<Selection, String> {
        let mut kept = Selection {
            excluded: self.excluded.clone(),
            indirect: self.indirect.clone(),
            ..Selection::default()
        };
        for entry in &self.entries {
            let present = match self.conditions.get(entry) {
                None => true,
                Some(alternatives) => {
                    let mut any = false;
                    for conjunction in alternatives {
                        any |= cfgs::conjunction_holds(conjunction, triple)
                            .map_err(|problem| format!("{}: {problem}", entry.path))?;
                    }
                    any
                }
            };
            if present {
                kept.entries.insert(entry.clone());
            }
        }
        Ok(kept)
    }
}
