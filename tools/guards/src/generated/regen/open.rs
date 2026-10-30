// SPDX-License-Identifier: AGPL-3.0-only
//! Which documents a block reads (PS-793): the corpus of one member and one
//! triple, opened from the stores a regeneration was given.
//!
//! - A block of a package reads the store of its documentation crate, plus the
//!   units of the readers store that are dependents of the package, so the
//!   trait impls they write for its types are seen (N11).
//! - A `std` block reads the sysroot, plus every unit of the readers store.
//! - A block of a member closure (`returning`, `taking-bound`) reads the units of
//!   the readers store that belong to that closure.

use super::super::block::Closure;
use super::super::corpus::{Corpus, Store, Unit};
use super::super::error::GenError;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The corpora opened so far, by (member, triple).
pub(super) type Corpora = BTreeMap<(String, String), Corpus>;

/// Where a block's documents come from.
pub(super) struct Folders<'a> {
    /// `<stores>`: one folder per closure table, one per triple below it.
    pub stores: &'a Path,
    /// `<readers>`: one folder per triple, or none.
    pub readers: Option<&'a Path>,
    /// The sysroot JSON.
    pub sysroot: &'a Path,
}

fn packages_of(lines: &[String]) -> BTreeSet<(String, String)> {
    lines
        .iter()
        .filter_map(|line| {
            let mut parts = line.split(' ');
            Some((parts.next()?.to_owned(), parts.next()?.to_owned()))
        })
        .collect()
}

/// Opens the corpus of `member` (a closure table, or `none` for `std`) on
/// `triple`; `closure` is that table.
pub(super) fn open(
    folders: &Folders<'_>,
    member: &str,
    closure: Option<&Closure>,
    triple: &str,
) -> Result<Corpus, GenError> {
    let readers = folders
        .readers
        .map(|root| root.join(triple))
        .filter(|path| path.is_dir());
    let everything = |_: &Unit| true;
    let Some(closure) = closure else {
        let stores: Vec<Store<'_>> = readers
            .as_deref()
            .map(|path| Store {
                path,
                admit: &everything,
            })
            .into_iter()
            .collect();
        return Corpus::open_stores(&stores, folders.sysroot);
    };
    if closure.store.as_deref() == Some("readers") {
        let wanted = packages_of(closure.crates.as_deref().unwrap_or_default());
        let in_closure =
            |unit: &Unit| wanted.contains(&(unit.package.clone(), unit.version.clone()));
        let stores: Vec<Store<'_>> = readers
            .as_deref()
            .map(|path| Store {
                path,
                admit: &in_closure,
            })
            .into_iter()
            .collect();
        let mut corpus = Corpus::open_stores(&stores, folders.sysroot)?;
        corpus.keep_functions();
        return Ok(corpus);
    }
    let own = folders.stores.join(member).join(triple);
    let wanted = packages_of(closure.dependents.as_deref().unwrap_or_default());
    let dependent = |unit: &Unit| wanted.contains(&(unit.package.clone(), unit.version.clone()));
    let mut stores = vec![Store {
        path: &own,
        admit: &everything,
    }];
    if let Some(path) = readers.as_deref() {
        stores.push(Store {
            path,
            admit: &dependent,
        });
    }
    Corpus::open_stores(&stores, folders.sysroot)
}

/// The corpus for (`member`, `triple`), opened on first use. Corpora of other
/// members are dropped: the parsed documents of a member are large.
pub(super) fn corpus<'c>(
    corpora: &'c mut Corpora,
    folders: &Folders<'_>,
    member: &str,
    closure: Option<&Closure>,
    triple: &str,
) -> Result<&'c Corpus, GenError> {
    let key = (member.to_owned(), triple.to_owned());
    corpora.retain(|(held, _), _| held == member);
    if !corpora.contains_key(&key) {
        corpora.insert(key.clone(), open(folders, member, closure, triple)?);
    }
    Ok(&corpora[&key])
}
