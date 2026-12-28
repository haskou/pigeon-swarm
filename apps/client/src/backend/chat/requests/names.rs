// SPDX-License-Identifier: AGPL-3.0-only
//! What the account library calls each message request, behind the key that the
//! page got for it: a deletion of many hands these names over, and the library
//! deletes what they still fit.
//!
//! The names of the rows are those of the list read last. A request that has no
//! row gets a new key at each read, so its name is kept as long as the page
//! holds the key: a list that is read while a question is open takes no request
//! from the question. In memory only. `N` is the name.

use std::collections::HashMap;

use crate::port::chat::{RequestKey, RequestSet, UnreadableKey};

/// The names, by key.
pub(in crate::backend::chat) struct RequestNames<N> {
    /// Those of the rows of the list read last.
    listed: HashMap<RequestKey, N>,
    /// Those of requests with no row, of every list the page still holds.
    unreadable: Vec<(UnreadableKey, N)>,
}

impl<N> Default for RequestNames<N> {
    fn default() -> Self {
        Self {
            listed: HashMap::new(),
            unreadable: Vec::new(),
        }
    }
}

impl<N> RequestNames<N> {
    /// Keeps the names of a list: `rows`, and `deletable` of the requests with no
    /// row. Gives a key for each of the latter, in their order.
    pub(super) fn keep(
        &mut self,
        rows: impl IntoIterator<Item = (RequestKey, N)>,
        deletable: Vec<N>,
    ) -> Vec<UnreadableKey> {
        self.listed = rows.into_iter().collect();
        self.unreadable.retain(|(key, _)| !key.is_last());
        let mut keys = Vec::with_capacity(deletable.len());
        for name in deletable {
            let key = UnreadableKey::unique();
            keys.push(key.clone());
            self.unreadable.push((key, name));
        }
        keys
    }

    /// Takes out the names of `asked`: the requests that have one, and their
    /// names in the same order. One without a name left the list.
    pub(super) fn take(&mut self, asked: &RequestSet) -> (RequestSet, Vec<N>) {
        match asked {
            RequestSet::Listed(keys) => {
                let found = keys
                    .iter()
                    .filter_map(|key| self.listed.remove(key).map(|name| (*key, name)));
                let (keys, names) = found.unzip();
                (RequestSet::Listed(keys), names)
            }
            RequestSet::Unreadable(keys) => {
                let found = self
                    .unreadable
                    .extract_if(.., |(held, _)| keys.contains(held));
                let (keys, names) = found.unzip();
                (RequestSet::Unreadable(keys), names)
            }
        }
    }

    /// Puts back what [`Self::take`] gave, after a deletion that removed nothing:
    /// it can be tried again.
    pub(super) fn put_back(&mut self, (asked, names): (RequestSet, Vec<N>)) {
        match asked {
            RequestSet::Listed(keys) => {
                for (key, name) in keys.into_iter().zip(names) {
                    self.listed.entry(key).or_insert(name);
                }
            }
            RequestSet::Unreadable(keys) => {
                self.unreadable.extend(keys.into_iter().zip(names));
            }
        }
    }
}

/// The names of the requests with no row, gathered over the pages of a list.
pub(super) struct Unlisted<N> {
    /// Those that keep a place in the list: each page names its own.
    left_out: Vec<N>,
    /// Those that have none: each page names all of them.
    placeless: Vec<N>,
}

impl<N> Default for Unlisted<N> {
    fn default() -> Self {
        Self {
            left_out: Vec::new(),
            placeless: Vec::new(),
        }
    }
}

impl<N> Unlisted<N> {
    /// Adds the names of one page. The `first` one drops those of a read that
    /// started before it.
    pub(super) fn add(&mut self, first: bool, left_out: Vec<N>, placeless: Vec<N>) {
        if first {
            self.left_out.clear();
        }
        self.left_out.extend(left_out);
        self.placeless = placeless;
    }

    /// Every name, each once.
    pub(super) fn into_names(self) -> Vec<N> {
        let mut names = self.left_out;
        names.extend(self.placeless);
        names
    }
}

#[cfg(test)]
mod tests;
