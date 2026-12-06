// SPDX-License-Identifier: AGPL-3.0-only
//! O2, the witness steps of the walks (spec section 3.15.5, The witness of a name): the
//! exact witness search, read by the one listing rule of an exact search, and the
//! removal of the witness once its item is deleted, each `Delete` right after the search
//! that listed its path.

use std::collections::HashMap;

use super::walks::take_the_closing_mark_search;
use super::{ITEM_INTERFACE, NameSearch, Walk, deleted_without_prompt, is_search, name_search_of};
use crate::breach::Breach;
use crate::script::WITNESS_SERVICE;
use crate::transcript::Call;

/// The attributes of the search for the witness of `name`, and of its `CreateItem` (spec section
/// 3.15.5, The witness of a name).
#[must_use]
pub fn witness_search(name: &str) -> HashMap<String, String> {
    HashMap::from([
        ("service".to_owned(), WITNESS_SERVICE.to_owned()),
        ("account".to_owned(), name.to_owned()),
    ])
}

/// The exact witness search of `name`, read by the one listing rule of an exact search
/// ([`name_search_of`]); `None` when the calls ran out.
pub(super) fn take_the_witness_search(
    walk: &mut Walk<'_>,
    name: &str,
) -> Result<Option<NameSearch>, Breach> {
    let by_witness = witness_search(name);
    let search = walk.take("SearchItems of the witness of the name", |call| {
        is_search(call, &by_witness)
    })?;
    Ok(search.map(name_search_of))
}

/// Once the item is deleted: the witness search, then the `Delete` of the one witness it listed, on
/// that path, and the closing mark search after a `/`; a search that lists nothing goes straight to
/// the closing mark search, and anything else stops.
pub(super) fn walk_the_witness_removal(
    walk: &mut Walk<'_>,
    name: &str,
    tag: &str,
) -> Result<(), Breach> {
    let witness = match take_the_witness_search(walk, name)? {
        Some(NameSearch::Empty) => return take_the_closing_mark_search(walk, tag),
        Some(NameSearch::OneMatch(witness)) => witness,
        Some(NameSearch::Undecoded | NameSearch::Other) | None => return Ok(()),
    };
    let Some(delete) = walk.take("Delete of the listed witness", |call| {
        call.path == witness && call.interface == ITEM_INTERFACE && call.call == Call::Delete
    })?
    else {
        return Ok(());
    };
    if deleted_without_prompt(delete) {
        take_the_closing_mark_search(walk, tag)?;
    }
    Ok(())
}
