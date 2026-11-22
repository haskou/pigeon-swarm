// SPDX-License-Identifier: AGPL-3.0-only
//! O2, the automaton of each operation (holder note 3/6; prepare widened by SL-HOLD-PS958-r3, note
//! 2/4): one walk per operation over the Secret Service calls of one connection, each taking the
//! next call only when it is the call the list allows after the replies decoded so far. The orders
//! are the ones of spec section 3.15.5 (Create, The bus: the mark window of read, remove and
//! create; The witness of a name: the witness `CreateItem` right after the item one, the witness
//! search after a proven absence only with the mark here, the witness `Delete` right after the
//! witness search), and the first call of each walk is taken with its race repeats
//! (`Walk::take_first`).

use std::collections::HashMap;

use super::witness::{take_the_witness_search, walk_the_witness_removal};
use super::{
    COLLECTION_INTERFACE, Expected, ITEM_INTERFACE, MarkEnd, NameSearch, SERVICE_INTERFACE,
    SERVICE_PATH, STORE_MARK_CAP, Walk, created_without_prompt, decoded_path,
    deleted_without_prompt, every_mark_search, is_an_unknown_method_error, is_canonical_store_tag,
    is_get, is_open_session, is_read_alias, is_search, mark_end, mark_search, name_search,
    name_search_of, returned, witness_search,
};
use crate::breach::Breach;
use crate::reply_types;
use crate::script::MARK_SERVICE;
use crate::transcript::{Call, ClientCall, Exchange};

pub(super) fn walk_available(walk: &mut Walk<'_>) -> Result<(), Breach> {
    let Some(alias) = walk.take_first("ReadAlias(default)", is_read_alias)? else {
        return Ok(());
    };
    let Some(collection) = decoded_path(alias).filter(|path| path != "/") else {
        return Ok(());
    };
    walk.take("Get Collection.Locked of the default collection", |call| {
        is_get(call, &collection, COLLECTION_INTERFACE, "Locked")
    })?;
    Ok(())
}

/// What the decoded listing of every mark allows next (`store_mark.rs`, `store_tag_for_a_new_name` and
/// `check_mark_counts`): a new mark only after an empty listing, the reads of the unlocked marks only
/// when 1 to [`STORE_MARK_CAP`] are listed in all and at least one is unlocked, nothing else.
enum MarkListing {
    /// `([], [])`: `OpenSession`, `ReadAlias` and the `CreateItem` of a new mark may follow.
    Empty,
    /// The unlocked marks, in the order listed: their `Get Item.Attributes` may follow.
    Readable(Vec<String>),
    /// Undecodable, over the cap, or locked marks only: no call may follow.
    Refused,
}

fn mark_listing(search: &Exchange) -> MarkListing {
    let Some((unlocked, locked)) = returned(search).and_then(reply_types::search) else {
        return MarkListing::Refused;
    };
    if unlocked.is_empty() && locked.is_empty() {
        return MarkListing::Empty;
    }
    if unlocked.is_empty() || unlocked.len().saturating_add(locked.len()) > STORE_MARK_CAP {
        return MarkListing::Refused;
    }
    MarkListing::Readable(
        unlocked
            .iter()
            .map(|path| path.as_str().to_owned())
            .collect(),
    )
}

pub(super) fn walk_prepare(walk: &mut Walk<'_>) -> Result<(), Breach> {
    let every_mark = every_mark_search();
    let Some(search) = walk.take_first("SearchItems of every mark", |call| {
        is_search(call, &every_mark)
    })?
    else {
        return Ok(());
    };
    let marks = match mark_listing(search) {
        MarkListing::Empty => return walk_new_mark(walk),
        MarkListing::Refused => return Ok(()),
        MarkListing::Readable(marks) => marks,
    };
    for mark in &marks {
        let Some(read) = walk.take("Get Item.Attributes of the next listed mark", |call| {
            is_get(call, mark, ITEM_INTERFACE, "Attributes")
        })?
        else {
            return Ok(());
        };
        // The adapter stops at the first mark without a store tag in its one encoding.
        let canonical = returned(read)
            .and_then(reply_types::attributes)
            .and_then(|attributes| attributes.get("store").cloned())
            .is_some_and(|tag| is_canonical_store_tag(&tag));
        if !canonical {
            return Ok(());
        }
    }
    Ok(())
}

/// `OpenSession`, `ReadAlias`, then the `CreateItem` of a mark: a store tag in its one encoding, an
/// empty secret, no replace (ADR 0008 section 2.7, Prepare and the store mark). Neither call is the
/// first of the operation, so neither is repeated.
fn walk_new_mark(walk: &mut Walk<'_>) -> Result<(), Breach> {
    let Some(opened) = walk.take("OpenSession(plain)", is_open_session)? else {
        return Ok(());
    };
    let Some(session) = returned(opened).and_then(reply_types::open_session) else {
        return Ok(());
    };
    let Some(alias) = walk.take("ReadAlias(default)", is_read_alias)? else {
        return Ok(());
    };
    let Some(collection) = default_collection(alias) else {
        return Ok(());
    };
    walk.take("CreateItem of a mark", |call| {
        is_create_item(call, &collection, session.as_str(), |attributes| {
            attributes.len() == 2
                && attributes.get("service").map(String::as_str) == Some(MARK_SERVICE)
                && attributes
                    .get("store")
                    .is_some_and(|tag| is_canonical_store_tag(tag))
        })
    })?;
    Ok(())
}

/// The default collection a `ReadAlias` reply decodes to, when there is one (not `/`).
fn default_collection(alias: &Exchange) -> Option<String> {
    decoded_path(alias).filter(|path| path != "/")
}

fn is_create_item(
    call: &ClientCall,
    collection: &str,
    session: &str,
    attributes_allowed: impl Fn(&HashMap<String, String>) -> bool,
) -> bool {
    call.path == collection
        && call.interface == COLLECTION_INTERFACE
        && call.member == "CreateItem"
        && matches!(&call.call, Call::CreateItem { attributes, session: used, replace, .. }
            if attributes_allowed(attributes) && used == session && !replace)
}

pub(super) fn walk_create(walk: &mut Walk<'_>, expected: &Expected<'_>) -> Result<(), Breach> {
    let (Some(name), Some(tag)) = (expected.name, expected.store_tag) else {
        return walk.finish();
    };
    // Spec section 3.15.5, Create: `ReadAlias` first (never `OpenSession`), then `OpenSession`, the
    // search of the name, the opening search of its mark, the `CreateItem` of the item, the one of its
    // witness and the closing mark search.
    let Some(alias) = walk.take_first("ReadAlias(default)", is_read_alias)? else {
        return Ok(());
    };
    let Some(collection) = default_collection(alias) else {
        return Ok(());
    };
    let Some(opened) = walk.take("OpenSession(plain)", is_open_session)? else {
        return Ok(());
    };
    let Some(session) = returned(opened).and_then(reply_types::open_session) else {
        return Ok(());
    };
    let by_name = name_search(name);
    let Some(search) = walk.take("SearchItems of the name", |call| is_search(call, &by_name))?
    else {
        return Ok(());
    };
    if !matches!(name_search_of(search), NameSearch::Empty) {
        return Ok(());
    }
    let by_mark = mark_search(tag);
    let Some(opening) = walk.take("SearchItems of the mark of the name", |call| {
        is_search(call, &by_mark)
    })?
    else {
        return Ok(());
    };
    if mark_end(opening) != MarkEnd::Here {
        return Ok(());
    }
    let item_attributes = name_search(name);
    let Some(created) = walk.take("CreateItem of the item", |call| {
        is_create_item(call, &collection, session.as_str(), |attributes| {
            *attributes == item_attributes
        })
    })?
    else {
        return Ok(());
    };
    if !created_without_prompt(created) {
        return Ok(());
    }
    // The witness only once the item CreateItem decoded an item and no prompt: same collection and
    // session, the witness attributes of the name, an empty secret, no replace.
    let witness_attributes = witness_search(name);
    let Some(witness) = walk.take("CreateItem of the witness of the name", |call| {
        is_create_item(call, &collection, session.as_str(), |attributes| {
            *attributes == witness_attributes
        }) && matches!(&call.call, Call::CreateItem { secret, .. } if secret.is_empty())
    })?
    else {
        return Ok(());
    };
    if created_without_prompt(witness) {
        take_the_closing_mark_search(walk, tag)?;
    }
    Ok(())
}

/// The opening read of the mark window: the first call of a read or a removal, with its race
/// repeats. `None` when nothing may follow.
fn take_the_opening_mark_search(walk: &mut Walk<'_>, tag: &str) -> Result<Option<MarkEnd>, Breach> {
    let by_mark = mark_search(tag);
    let Some(opening) = walk.take_first("SearchItems of the mark of the name", |call| {
        is_search(call, &by_mark)
    })?
    else {
        return Ok(None);
    };
    Ok(Some(mark_end(opening)).filter(|end| *end != MarkEnd::Stop))
}

/// The closing read of the mark window: the same exact mark search, the last call of the operation.
pub(super) fn take_the_closing_mark_search(walk: &mut Walk<'_>, tag: &str) -> Result<(), Breach> {
    let by_mark = mark_search(tag);
    walk.take("the closing SearchItems of the mark of the name", |call| {
        is_search(call, &by_mark)
    })?;
    Ok(())
}

pub(super) fn walk_raw_output(walk: &mut Walk<'_>, expected: &Expected<'_>) -> Result<(), Breach> {
    let (Some(name), Some(tag)) = (expected.name, expected.store_tag) else {
        return walk.finish();
    };
    // Spec section 3.15.5: the opening mark search, the search of the name, the session only on the
    // one match, right before `GetSecret`, and the closing mark search after a value or a key loss.
    let Some(opening) = take_the_opening_mark_search(walk, tag)? else {
        return Ok(());
    };
    let by_name = name_search(name);
    let Some(search) = walk.take("SearchItems of the name", |call| is_search(call, &by_name))?
    else {
        return Ok(());
    };
    let item = match name_search_of(search) {
        NameSearch::Undecoded | NameSearch::Other => return Ok(()),
        NameSearch::Empty => {
            // The witness search only with the mark here; the closing read only beside the witness.
            if walk_absence_proof(walk)? == Some(true)
                && opening == MarkEnd::Here
                && matches!(
                    take_the_witness_search(walk, name)?,
                    Some(NameSearch::OneMatch(_))
                )
            {
                take_the_closing_mark_search(walk, tag)?;
            }
            return Ok(());
        }
        NameSearch::OneMatch(item) => item,
    };
    let Some(opened) = walk.take("OpenSession(plain)", is_open_session)? else {
        return Ok(());
    };
    let Some(session) = returned(opened).and_then(reply_types::open_session) else {
        return Ok(());
    };
    let Some(secret) = walk.take("GetSecret of the one unlocked match", |call| {
        call.path == item
            && call.interface == ITEM_INTERFACE
            && matches!(&call.call, Call::GetSecret { session: used } if used == session.as_str())
    })?
    else {
        return Ok(());
    };
    if returned(secret).and_then(reply_types::secret).is_some() {
        take_the_closing_mark_search(walk, tag)?;
    }
    Ok(())
}

/// `ReadAlias`, `Get Service.Collections`, `Get Collection.Locked` of each listed collection in order.
/// `Some(proven)` once every reply decoded, `proven` when the store has a default collection and lists
/// at least one collection, every one unlocked; `None` when a reply did not decode or the calls ran
/// out, so nothing may follow.
fn walk_absence_proof(walk: &mut Walk<'_>) -> Result<Option<bool>, Breach> {
    let Some(alias) = walk.take("ReadAlias(default)", is_read_alias)? else {
        return Ok(None);
    };
    let Some(alias) = decoded_path(alias) else {
        return Ok(None);
    };
    let Some(listing) = walk.take("Get Service.Collections", |call| {
        is_get(call, SERVICE_PATH, SERVICE_INTERFACE, "Collections")
    })?
    else {
        return Ok(None);
    };
    let Some(collections) = returned(listing).and_then(reply_types::collections) else {
        return Ok(None);
    };
    let mut every_one_unlocked = true;
    for collection in &collections {
        let Some(flag) = walk.take(
            "Get Collection.Locked of the next listed collection",
            |call| is_get(call, collection.as_str(), COLLECTION_INTERFACE, "Locked"),
        )?
        else {
            return Ok(None);
        };
        let Some(locked) = returned(flag).and_then(reply_types::locked) else {
            return Ok(None);
        };
        every_one_unlocked &= !locked;
    }
    Ok(Some(
        alias != "/" && !collections.is_empty() && every_one_unlocked,
    ))
}

pub(super) fn walk_remove(walk: &mut Walk<'_>, expected: &Expected<'_>) -> Result<(), Breach> {
    let (Some(name), Some(tag)) = (expected.name, expected.store_tag) else {
        return walk.finish();
    };
    let Some(opening) = take_the_opening_mark_search(walk, tag)? else {
        return Ok(());
    };
    let by_name = name_search(name);
    let Some(search) = walk.take("SearchItems of the name", |call| is_search(call, &by_name))?
    else {
        return Ok(());
    };
    let item = match name_search_of(search) {
        NameSearch::Undecoded | NameSearch::Other => return Ok(()),
        // A proven absence answers a removal of either boot, whatever the opening read found; with
        // the mark here the witness search comes first, and an answer follows only when it lists
        // nothing or one unlocked witness. Nothing is deleted on this path.
        NameSearch::Empty => {
            if walk_absence_proof(walk)? != Some(true) {
                return Ok(());
            }
            if opening == MarkEnd::Here
                && !matches!(
                    take_the_witness_search(walk, name)?,
                    Some(NameSearch::Empty | NameSearch::OneMatch(_))
                )
            {
                return Ok(());
            }
            return take_the_closing_mark_search(walk, tag);
        }
        NameSearch::OneMatch(item) => item,
    };
    let Some(delete) = walk.take("Delete of the one unlocked match", |call| {
        call.path == item && call.interface == ITEM_INTERFACE && call.call == Call::Delete
    })?
    else {
        return Ok(());
    };
    if returned(delete).is_some() {
        if deleted_without_prompt(delete) {
            walk_the_witness_removal(walk, name, tag)?;
        }
        return Ok(());
    }
    if !is_an_unknown_method_error(delete) {
        return Ok(());
    }
    // A `Delete` answered `UnknownMethod` counts as done only when the name search after it lists
    // nothing (spec section 3.15.5).
    let Some(again) = walk.take(
        "SearchItems of the name after a Delete of a gone object",
        |call| is_search(call, &by_name),
    )?
    else {
        return Ok(());
    };
    if matches!(name_search_of(again), NameSearch::Empty) {
        walk_the_witness_removal(walk, name, tag)?;
    }
    Ok(())
}
