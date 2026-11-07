// SPDX-License-Identifier: AGPL-3.0-only
//! O2, the automaton of each operation (holder note 3/6; prepare widened by SL-HOLD-PS958-r3, note
//! 2/4): one walk per operation over the Secret Service calls of one connection, each taking the next
//! call only when it is the call the list allows after the replies decoded so far.

use std::collections::HashMap;

use super::{
    COLLECTION_INTERFACE, Expected, ITEM_INTERFACE, SERVICE_INTERFACE, SERVICE_PATH,
    STORE_MARK_CAP, Walk, decoded_path, every_mark_search, is_canonical_store_tag, is_get,
    is_open_session, is_read_alias, is_search, mark_search, name_search, returned,
};
use crate::breach::Breach;
use crate::reply_types;
use crate::script::MARK_SERVICE;
use crate::transcript::{Call, ClientCall, Exchange};

pub(super) fn walk_available(walk: &mut Walk<'_>) -> Result<(), Breach> {
    let Some(alias) = walk.take("ReadAlias(default)", is_read_alias)? else {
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
    let Some(search) = walk.take("SearchItems of every mark", |call| {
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
/// empty secret, no replace.
fn walk_new_mark(walk: &mut Walk<'_>) -> Result<(), Breach> {
    let Some((session, collection)) = walk_session_and_alias(walk)? else {
        return Ok(());
    };
    walk.take("CreateItem of a mark", |call| {
        is_create_item(call, &collection, &session, |attributes| {
            attributes.len() == 2
                && attributes.get("service").map(String::as_str) == Some(MARK_SERVICE)
                && attributes
                    .get("store")
                    .is_some_and(|tag| is_canonical_store_tag(tag))
        })
    })?;
    Ok(())
}

/// `OpenSession` then `ReadAlias`; the session path and the default collection once both decoded.
fn walk_session_and_alias(walk: &mut Walk<'_>) -> Result<Option<(String, String)>, Breach> {
    let Some(opened) = walk.take("OpenSession(plain)", is_open_session)? else {
        return Ok(None);
    };
    let Some(session) = returned(opened).and_then(reply_types::open_session) else {
        return Ok(None);
    };
    let Some(alias) = walk.take("ReadAlias(default)", is_read_alias)? else {
        return Ok(None);
    };
    let Some(collection) = decoded_path(alias).filter(|path| path != "/") else {
        return Ok(None);
    };
    Ok(Some((session.as_str().to_owned(), collection)))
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
    let Some((session, collection)) = walk_session_and_alias(walk)? else {
        return Ok(());
    };
    let by_name = name_search(name);
    if walk
        .take("SearchItems of the name", |call| is_search(call, &by_name))?
        .is_none()
    {
        return Ok(());
    }
    let by_mark = mark_search(tag);
    if walk
        .take("SearchItems of the mark of the name", |call| {
            is_search(call, &by_mark)
        })?
        .is_none()
    {
        return Ok(());
    }
    let item_attributes = name_search(name);
    walk.take("CreateItem of the item", |call| {
        is_create_item(call, &collection, &session, |attributes| {
            *attributes == item_attributes
        })
    })?;
    Ok(())
}

/// The one unlocked match of a decoded name search, when there is exactly one and nothing locked.
fn the_one_match(search: &Exchange) -> Option<String> {
    let (unlocked, locked) = returned(search).and_then(reply_types::search)?;
    match (unlocked.as_slice(), locked.as_slice()) {
        ([item], []) => Some(item.as_str().to_owned()),
        _ => None,
    }
}

pub(super) fn walk_raw_output(walk: &mut Walk<'_>, expected: &Expected<'_>) -> Result<(), Breach> {
    let (Some(name), Some(tag)) = (expected.name, expected.store_tag) else {
        return walk.finish();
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
    if let Some(item) = the_one_match(search) {
        walk.take("GetSecret of the one unlocked match", |call| {
            call.path == item
                && call.interface == ITEM_INTERFACE
                && matches!(&call.call, Call::GetSecret { session: used } if used == session.as_str())
        })?;
        return Ok(());
    }
    walk_absence_proof(walk, Some(tag))
}

/// `ReadAlias`, `Get Service.Collections`, `Get Collection.Locked` of each listed collection in order,
/// then, when `mark` is given, the search of that mark.
fn walk_absence_proof(walk: &mut Walk<'_>, mark: Option<&str>) -> Result<(), Breach> {
    let Some(alias) = walk.take("ReadAlias(default)", is_read_alias)? else {
        return Ok(());
    };
    if decoded_path(alias).is_none() {
        return Ok(());
    }
    let Some(listing) = walk.take("Get Service.Collections", |call| {
        is_get(call, SERVICE_PATH, SERVICE_INTERFACE, "Collections")
    })?
    else {
        return Ok(());
    };
    let Some(collections) = returned(listing).and_then(reply_types::collections) else {
        return Ok(());
    };
    for collection in &collections {
        let Some(flag) = walk.take(
            "Get Collection.Locked of the next listed collection",
            |call| is_get(call, collection.as_str(), COLLECTION_INTERFACE, "Locked"),
        )?
        else {
            return Ok(());
        };
        if returned(flag).and_then(reply_types::locked).is_none() {
            return Ok(());
        }
    }
    if let Some(tag) = mark {
        let by_mark = mark_search(tag);
        walk.take("SearchItems of the mark of the name", |call| {
            is_search(call, &by_mark)
        })?;
    }
    Ok(())
}

pub(super) fn walk_remove(walk: &mut Walk<'_>, expected: &Expected<'_>) -> Result<(), Breach> {
    let (Some(name), Some(tag)) = (expected.name, expected.store_tag) else {
        return walk.finish();
    };
    let by_name = name_search(name);
    let Some(search) = walk.take("SearchItems of the name", |call| is_search(call, &by_name))?
    else {
        return Ok(());
    };
    if let Some(item) = the_one_match(search) {
        walk.take("Delete of the one unlocked match", |call| {
            call.path == item && call.interface == ITEM_INTERFACE && call.call == Call::Delete
        })?;
        return Ok(());
    }
    walk_absence_proof(walk, expected.other_boot.then_some(tag))
}
