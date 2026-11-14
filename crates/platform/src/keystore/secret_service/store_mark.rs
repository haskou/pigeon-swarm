// SPDX-License-Identifier: AGPL-3.0-only
//! The store mark (ADR 0008 section 2.10; card PS-966, holder SL-HOLD-PS966 F4, H6
//! and note 5/4 items 4 and 5).
//!
//! Another provider can own `org.freedesktop.secrets` with its own collections
//! while a T1 item sits in the old store (a provider swap): the new store proves the
//! item absent, and nothing on the bus says that the item is elsewhere. So each store
//! gets one mark, an item that holds no secret and protects no wrap, and every T1
//! name carries the tag of the mark of the store it was prepared in. A proven
//! absence counts only in a store that holds the mark of the name: elsewhere a read
//! is temporary, not key loss, and a removal is pending, not final.
//!
//! - A mark has exactly the attributes `service = pigeon-swarm-store` and
//!   `store = <tag>`, the constant label [`MARK_LABEL`], and an empty secret.
//! - Pigeon never deletes a mark. Two or more marks after a race or a late landing
//!   are all valid; a new name takes the smallest tag.
//! - At most [`STORE_MARK_CAP`] marks are read: more is `Temporary(Unclassified)`
//!   before any of them is read. A mark only in a locked collection is
//!   `Temporary(StoreLocked)`.

use std::collections::HashMap;

use zbus::{OwnedObjectPath, Variant};

use super::boot::BootTag;
use super::bus::Bus;
use super::classify::BusFailure;
use super::locator::StoreTag;
use super::service_calls::{
    ATTRIBUTES, ITEM_INTERFACE, NewItem, SERVICE_ATTRIBUTE, create_new_item, default_collection,
    open_plain_session, property, search_by,
};
use crate::keystore::{FactorSourceError, TemporaryReason};

/// The `service` value of a mark: not the one of a T1 item, so no item search of
/// the adapter ever matches a mark.
const MARK_SERVICE_VALUE: &str = "pigeon-swarm-store";
/// The attribute that holds the tag of a mark.
const STORE_ATTRIBUTE: &str = "store";
/// The constant label of a mark: no profile data.
const MARK_LABEL: &str = "Pigeon Swarm store mark";

/// The most marks a store may hold before `prepare` refuses (holder SL-HOLD-PS966
/// H6, ruling SL-ASK-PS966 (a)). Derived from the five call bounds of an operation
/// (ADR 0008 section 2.7, holder H7): the handshake and the mark search leave three
/// calls to read the tags of the marks. A test in `bus` pins it to the deadline.
pub(super) const STORE_MARK_CAP: usize = 3;

const STORE_LOCKED: BusFailure =
    BusFailure::Answered(FactorSourceError::Temporary(TemporaryReason::StoreLocked));
const UNCLASSIFIED: BusFailure =
    BusFailure::Answered(FactorSourceError::Temporary(TemporaryReason::Unclassified));

/// The attributes that find every mark.
fn every_mark() -> HashMap<&'static str, &'static str> {
    HashMap::from([(SERVICE_ATTRIBUTE, MARK_SERVICE_VALUE)])
}

/// The attributes of the mark tagged `tag`.
fn mark_attributes(tag: &StoreTag) -> HashMap<&str, &str> {
    HashMap::from([
        (SERVICE_ATTRIBUTE, MARK_SERVICE_VALUE),
        (STORE_ATTRIBUTE, tag.as_str()),
    ])
}

/// The store tag a new name prepared in `boot` takes: the smallest mark of this
/// store, or a new mark when there is none (holder H6). At most five calls without
/// the first-call race answer: the handshake, the mark search, then either the tags
/// of at most three marks, or `OpenSession`, `ReadAlias` and the `CreateItem` of the
/// new mark. A mark search that races the record of its caller is sent again at
/// most twice (ADR 0008 section 2.7 Create, `bus::first_call`).
pub(super) async fn store_tag_for_a_new_name(
    bus: &Bus,
    boot: &BootTag,
) -> Result<StoreTag, BusFailure> {
    let marks = marks_of_this_store(bus).await?;
    if let Some(smallest) = marks.into_iter().min() {
        return Ok(smallest);
    }
    let tag = StoreTag::new_unique(boot);
    create_mark(bus, &tag).await?;
    Ok(tag)
}

/// Whether the mark tagged `tag` is in this store: one exact search.
pub(super) async fn is_a_mark_here(bus: &Bus, tag: &StoreTag) -> Result<bool, BusFailure> {
    let (unlocked, locked) = search_by(bus, &mark_attributes(tag)).await?;
    presence_of_a_mark(unlocked.len(), locked.len())
}

/// Refuses unless the mark tagged `tag` is in this store (ruling SL-ASK-PS966 C1):
/// `create` asks it right before `CreateItem`, in the same pinned operation. A mark
/// that is not here is unclassified; a mark only in the locked list is store locked.
pub(super) async fn require_the_mark_of(bus: &Bus, tag: &StoreTag) -> Result<(), BusFailure> {
    mark_required(is_a_mark_here(bus, tag).await?)
}

/// The answer of [`require_the_mark_of`] once the exact search said whether the
/// mark is here.
const fn mark_required(here: bool) -> Result<(), BusFailure> {
    if here { Ok(()) } else { Err(UNCLASSIFIED) }
}

/// The answer of the exact mark search: here when unlocked; only locked is the
/// answer the user can act on; nowhere is not here.
const fn presence_of_a_mark(unlocked: usize, locked: usize) -> Result<bool, BusFailure> {
    match (unlocked, locked) {
        (0, 0) => Ok(false),
        (0, _) => Err(STORE_LOCKED),
        _ => Ok(true),
    }
}

/// The tags of every unlocked mark, once the counts passed [`check_mark_counts`].
async fn marks_of_this_store(bus: &Bus) -> Result<Vec<StoreTag>, BusFailure> {
    let (unlocked, locked) = search_by(bus, &every_mark()).await?;
    check_mark_counts(unlocked.len(), locked.len())?;
    let mut tags = Vec::with_capacity(unlocked.len());
    for mark in &unlocked {
        tags.push(tag_of(bus, mark).await?);
    }
    Ok(tags)
}

/// The counts of the mark search, checked before any mark is read: more than
/// [`STORE_MARK_CAP`] in all is unclassified, marks only in the locked list are
/// store locked.
const fn check_mark_counts(unlocked: usize, locked: usize) -> Result<(), BusFailure> {
    if unlocked.saturating_add(locked) > STORE_MARK_CAP {
        return Err(UNCLASSIFIED);
    }
    if unlocked == 0 && locked > 0 {
        return Err(STORE_LOCKED);
    }
    Ok(())
}

/// The tag of the mark at `mark`: its `store` attribute, in its one encoding, or
/// unclassified.
async fn tag_of(bus: &Bus, mark: &OwnedObjectPath) -> Result<StoreTag, BusFailure> {
    let reply = property(bus, mark.as_str(), ITEM_INTERFACE, ATTRIBUTES).await?;
    let body = reply.body();
    let attributes: Variant<'_> = body.deserialize().map_err(|_| BusFailure::Unclassified)?;
    let attributes: HashMap<String, String> = attributes
        .downcast()
        .map_err(|_| BusFailure::Unclassified)?;
    attributes
        .get(STORE_ATTRIBUTE)
        .and_then(|text| StoreTag::from_attribute(text))
        .ok_or(UNCLASSIFIED)
}

/// Creates the mark tagged `tag` in the default collection, with an empty secret.
async fn create_mark(bus: &Bus, tag: &StoreTag) -> Result<(), BusFailure> {
    let session = open_plain_session(bus).await?;
    let collection = default_collection(bus).await?;
    let new_item = NewItem {
        label: MARK_LABEL,
        attributes: mark_attributes(tag),
        secret: &[],
    };
    create_new_item(bus, &session, &collection, new_item).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mark_counts_are_capped_before_any_mark_is_read() {
        assert_eq!(check_mark_counts(0, 0), Ok(()));
        assert_eq!(check_mark_counts(STORE_MARK_CAP, 0), Ok(()));
        assert_eq!(check_mark_counts(STORE_MARK_CAP + 1, 0), Err(UNCLASSIFIED));
        assert_eq!(check_mark_counts(STORE_MARK_CAP, 1), Err(UNCLASSIFIED));
        assert_eq!(check_mark_counts(usize::MAX, usize::MAX), Err(UNCLASSIFIED));
    }

    #[test]
    fn marks_only_in_the_locked_list_are_store_locked() {
        assert_eq!(check_mark_counts(0, 1), Err(STORE_LOCKED));
        assert_eq!(check_mark_counts(1, 1), Ok(()));
        assert_eq!(presence_of_a_mark(0, 1), Err(STORE_LOCKED));
    }

    #[test]
    fn a_create_needs_the_mark_of_its_name_here() {
        assert_eq!(mark_required(true), Ok(()));
        assert_eq!(mark_required(false), Err(UNCLASSIFIED));
    }

    #[test]
    fn a_mark_is_here_only_when_the_exact_search_finds_it_unlocked() {
        assert_eq!(presence_of_a_mark(0, 0), Ok(false));
        assert_eq!(presence_of_a_mark(1, 0), Ok(true));
        assert_eq!(presence_of_a_mark(2, 1), Ok(true));
    }

    #[test]
    fn a_mark_holds_only_the_service_and_its_tag() {
        let boot = BootTag::of_this_boot().expect("a canonical boot id");
        let tag = StoreTag::new_unique(&boot);
        let attributes = mark_attributes(&tag);
        assert_eq!(attributes.len(), 2);
        assert_eq!(attributes["service"], "pigeon-swarm-store");
        assert_eq!(attributes["store"], tag.as_str());
        assert_eq!(
            every_mark(),
            HashMap::from([("service", "pigeon-swarm-store")])
        );
        assert_ne!(
            MARK_SERVICE_VALUE, "pigeon-swarm",
            "no item search finds a mark"
        );
    }
}
