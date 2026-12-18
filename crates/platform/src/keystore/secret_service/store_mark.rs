// SPDX-License-Identifier: AGPL-3.0-only
//! The store mark (ADR 0008 section 2.10; spec section 3.15.5, Prepare and the
//! store mark): after a provider swap the new store proves a T1 item absent
//! though it sits in the old one, so each store gets one mark, and every T1
//! name carries the tag of its store's mark. A proven absence counts only in a
//! store that holds the mark of the name.
//!
//! - A mark has exactly `service = pigeon-swarm-store`, `store = <tag>`, the
//!   label [`MARK_LABEL`] and an empty secret; it holds no secret and protects
//!   no wrap.
//! - Pigeon never deletes a mark; with several, a new name takes the smallest
//!   tag.
//! - At most `STORE_MARK_CAP` marks are read (module `t1_verdicts`): more is
//!   `Temporary(Unclassified)`; a locked-only mark is `Temporary(StoreLocked)`.
//!
//! Notes: ADR 0008 section 2.10.2, `secret_service/store_mark.rs`.

use std::collections::HashMap;

use pigeon_secret_bus::Bus;
use zbus::{OwnedObjectPath, Variant};

use super::boot::BootTag;
use super::classify::BusFailure;
use super::locator::StoreTag;
use super::mark_window::MarkReply;
use super::service_calls::{
    ATTRIBUTES, ITEM_INTERFACE, NewItem, SERVICE_ATTRIBUTE, create_new_item, default_collection,
    open_plain_session, property, search_by,
};
use crate::keystore::t1_name::{MARK_LABEL, MARK_SERVICE as MARK_SERVICE_VALUE};
#[cfg(test)]
use crate::keystore::t1_verdicts::STORE_MARK_CAP;
use crate::keystore::t1_verdicts::check_mark_counts;

/// The attribute that holds the tag of a mark.
const STORE_ATTRIBUTE: &str = "store";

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
/// store, or a new mark when there is none. At most five calls without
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

/// The exact search of the mark tagged `tag`, one call: the reply that the mark
/// window of an operation reads at both of its ends (`mark_window`).
pub(super) async fn search_the_mark_of(bus: &Bus, tag: &StoreTag) -> Result<MarkReply, BusFailure> {
    let (unlocked, locked) = search_by(bus, &mark_attributes(tag)).await?;
    Ok(MarkReply::new(unlocked, locked))
}

/// The answer of `create` once the opening mark read said whether the mark of its
/// name is here ([`crate::keystore::t1_verdicts::mark_required`]), as a bus failure.
pub(super) fn mark_required(here: bool) -> Result<(), BusFailure> {
    crate::keystore::t1_verdicts::mark_required(here).map_err(BusFailure::Answered)
}

/// The tags of every unlocked mark, once the counts passed [`check_mark_counts`].
async fn marks_of_this_store(bus: &Bus) -> Result<Vec<StoreTag>, BusFailure> {
    let (unlocked, locked) = search_by(bus, &every_mark()).await?;
    check_mark_counts(unlocked.len(), locked.len()).map_err(BusFailure::Answered)?;
    let mut tags = Vec::with_capacity(unlocked.len());
    for mark in &unlocked {
        tags.push(tag_of(bus, mark).await?);
    }
    Ok(tags)
}

/// The tag of the mark at `mark`: its `store` attribute, in its one encoding, or
/// unclassified.
async fn tag_of(bus: &Bus, mark: &OwnedObjectPath) -> Result<StoreTag, BusFailure> {
    let reply = property(bus, mark.as_str(), ITEM_INTERFACE, ATTRIBUTES).await?;
    let body = reply.body();
    let attributes: Variant<'_> = body
        .deserialize()
        .map_err(|_| BusFailure::UNREADABLE_REPLY)?;
    let attributes: HashMap<String, String> = attributes
        .downcast()
        .map_err(|_| BusFailure::UNREADABLE_REPLY)?;
    attributes
        .get(STORE_ATTRIBUTE)
        .and_then(|text| StoreTag::from_attribute(text))
        .ok_or(BusFailure::UNCLASSIFIED)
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
    use pigeon_secret_bus::{CALL_BOUND, OPERATION_DEADLINE};

    use super::*;

    /// `prepare` reads at most every mark after the
    /// handshake and the mark search, so the cap cannot drift from the deadline.
    #[test]
    fn the_mark_cap_fills_the_deadline_after_the_handshake_and_the_mark_search() {
        let calls_of_prepare = u32::try_from(STORE_MARK_CAP + 2).expect("a small cap");
        assert_eq!(CALL_BOUND * calls_of_prepare, OPERATION_DEADLINE);
    }

    #[test]
    fn create_without_the_mark_of_its_name_is_an_answered_bus_failure() {
        assert_eq!(mark_required(true), Ok(()));
        assert_eq!(
            mark_required(false),
            Err(BusFailure::Answered(
                crate::keystore::FactorSourceError::Temporary(
                    crate::keystore::TemporaryReason::Unclassified
                )
            ))
        );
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
