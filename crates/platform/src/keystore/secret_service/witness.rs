// SPDX-License-Identifier: AGPL-3.0-only
//! The witness of a name (spec section 3.15.5, The witness of a name; ADR 0008
//! section 3, row R-A).
//!
//! The mark window ([`super::mark_window`]) cannot tell a store from an older copy of
//! the same store: both hold the same mark. A copy taken before an item landed lacks
//! the item, and its proven absence would read as key loss or retire the record. So
//! `create` writes a second item right after the `CreateItem` of the T1 item returned
//! an item path other than `/` with the prompt `/`, still inside the mark window: the
//! witness of the name. A copy that lacks the item then lacks its witness too.
//!
//! - A witness has exactly the attributes `service = pigeon-swarm-witness` and
//!   `account = <name>`, the constant label [`WITNESS_LABEL`] and an empty secret,
//!   in the default collection the item went to, with `replace = false`. It holds
//!   no secret and protects no wrap: no new secret type. Its service value differs
//!   from the one of a T1 item and of a store mark, so no name search, mark search
//!   or search of every mark lists it.
//! - A proven absence counts (key loss on a read, a final absence on a removal of
//!   another boot) only when the store holds the mark of the name and the witness of
//!   the name ([`a_proven_absence_counts`]). The witness search is sent after a
//!   proven absence only when the opening mark read found the mark here: without
//!   the mark the absence cannot count, whatever the witness search answers.
//! - `remove` of a present item deletes the item, then the witness, so no witness is
//!   left after `Deleted`. The absence paths delete nothing: the evidence is never
//!   removed before the verdict.
//! - Every witness search, witness `CreateItem` and witness `Delete` lies between
//!   the opening and the closing mark read of its operation.

use std::collections::HashMap;

use zbus::OwnedObjectPath;

use super::bus::Bus;
use super::classify::BusFailure;
use super::locator::ItemName;
use super::service_calls::{
    ACCOUNT_ATTRIBUTE, ITEM_INTERFACE, NewItem, SERVICE_ATTRIBUTE, create_new_item, one_listed,
    parse_reply, refuse_a_prompt, search_by,
};

#[cfg(test)]
mod tests;

/// The `service` value of a witness: neither the one of a T1 item nor the one of a
/// store mark, so no item search and no mark search of the adapter lists a witness.
const WITNESS_SERVICE_VALUE: &str = "pigeon-swarm-witness";
/// The constant label of a witness: no profile data (ADR 0008 section 2.10).
const WITNESS_LABEL: &str = "Pigeon Swarm key witness";

/// The attributes of the witness of `name`, and of its exact search.
pub(super) fn witness_attributes(name: &ItemName) -> HashMap<&str, &str> {
    HashMap::from([
        (SERVICE_ATTRIBUTE, WITNESS_SERVICE_VALUE),
        (ACCOUNT_ATTRIBUTE, name.as_str()),
    ])
}

/// What the `CreateItem` of the witness of `name` writes: the constant label, the
/// attributes of [`witness_attributes`] and an empty secret.
pub(super) fn the_new_witness(name: &ItemName) -> NewItem<'_> {
    NewItem {
        label: WITNESS_LABEL,
        attributes: witness_attributes(name),
        secret: &[],
    }
}

/// Whether a proven absence of the item of a name counts (spec section 3.15.5, The
/// witness of a name): only in the store that holds the mark of the name
/// (`prepared_here`) and the witness of the name (`witness_here`). Anywhere else the
/// item may still be in another store, or in a newer state of this one.
pub(super) const fn a_proven_absence_counts(prepared_here: bool, witness_here: bool) -> bool {
    prepared_here && witness_here
}

/// The exact witness search of `name`, one call: (unlocked, locked).
pub(super) async fn the_witness_of(
    bus: &Bus,
    name: &ItemName,
) -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>), BusFailure> {
    search_by(bus, &witness_attributes(name)).await
}

/// Whether the witness of `name` is here, once a search proved its item absent: the
/// witness search is sent only when the opening mark read found the mark here
/// (`prepared_here`), and its reply is read by the one listing rule
/// ([`one_listed`]).
///
/// # Errors
///
/// The failure of the search; `Temporary(StoreLocked)` for a witness listed only
/// locked, `Temporary(Unclassified)` for more than one.
pub(super) async fn witness_after_a_proven_absence(
    bus: &Bus,
    name: &ItemName,
    prepared_here: bool,
) -> Result<bool, BusFailure> {
    if !prepared_here {
        return Ok(false);
    }
    let (unlocked, locked) = the_witness_of(bus, name).await?;
    Ok(one_listed(&unlocked, &locked)?.is_some())
}

/// Writes the witness of `name` in `collection` over `session` (module doc). Called
/// only once the `CreateItem` of the item answered an item path other than `/` and
/// the prompt `/`.
///
/// # Errors
///
/// The failure of [`create_new_item`].
pub(super) async fn create_the_witness(
    bus: &Bus,
    session: &OwnedObjectPath,
    collection: &OwnedObjectPath,
    name: &ItemName,
) -> Result<(), BusFailure> {
    create_new_item(bus, session, collection, the_new_witness(name)).await
}

/// Deletes the witness of `name` once its item is deleted: the witness search, then
/// one `Delete` of the path it listed, right after it. No witness listed is nothing
/// to delete (an item planted past the adapter, or a `create` that ended before its
/// witness).
///
/// # Errors
///
/// The failure of the search or of [`one_listed`], every failure of the `Delete`
/// (an `UnknownMethod` is never read as gone here), and `Temporary(StoreLocked)` for
/// a prompt path other than `/`.
pub(super) async fn delete_the_witness_of(bus: &Bus, name: &ItemName) -> Result<(), BusFailure> {
    let (unlocked, locked) = the_witness_of(bus, name).await?;
    let Some(witness) = one_listed(&unlocked, &locked)? else {
        return Ok(());
    };
    let reply = bus
        .call(witness.as_str(), ITEM_INTERFACE, "Delete", &())
        .await?;
    let prompt: OwnedObjectPath = parse_reply(&reply)?;
    refuse_a_prompt(&prompt)
}
