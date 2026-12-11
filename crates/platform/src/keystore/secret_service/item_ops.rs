// SPDX-License-Identifier: AGPL-3.0-only
//! The read and the removal of a T1 item (ADR 0008 section 2.7; spec section 3.15.5),
//! each inside the mark window of its name ([`mark_window`]).
//!
//! A proven absence is read with the store mark and the witness of the name (spec
//! section 3.15.5, Prepare and the store mark, The witness of a name; modules
//! `store_mark` and `witness`): a read is key loss only when the name was prepared
//! in this store and its witness is here, and a removal is final only when the name
//! is also from another boot. Whether the name was prepared here is the opening mark
//! read of the window, the first call of the operation; the closing read decides
//! whether the answer stands. A removal of a present item deletes the item, then its
//! witness, each `Delete` right after the search that listed its path.
//!
//! The value leaves only `GetSecret`, as a [`Zeroizing`] local that reaches `out`
//! only once the closing mark read agreed (ADR 0008 section 2.3 rule 7 (a)).

use pigeon_secret_bus::Bus;
use zbus::{Message, ObjectPath, OwnedObjectPath};
use zeroize::Zeroizing;

use super::boot::BootTag;
use super::classify::{BusFailure, delete_outcome_of};
use super::locator::ItemName;
use super::mark_window;
use super::service_calls::{
    ITEM_INTERFACE, open_plain_session, parse_reply, refuse_a_prompt, search, the_one_match,
    write_stored_value,
};
use super::witness::{
    a_proven_absence_counts, delete_the_witness_of, witness_after_a_proven_absence,
};
use crate::keystore::{FactorSourceError, KeyLossReason, RawOutput, Removal, TemporaryReason};

/// Reads the value of the item named `name` into `out` and returns its length.
///
/// The opening mark read, the search and, when it finds nothing, the proof of
/// absence come first, so the first call of the connection is never `OpenSession`
/// (spec section 3.15.5, Create). The plain session opens only on the
/// present path, right before `GetSecret`, so an absence needs no session: six calls
/// with the handshake for a present item, and at most two repeats of the first
/// `SearchItems` on its first-call race answer (ADR 0008 section 2.7 Create).
pub(super) async fn read_item(
    bus: Bus,
    name: &ItemName,
    out: &mut RawOutput,
) -> Result<usize, BusFailure> {
    let value = mark_window::within_the_mark_window(&bus, &name.store_tag(), |prepared_here| {
        read_value(&bus, name, prepared_here)
    })
    .await?;
    write_stored_value(&value, out).map_err(BusFailure::Answered)
}

/// The value of the one item named `name`, or the answer of a proven absence from
/// whether the name was prepared in this store and its witness is here.
async fn read_value(
    bus: &Bus,
    name: &ItemName,
    prepared_here: bool,
) -> Result<Zeroizing<Vec<u8>>, BusFailure> {
    let Some(item) = the_one_match(bus, name).await? else {
        let witness_here = witness_after_a_proven_absence(bus, name, prepared_here).await?;
        return Err(BusFailure::Answered(read_answer_on_proven_absence(
            prepared_here,
            witness_here,
        )));
    };
    let session = open_plain_session(bus).await?;
    let reply = bus
        .call(
            item.as_str(),
            ITEM_INTERFACE,
            "GetSecret",
            &ObjectPath::from(&session),
        )
        .await?;
    secret_value_of(&reply)
}

/// The value of a `GetSecret` reply, in its zeroizing type from the parse on: it is
/// written to the output or dropped there, never copied.
pub(super) fn secret_value_of(reply: &Message) -> Result<Zeroizing<Vec<u8>>, BusFailure> {
    let body = reply.body();
    let (_, _, value, _): (OwnedObjectPath, Vec<u8>, Vec<u8>, String) = body
        .deserialize()
        .map_err(|_| BusFailure::UNREADABLE_REPLY)?;
    Ok(Zeroizing::new(value))
}

/// The answer of a read whose item the store proved absent, from whether the name
/// was prepared in this store and its witness is here (spec section 3.15.5, Prepare
/// and the store mark, The witness of a name): key loss only when the absence counts
/// ([`a_proven_absence_counts`]). A name whose store tag is not a mark here was
/// prepared in another store, which may still hold the item (a provider swap), and a
/// store without the witness may be a copy taken before the item landed: temporary,
/// never a restore.
pub(super) const fn read_answer_on_proven_absence(
    prepared_here: bool,
    witness_here: bool,
) -> FactorSourceError {
    if a_proven_absence_counts(prepared_here, witness_here) {
        FactorSourceError::KeyLost(KeyLossReason::KeyMissing)
    } else {
        FactorSourceError::Temporary(TemporaryReason::Unclassified)
    }
}

/// Deletes the one item named `name`, then its witness, and says what it found (spec
/// section 3.15.5). An item that is not there is reported only when the store can
/// prove it, and then as final only for a name of another boot prepared in this
/// store whose witness is here: `boot` is the boot this call runs in.
pub(super) async fn remove_item(
    bus: Bus,
    name: &ItemName,
    boot: &BootTag,
) -> Result<Removal, BusFailure> {
    mark_window::within_the_mark_window(&bus, &name.store_tag(), |prepared_here| {
        remove_value(&bus, name, boot, prepared_here)
    })
    .await
}

/// The `Delete` of the one item named `name` and of its witness, or the removal of a
/// proven absence, which deletes nothing. `Deleted` only once both `Delete` calls
/// answered the prompt `/` (or the witness search listed none).
async fn remove_value(
    bus: &Bus,
    name: &ItemName,
    boot: &BootTag,
    prepared_here: bool,
) -> Result<Removal, BusFailure> {
    let Some(item) = the_one_match(bus, name).await? else {
        let witness_here = witness_after_a_proven_absence(bus, name, prepared_here).await?;
        return Ok(removal_on_proven_absence(
            name.is_from_boot(boot),
            prepared_here,
            witness_here,
        ));
    };
    let removal = delete_the_item(bus, &item, name).await?;
    delete_the_witness_of(bus, name).await?;
    Ok(removal)
}

/// The `Delete` of the one match `item` of `name`, sent right after the search that
/// listed it: `Deleted` on the prompt `/`, or on `UnknownMethod` once the name search
/// sent after it lists nothing ([`removal_of_an_object_that_is_gone`]).
async fn delete_the_item(
    bus: &Bus,
    item: &OwnedObjectPath,
    name: &ItemName,
) -> Result<Removal, BusFailure> {
    match bus.call(item.as_str(), ITEM_INTERFACE, "Delete", &()).await {
        Ok(reply) => {
            let prompt: OwnedObjectPath = parse_reply(&reply)?;
            refuse_a_prompt(&prompt).map(|()| Removal::Deleted)
        }
        Err(failure) => {
            delete_outcome_of(&failure.into())?;
            let (unlocked, locked) = search(bus, name).await?;
            removal_of_an_object_that_is_gone(&unlocked, &locked)
        }
    }
}

/// The removal once `Delete` answered that the object of the one match is gone
/// (spec section 3.15.5, `prepare_locator`, `create`, `remove`, `raw_output`):
/// `Deleted` only when the name search sent after it lists no item, unlocked
/// (`unlocked`) or locked (`locked`). `gnome-keyring` 42.1 never exports a deleted
/// path again while it runs, so a database replaced under it can list an item at a
/// path that answers `UnknownMethod`; that item is still there, so the record stays.
/// An item listed only locked is still there too.
const fn removal_of_an_object_that_is_gone(
    unlocked: &[OwnedObjectPath],
    locked: &[OwnedObjectPath],
) -> Result<Removal, BusFailure> {
    if unlocked.is_empty() && locked.is_empty() {
        Ok(Removal::Deleted)
    } else {
        Err(BusFailure::Answered(FactorSourceError::Temporary(
            TemporaryReason::Unclassified,
        )))
    }
}

/// What a proven absence means for the record of the attempt (spec section 3.15.5):
/// final only when no `CreateItem` of the name can still land (it was prepared in
/// another boot) and the absence counts ([`a_proven_absence_counts`]: the store that
/// answered is the one it was prepared in, its mark is here, and it holds the
/// witness of the name, so the item once landed in it). Anything else may still
/// appear: pending.
pub(super) const fn removal_on_proven_absence(
    from_this_boot: bool,
    prepared_here: bool,
    witness_here: bool,
) -> Removal {
    if !from_this_boot && a_proven_absence_counts(prepared_here, witness_here) {
        Removal::AbsentFinal
    } else {
        Removal::AbsentPending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gone_object_is_deleted_only_when_the_name_search_after_it_lists_nothing() {
        let path = |text: &str| OwnedObjectPath::try_from(text).expect("a valid object path");
        let item = vec![path("/org/freedesktop/secrets/collection/login/1")];
        let other = vec![path("/org/freedesktop/secrets/collection/login/2")];
        let still_there = || {
            Err(BusFailure::Answered(FactorSourceError::Temporary(
                TemporaryReason::Unclassified,
            )))
        };
        // Each half of the emptiness test alone keeps the record: an item listed
        // unlocked, one listed only locked, and one in each list.
        let rows = [
            (Vec::new(), Vec::new(), Ok(Removal::Deleted)),
            (item.clone(), Vec::new(), still_there()),
            (Vec::new(), item.clone(), still_there()),
            (item, other, still_there()),
        ];
        for (unlocked, locked, removal) in rows {
            assert_eq!(
                removal_of_an_object_that_is_gone(&unlocked, &locked),
                removal,
                "{unlocked:?} {locked:?}"
            );
        }
    }
}
