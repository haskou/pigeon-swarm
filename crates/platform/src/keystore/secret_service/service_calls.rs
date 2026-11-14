// SPDX-License-Identifier: AGPL-3.0-only
//! The hand-written Secret Service calls of the T1 adapter (ADR 0008 section 2.3
//! rule 5, holder H6, H10, H13; D-Bus API of the freedesktop Secret Service 0.2):
//! a plain session, a service-wide search, exactly one match or a refusal,
//! `replace = false`, and no `Prompt` call on any path.
//!
//! The value enters only `CreateItem` and leaves only `GetSecret`, in the plain
//! session the user signed (ADR 0008 section 2.3 rule 7 (b)).
//!
//! A proven absence is read with the store mark of the name (card PS-966, holder
//! SL-HOLD-PS966 H5 and H6, module `store_mark`): a read is key loss only when the
//! name was prepared in this store, and a removal is final only when the name is
//! also from another boot.

use std::collections::HashMap;

use zbus::{Message, ObjectPath, OwnedObjectPath, Variant};
use zeroize::Zeroizing;

use super::boot::BootTag;
use super::bus::{Bus, FirstCall};
use super::classify::{BusFailure, delete_outcome_of};
use super::locator::ItemName;
use super::store_mark;
use crate::keystore::{
    FactorSourceError, KeyLossReason, RawOutput, Removal, T1Value, TemporaryReason,
};

/// The object path of the Service.
pub(super) const SERVICE_PATH: &str = "/org/freedesktop/secrets";
/// The interface of the Service object.
pub(super) const SERVICE_INTERFACE: &str = "org.freedesktop.Secret.Service";
const COLLECTION_INTERFACE: &str = "org.freedesktop.Secret.Collection";
/// The interface of an item, for its methods and its properties.
pub(super) const ITEM_INTERFACE: &str = "org.freedesktop.Secret.Item";
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";

/// The object path that means "no object": no alias, no prompt needed.
pub(super) const NO_OBJECT: &str = "/";
/// The alias of the collection the adapter writes into; never created by it.
pub(super) const DEFAULT_ALIAS: &str = "default";
/// The attribute that marks every item of this application, and every store mark.
pub(super) const SERVICE_ATTRIBUTE: &str = "service";
/// Its constant value: no profile data (ADR 0008 section 2.10).
const SERVICE_VALUE: &str = "pigeon-swarm";
/// The attribute that holds the item name.
const ACCOUNT_ATTRIBUTE: &str = "account";
/// The constant label of an item: no profile data.
const ITEM_LABEL: &str = "Pigeon Swarm device key";
const LABEL_PROPERTY: &str = "org.freedesktop.Secret.Item.Label";
const ATTRIBUTES_PROPERTY: &str = "org.freedesktop.Secret.Item.Attributes";
/// The item property that holds the attributes, read through `Properties.Get`.
pub(super) const ATTRIBUTES: &str = "Attributes";
/// The content type of the stored value.
const CONTENT_TYPE: &str = "application/octet-stream";

const STORE_LOCKED: BusFailure =
    BusFailure::Answered(FactorSourceError::Temporary(TemporaryReason::StoreLocked));
const UNCLASSIFIED: BusFailure =
    BusFailure::Answered(FactorSourceError::Temporary(TemporaryReason::Unclassified));
const ADAPTER_FAULT: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::AdapterFault);

/// The body of `reply` as `Reply`; a body of another shape is unclassified.
pub(super) fn parse_reply<Reply>(reply: &Message) -> Result<Reply, BusFailure>
where
    for<'body> Reply: zbus::wire::DynamicDeserialize<'body> + 'static,
{
    reply
        .body()
        .deserialize()
        .map_err(|_| BusFailure::Unclassified)
}

/// The default collection reported by `ReadAlias`. `/` means none: the store is
/// there but has nowhere to write, which is temporary, never key loss.
fn default_collection_from_alias(alias: OwnedObjectPath) -> Result<OwnedObjectPath, BusFailure> {
    if alias.as_str() == NO_OBJECT {
        return Err(UNCLASSIFIED);
    }
    Ok(alias)
}

/// A reply that asks for a prompt path other than `/` stops here: nothing further
/// is sent and `Prompt` is never called, so the adapter opens no dialog (holder H13).
pub(super) fn refuse_a_prompt(prompt: &OwnedObjectPath) -> Result<(), BusFailure> {
    if prompt.as_str() == NO_OBJECT {
        Ok(())
    } else {
        Err(STORE_LOCKED)
    }
}

/// Copies a stored value into `out`, only if it has the exact length of a T1 value.
pub(super) fn write_stored_value(
    value: &[u8],
    out: &mut RawOutput,
) -> Result<usize, FactorSourceError> {
    if value.len() != T1Value::LEN || out.len() != T1Value::LEN {
        return Err(ADAPTER_FAULT);
    }
    out.buffer_mut().copy_from_slice(value);
    Ok(T1Value::LEN)
}

fn attributes_of(name: &ItemName) -> HashMap<&str, &str> {
    HashMap::from([
        (SERVICE_ATTRIBUTE, SERVICE_VALUE),
        (ACCOUNT_ATTRIBUTE, name.as_str()),
    ])
}

/// The property `name` of `interface` at `path`, as the reply of `Properties.Get`.
pub(super) async fn property(
    bus: &Bus,
    path: &str,
    interface: &str,
    name: &str,
) -> Result<Message, BusFailure> {
    bus.call(path, PROPERTIES_INTERFACE, "Get", &(interface, name))
        .await
}

/// A plain session (ADR 0008 section 2.3 rule 7 (b)).
pub(super) async fn open_plain_session(bus: &Bus) -> Result<OwnedObjectPath, BusFailure> {
    let reply = bus
        .call(
            SERVICE_PATH,
            SERVICE_INTERFACE,
            "OpenSession",
            &("plain", Variant::new("")),
        )
        .await?;
    let body = reply.body();
    let (_, session): (Variant<'_>, OwnedObjectPath) =
        body.deserialize().map_err(|_| BusFailure::Unclassified)?;
    Ok(session)
}

/// `ReadAlias("default")`; as the first call of an operation, sent again on the
/// first-call race answer (`Bus::call_first`).
async fn default_alias(bus: &Bus) -> Result<OwnedObjectPath, BusFailure> {
    let reply = bus.call_first(FirstCall::DefaultAlias).await?;
    parse_reply(&reply)
}

/// The default collection, the one the adapter writes into.
pub(super) async fn default_collection(bus: &Bus) -> Result<OwnedObjectPath, BusFailure> {
    default_collection_from_alias(default_alias(bus).await?)
}

async fn collection_is_locked(bus: &Bus, collection: &str) -> Result<bool, BusFailure> {
    let reply = property(bus, collection, COLLECTION_INTERFACE, "Locked").await?;
    let body = reply.body();
    let locked: Variant<'_> = body.deserialize().map_err(|_| BusFailure::Unclassified)?;
    locked.downcast().map_err(|_| BusFailure::Unclassified)
}

/// One lock flag per collection the store lists, in its order.
async fn lock_flags_of_every_collection(bus: &Bus) -> Result<Vec<bool>, BusFailure> {
    let reply = property(bus, SERVICE_PATH, SERVICE_INTERFACE, "Collections").await?;
    let body = reply.body();
    let collections: Variant<'_> = body.deserialize().map_err(|_| BusFailure::Unclassified)?;
    let collections: Vec<OwnedObjectPath> = collections
        .downcast()
        .map_err(|_| BusFailure::Unclassified)?;
    let mut lock_flags = Vec::with_capacity(collections.len());
    for collection in &collections {
        lock_flags.push(collection_is_locked(bus, collection.as_str()).await?);
    }
    Ok(lock_flags)
}

/// What an empty search means, from the facts alone (ADR 0008 section 2.7, holder
/// C3). The item is proven absent only in a store with a default collection and at
/// least one listed collection, every one unlocked: a wrong "key lost" sends the
/// user to a restore, the more harmful error (ADR 0008 section 2.3 rule 1). A locked
/// collection comes first because it is the answer the user can act on.
fn absence_from(has_default_collection: bool, lock_flags: &[bool]) -> Result<(), BusFailure> {
    if lock_flags.contains(&true) {
        return Err(STORE_LOCKED);
    }
    if !has_default_collection || lock_flags.is_empty() {
        return Err(UNCLASSIFIED);
    }
    Ok(())
}

/// Asks the store for the facts of [`absence_from`], once a search found nothing.
async fn require_proof_of_absence(bus: &Bus) -> Result<(), BusFailure> {
    let has_default_collection = default_alias(bus).await?.as_str() != NO_OBJECT;
    let lock_flags = lock_flags_of_every_collection(bus).await?;
    absence_from(has_default_collection, &lock_flags)
}

/// The items whose attributes include `attributes`, in the whole store:
/// (unlocked, locked). As the first call of an operation, sent again on the
/// first-call race answer (`Bus::call_first`).
pub(super) async fn search_by(
    bus: &Bus,
    attributes: &HashMap<&str, &str>,
) -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>), BusFailure> {
    let reply = bus.call_first(FirstCall::ServiceSearch(attributes)).await?;
    parse_reply(&reply)
}

/// The items named `name` in the whole store: (unlocked, locked).
async fn search(
    bus: &Bus,
    name: &ItemName,
) -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>), BusFailure> {
    search_by(bus, &attributes_of(name)).await
}

/// The one unlocked item named `name`, or `None` when the store proves there is
/// none (holder H10). Never picks the first of several, and never reads only the
/// default collection: an alias change would fake a key loss.
async fn the_one_match(bus: &Bus, name: &ItemName) -> Result<Option<OwnedObjectPath>, BusFailure> {
    let (unlocked, locked) = search(bus, name).await?;
    match (unlocked.as_slice(), locked.as_slice()) {
        ([], []) => require_proof_of_absence(bus).await.map(|()| None),
        ([item], []) => Ok(Some(item.clone())),
        ([], [_]) => Err(STORE_LOCKED),
        _ => Err(UNCLASSIFIED),
    }
}

/// `Present` of `available`: a default collection that is there and unlocked.
pub(super) async fn require_an_unlocked_default_collection(bus: Bus) -> Result<(), BusFailure> {
    let collection = default_collection(&bus).await?;
    if collection_is_locked(&bus, collection.as_str()).await? {
        return Err(STORE_LOCKED);
    }
    Ok(())
}

/// Stores `value` as a new item named `name` in the default collection (holder H6):
/// any hit of the service-wide search writes nothing, and `replace = false`. The
/// store that answers must hold the mark of the name (ruling SL-ASK-PS966 C1): an
/// item never lands under a name prepared in another store, so a proven absence in
/// the store of the mark stays a proof. Six calls with the handshake, under the one
/// deadline of the operation, and at most two repeats of the first `ReadAlias` on
/// its first-call race answer (ADR 0008 section 2.7 Create).
///
/// `OpenSession` is never the first call of a connection (PS-1100): `gnome-keyring`
/// 42.1 makes the record of a caller from an idle callback after the first message,
/// and a raced `OpenSession` aborts the daemon. `ReadAlias` goes first, and the search,
/// the mark and the `CreateItem` stay adjacent after the session (ruling SL-ASK-PS966 C1).
pub(super) async fn create_item(
    bus: Bus,
    name: &ItemName,
    value: &T1Value,
) -> Result<(), BusFailure> {
    let collection = default_collection(&bus).await?;
    let session = open_plain_session(&bus).await?;
    let (unlocked, locked) = search(&bus, name).await?;
    if !unlocked.is_empty() || !locked.is_empty() {
        return Err(UNCLASSIFIED);
    }
    store_mark::require_the_mark_of(&bus, &name.store_tag()).await?;
    write_new_item(&bus, &session, &collection, name, value).await
}

/// The `CreateItem` call: a new item beside anything else of that name, because
/// `replace = false` never overwrites (holder H6, measured on `gnome-keyring` 42.1).
async fn write_new_item(
    bus: &Bus,
    session: &OwnedObjectPath,
    collection: &OwnedObjectPath,
    name: &ItemName,
    value: &T1Value,
) -> Result<(), BusFailure> {
    let new_item = NewItem {
        label: ITEM_LABEL,
        attributes: attributes_of(name),
        secret: value.bytes().as_slice(),
    };
    create_new_item(bus, session, collection, new_item).await
}

/// What [`create_new_item`] writes: a constant label, the attributes and the secret.
pub(super) struct NewItem<'a> {
    /// The label of the item; never profile data.
    pub(super) label: &'a str,
    /// The attributes of the item; never profile data.
    pub(super) attributes: HashMap<&'a str, &'a str>,
    /// The stored bytes.
    pub(super) secret: &'a [u8],
}

/// One `CreateItem` in `collection` with `replace = false`. A prompt path other than
/// `/` stops here, and an item path `/` is unclassified.
pub(super) async fn create_new_item(
    bus: &Bus,
    session: &OwnedObjectPath,
    collection: &OwnedObjectPath,
    new_item: NewItem<'_>,
) -> Result<(), BusFailure> {
    let properties = HashMap::from([
        (LABEL_PROPERTY, Variant::new(new_item.label)),
        (ATTRIBUTES_PROPERTY, Variant::from(new_item.attributes)),
    ]);
    let no_parameters: &[u8] = &[];
    let secret = (
        ObjectPath::from(session),
        no_parameters,
        new_item.secret,
        CONTENT_TYPE,
    );
    let replace = false;
    let reply = bus
        .call(
            collection.as_str(),
            COLLECTION_INTERFACE,
            "CreateItem",
            &(properties, secret, replace),
        )
        .await?;
    let (item, prompt): (OwnedObjectPath, OwnedObjectPath) = parse_reply(&reply)?;
    refuse_a_prompt(&prompt)?;
    if item.as_str() == NO_OBJECT {
        return Err(UNCLASSIFIED);
    }
    Ok(())
}

/// [`create_item`] without its search, for the test that `replace = false` holds by
/// itself when something creates the name after the search. The same order as
/// [`create_item`]: `OpenSession` is never the first call.
#[cfg(test)]
pub(super) async fn create_item_past_the_search(
    bus: Bus,
    name: &ItemName,
    value: &T1Value,
) -> Result<(), BusFailure> {
    let collection = default_collection(&bus).await?;
    let session = open_plain_session(&bus).await?;
    write_new_item(&bus, &session, &collection, name, value).await
}

/// Reads the value of the item named `name` into `out` and returns its length.
///
/// The search and, when it finds nothing, the proof of absence come first, so the
/// first call of the connection is never `OpenSession` (PS-1100, see [`create_item`]).
/// The plain session opens only on the present path, right before `GetSecret`, so an
/// absence needs no session: four calls with the handshake for a present item, and
/// at most two repeats of the first `SearchItems` on its first-call race answer
/// (ADR 0008 section 2.7 Create).
pub(super) async fn read_item(
    bus: Bus,
    name: &ItemName,
    out: &mut RawOutput,
) -> Result<usize, BusFailure> {
    let Some(item) = the_one_match(&bus, name).await? else {
        return Err(absence_on_read(&bus, name).await?);
    };
    let session = open_plain_session(&bus).await?;
    let reply = bus
        .call(
            item.as_str(),
            ITEM_INTERFACE,
            "GetSecret",
            &ObjectPath::from(&session),
        )
        .await?;
    let body = reply.body();
    let (_, _, value, _): (OwnedObjectPath, Vec<u8>, Vec<u8>, String) =
        body.deserialize().map_err(|_| BusFailure::Unclassified)?;
    let value = Zeroizing::new(value);
    write_stored_value(&value, out).map_err(BusFailure::Answered)
}

/// What a read answers when the store proves the item named `name` absent: key loss
/// only when the name was prepared in this store (holder SL-HOLD-PS966 H6). A name
/// whose store tag is not a mark here was prepared in another store, which may still
/// hold the item (a provider swap): temporary, never a restore.
async fn absence_on_read(bus: &Bus, name: &ItemName) -> Result<BusFailure, BusFailure> {
    let prepared_here = store_mark::is_a_mark_here(bus, &name.store_tag()).await?;
    Ok(BusFailure::Answered(read_answer_on_proven_absence(
        prepared_here,
    )))
}

/// The answer of a read whose item the store proved absent, from whether the name
/// was prepared in this store.
const fn read_answer_on_proven_absence(prepared_here: bool) -> FactorSourceError {
    if prepared_here {
        FactorSourceError::KeyLost(KeyLossReason::KeyMissing)
    } else {
        FactorSourceError::Temporary(TemporaryReason::Unclassified)
    }
}

/// Deletes the one item named `name` and says what it found (holder SL-HOLD-PS966
/// H5). An item that is not there is reported only when the store can prove it
/// (holder C3), and then as final only for a name of another boot prepared in this
/// store: `boot` is the boot this call runs in.
pub(super) async fn remove_item(
    bus: Bus,
    name: &ItemName,
    boot: &BootTag,
) -> Result<Removal, BusFailure> {
    let Some(item) = the_one_match(&bus, name).await? else {
        return removal_on_absence(&bus, name, boot).await;
    };
    match bus.call(item.as_str(), ITEM_INTERFACE, "Delete", &()).await {
        Ok(reply) => {
            let prompt: OwnedObjectPath = parse_reply(&reply)?;
            refuse_a_prompt(&prompt).map(|()| Removal::Deleted)
        }
        Err(failure) => delete_outcome_of(&failure).map(|()| Removal::Deleted),
    }
}

/// The removal of a name the store proved absent. The store mark is asked only for
/// a name of another boot: a name of this boot is pending whatever the store.
async fn removal_on_absence(
    bus: &Bus,
    name: &ItemName,
    boot: &BootTag,
) -> Result<Removal, BusFailure> {
    let from_this_boot = name.is_from_boot(boot);
    if from_this_boot {
        return Ok(removal_on_proven_absence(true, false));
    }
    let prepared_here = store_mark::is_a_mark_here(bus, &name.store_tag()).await?;
    Ok(removal_on_proven_absence(false, prepared_here))
}

/// What a proven absence means for the record of the attempt (holder SL-HOLD-PS966
/// H5): final only when no `CreateItem` of the name can still land (it was prepared
/// in another boot, holder F3) and the store that answered is the one it was
/// prepared in (its mark is here, H6). Anything else may still appear: pending.
pub(super) const fn removal_on_proven_absence(
    from_this_boot: bool,
    prepared_here: bool,
) -> Removal {
    if !from_this_boot && prepared_here {
        Removal::AbsentFinal
    } else {
        Removal::AbsentPending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> OwnedObjectPath {
        OwnedObjectPath::try_from(text).expect("a valid object path")
    }

    #[test]
    fn no_default_collection_is_temporary_never_key_loss() {
        assert_eq!(
            default_collection_from_alias(path(NO_OBJECT)),
            Err(UNCLASSIFIED)
        );
        let collection = path("/org/freedesktop/secrets/collection/login");
        assert_eq!(
            default_collection_from_alias(collection.clone()),
            Ok(collection)
        );
    }

    #[test]
    fn absence_needs_a_default_collection_and_a_non_empty_list_with_every_flag_unlocked() {
        let rows: [(bool, &[bool], Result<(), BusFailure>); 6] = [
            (true, &[], Err(UNCLASSIFIED)),
            (true, &[false, false], Ok(())),
            (true, &[false, true], Err(STORE_LOCKED)),
            (false, &[false], Err(UNCLASSIFIED)),
            (false, &[], Err(UNCLASSIFIED)),
            (false, &[true], Err(STORE_LOCKED)),
        ];
        for (has_default_collection, lock_flags, expected) in rows {
            assert_eq!(
                absence_from(has_default_collection, lock_flags),
                expected,
                "default {has_default_collection}, flags {lock_flags:?}"
            );
        }
    }

    #[test]
    fn a_prompt_path_other_than_root_is_store_locked_and_calls_nothing_more() {
        // `refuse_a_prompt` takes no bus: it cannot call anything, and its error
        // stops the operation before the next call.
        assert_eq!(refuse_a_prompt(&path(NO_OBJECT)), Ok(()));
        assert_eq!(
            refuse_a_prompt(&path("/org/freedesktop/secrets/prompt/p1")),
            Err(STORE_LOCKED)
        );
    }

    #[test]
    fn a_stored_value_must_be_exactly_32_bytes() {
        for length in [0, 31, 33, 1 << 20] {
            let mut out = RawOutput::with_length(32).expect("a valid length");
            let value = vec![0x5a; length];
            assert_eq!(write_stored_value(&value, &mut out), Err(ADAPTER_FAULT));
            assert_eq!(out.bytes(), &[0_u8; 32], "out stays untouched");
        }
        let mut out = RawOutput::with_length(32).expect("a valid length");
        assert_eq!(write_stored_value(&[0x5a; 32], &mut out), Ok(32));
        assert_eq!(out.bytes(), &[0x5a; 32]);
    }

    #[test]
    fn a_name_from_another_boot_is_final_only_with_proven_absence() {
        // Called only once the store proved the item absent; every other answer of
        // the search is an error of `the_one_match`, and an error keeps the record.
        let rows = [
            (true, true, Removal::AbsentPending),
            (true, false, Removal::AbsentPending),
            (false, false, Removal::AbsentPending),
            (false, true, Removal::AbsentFinal),
        ];
        for (from_this_boot, prepared_here, expected) in rows {
            assert_eq!(
                removal_on_proven_absence(from_this_boot, prepared_here),
                expected,
                "this boot {from_this_boot}, prepared here {prepared_here}"
            );
        }
    }

    #[test]
    fn a_proven_absence_is_key_loss_only_for_a_name_prepared_in_this_store() {
        assert_eq!(
            read_answer_on_proven_absence(true),
            FactorSourceError::KeyLost(KeyLossReason::KeyMissing)
        );
        assert_eq!(
            read_answer_on_proven_absence(false),
            FactorSourceError::Temporary(TemporaryReason::Unclassified)
        );
    }

    #[test]
    fn item_attributes_hold_only_the_service_and_the_name() {
        let boot = BootTag::of_this_boot().expect("a canonical boot id");
        let name = ItemName::prepared(&boot, &super::super::locator::StoreTag::new_unique(&boot));
        let attributes = attributes_of(&name);
        assert_eq!(attributes.len(), 2);
        assert_eq!(attributes["service"], "pigeon-swarm");
        assert_eq!(attributes["account"], name.as_str());
    }
}
