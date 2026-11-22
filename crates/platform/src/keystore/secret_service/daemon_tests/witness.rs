// SPDX-License-Identifier: AGPL-3.0-only
//! The witness of a name against a real `gnome-keyring-daemon` (spec section 3.15.5,
//! The witness of a name; ADR 0008 section 3, rows R-A to R-D; holder
//! SL-HOLD-PS1480 W1 to W10 and its probe).
//!
//! `create` writes the witness right after the `CreateItem` of the item, inside the
//! mark window, so a copy of the store that lacks the item lacks its witness too
//! (`gnome-keyring` 42.1 replaces the whole database file before each `CreateItem`
//! reply). A proven absence counts only beside the witness: W1 and W2 replace the
//! pin of row R-A (T8 of SL-HOLD-PS1071), W3 pins row R-D, and W8 to W10 switch the
//! backing database right before each witness call ([`super::mark_window`]).

use super::super::address::BusEnvironment;
use super::super::bus::run_on_bus;
use super::super::locator::StoreTag;
use super::super::service_calls::{default_collection, open_plain_session};
use super::super::witness::{create_the_witness, the_witness_of};
use super::harness::{SESSION, require_the_session};
use super::mark_window::{
    Database, Databases, FOREIGN_ACCOUNT, RULED_CALLS_OF_A_PRESENT_REMOVAL, SEARCH_ITEMS,
    SECOND_FOREIGN_ACCOUNT, a_switch_to, assert_the_switches, calls_of, foreign_paths, items_named,
    plant_before_the_nth, read_answer, removal_of, restart_the_daemon,
    ruled_calls_of_a_proven_absence, save_as, switch,
};
use super::{
    DAEMON_SCHEMA_ATTRIBUTE, KEY_MISSING, MARKER_VALUE, UNCLASSIFIED, a_new_locator,
    a_prepared_locator, create_of_its_boot, delete_the_item_past_the_adapter, name_in,
    of_another_boot, read_back, store_value, stored, this_boot,
};
use crate::key_files::MAX_ATTEMPTS;
use crate::keystore::{KeyLocator, Removal, T1Value, retires_the_record};

/// The witnesses of the name of `locator` in the live database, through the exact
/// witness search of the adapter: (unlocked, locked).
pub(super) fn witnesses_of(locator: &KeyLocator) -> (Vec<String>, Vec<String>) {
    let name = name_in(locator);
    let (unlocked, locked) = run_on_bus(&BusEnvironment::of_process(), |bus| async move {
        the_witness_of(&bus, &name).await
    })
    .expect("the witness search answers");
    let texts = |paths: Vec<zbus::OwnedObjectPath>| -> Vec<String> {
        paths.iter().map(|path| path.as_str().to_owned()).collect()
    };
    (texts(unlocked), texts(locked))
}

/// The one unlocked witness of the name of `locator` in the live database.
fn the_witness_path_of(locator: &KeyLocator) -> String {
    match witnesses_of(locator) {
        (unlocked, locked) if unlocked.len() == 1 && locked.is_empty() => unlocked[0].clone(),
        other => panic!("one unlocked witness expected, found {other:?}"),
    }
}

/// How many unlocked witnesses of the name of `locator` the live database holds.
fn witnesses_named(locator: &KeyLocator) -> usize {
    let (unlocked, locked) = witnesses_of(locator);
    assert!(locked.is_empty(), "{locked:?}");
    unlocked.len()
}

/// Writes the witness of the name of `locator` in the default collection of the
/// live database, past the adapter's `create`: as a store would hold it whose mark
/// is not the one of the name. `ReadAlias` goes first: `OpenSession` is never the
/// first call of a connection.
fn plant_the_witness_of(locator: &KeyLocator) {
    let name = name_in(locator);
    run_on_bus(&BusEnvironment::of_process(), |bus| async move {
        let collection = default_collection(&bus).await?;
        let session = open_plain_session(&bus).await?;
        create_the_witness(&bus, &session, &collection, &name).await
    })
    .expect("the store takes the witness");
    assert_eq!(witnesses_named(locator), 1, "the witness is planted");
}

/// W1 (replaces the read half of T8, row R-A; killer K1, the witness half of the
/// rule dropped): a copy of the store taken after its mark and before the item
/// holds the same mark at the same path and lacks the item and its witness. Served
/// between two operations, or switched in before the name search, a read of the
/// item is `Temporary(Unclassified)`, never key loss, and writes no byte; the item
/// reads back from the original database.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_stale_copy_without_the_witness_reads_temporary_not_key_lost() {
    require_the_session();
    let databases = Databases::with_another_mark();
    // The first `prepare` writes the mark of the store: the copy holds it.
    a_prepared_locator();
    save_as(&databases, Database::StaleCopy);
    let locator = stored(MARKER_VALUE);

    switch(&databases, Database::StaleCopy);
    let between = read_answer(&locator);
    switch(&databases, Database::Original);
    plant_before_the_nth(
        SEARCH_ITEMS,
        2,
        a_switch_to(&databases, Database::StaleCopy),
    );
    let inside = read_answer(&locator);
    assert_the_switches(
        &databases,
        &[Database::StaleCopy, Database::Original, Database::StaleCopy],
    );
    switch(&databases, Database::Original);

    assert_eq!(between, (Err(UNCLASSIFIED), [0; T1Value::LEN]), "between");
    assert_eq!(inside, (Err(UNCLASSIFIED), [0; T1Value::LEN]), "inside");
    assert_eq!(read_back(&locator), MARKER_VALUE);
}

/// W2 (replaces the removal half of T8, row R-A; killer K1): a name of another
/// boot whose item and witness landed in the original database. The stale copy,
/// served between two operations or switched in before the name search, proves the
/// item absent but holds no witness: `AbsentPending`, the record kept, and the item
/// and its witness stay in the original database.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_stale_copy_without_the_witness_keeps_the_record_of_a_name_of_another_boot() {
    require_the_session();
    let databases = Databases::with_another_mark();
    let tag = name_in(&a_prepared_locator()).store_tag();
    save_as(&databases, Database::StaleCopy);
    let locator = of_another_boot(&tag);
    create_of_its_boot(&locator);

    switch(&databases, Database::StaleCopy);
    let between = removal_of(&locator);
    switch(&databases, Database::Original);
    plant_before_the_nth(
        SEARCH_ITEMS,
        2,
        a_switch_to(&databases, Database::StaleCopy),
    );
    let inside = removal_of(&locator);
    assert_the_switches(
        &databases,
        &[Database::StaleCopy, Database::Original, Database::StaleCopy],
    );
    switch(&databases, Database::Original);

    for (when, removal) in [("between", between), ("inside", inside)] {
        assert_eq!(removal, Ok(Removal::AbsentPending), "{when}");
        assert!(!retires_the_record(&removal), "{when}: the record stays");
    }
    assert_eq!(
        (items_named(&locator), witnesses_named(&locator)),
        (1, 1),
        "the item and its witness stay in the original database"
    );
}

/// W3 (liveness, killer K3; the pin of row R-D): the item is gone and its witness
/// is here, in the store of the mark of the name, as after another program deleted
/// the item. A read is `KeyLost(KeyMissing)` and writes no byte; a removal of a
/// name of another boot is `AbsentFinal`, retires the record and deletes nothing,
/// so the witness stays. A copy that holds the witness without the item (row R-D)
/// answers the same, within the count and size bound of row R-A.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_witness_without_its_item_in_the_store_of_the_mark_is_key_loss_and_final() {
    require_the_session();
    SESSION.start_keyring();
    let of_this_boot = stored(MARKER_VALUE);
    delete_the_item_past_the_adapter(&of_this_boot);
    let lost = of_another_boot(&name_in(&of_this_boot).store_tag());
    create_of_its_boot(&lost);
    delete_the_item_past_the_adapter(&lost);

    let read = read_answer(&of_this_boot);
    let removal = removal_of(&lost);

    assert_eq!(read, (Err(KEY_MISSING), [0; T1Value::LEN]));
    assert_eq!(removal, Ok(Removal::AbsentFinal));
    assert!(retires_the_record(&removal));
    assert_eq!(
        (witnesses_named(&of_this_boot), witnesses_named(&lost)),
        (1, 1),
        "an absence deletes no witness"
    );
    assert_eq!(MAX_ATTEMPTS, 8, "the count bound of R-A and R-D");
    assert_eq!(T1Value::LEN, 32, "the size bound of R-A and R-D");
}

/// W4 (killer K4, the boot half of the removal rule dropped): a name of this boot
/// whose item is gone beside its witness may still have a `CreateItem` queued: the
/// removal is `AbsentPending` and keeps the record, the witness stays.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_removal_of_this_boot_beside_the_witness_stays_pending() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    delete_the_item_past_the_adapter(&locator);

    let removal = removal_of(&locator);

    assert_eq!(removal, Ok(Removal::AbsentPending));
    assert!(!retires_the_record(&removal), "the record stays");
    assert_eq!(witnesses_named(&locator), 1);
}

/// W5 (killer K6, the gate of the witness search removed; the daemon side of the
/// mark half, K2, whose killer is PW1): a witness of a name whose store tag is no
/// mark here makes no key loss and no final absence, and is never searched: a read
/// is `Temporary(Unclassified)` with no witness search and no closing mark read, a
/// removal of another boot `AbsentPending` with no witness search.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_witness_of_a_name_prepared_in_another_store_makes_no_key_loss() {
    require_the_session();
    SESSION.start_keyring();
    // The store has a mark of its own; the names below carry other store tags.
    a_prepared_locator();
    let of_this_boot = a_new_locator();
    let of_another = of_another_boot(&StoreTag::new_unique(&this_boot()));
    plant_the_witness_of(&of_this_boot);
    plant_the_witness_of(&of_another);

    let (read, read_calls) = calls_of(|| read_answer(&of_this_boot));
    let (removal, removal_calls) = calls_of(|| removal_of(&of_another));

    assert_eq!(read, (Err(UNCLASSIFIED), [0; T1Value::LEN]));
    assert_eq!(read_calls, ruled_calls_of_a_proven_absence(&[]));
    assert_eq!(removal, Ok(Removal::AbsentPending));
    assert!(!retires_the_record(&removal), "the record stays");
    assert_eq!(
        removal_calls,
        ruled_calls_of_a_proven_absence(&[SEARCH_ITEMS])
    );
}

/// W6 (killers K8, the witness `CreateItem` skipped, and K7, its shape): a `create`
/// leaves exactly one witness of its name, in the collection of the item, with the
/// witness service and the name only, the constant label and an empty secret; it is
/// neither an item of the application nor a store mark.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_create_leaves_one_witness_of_its_name_with_an_empty_secret_and_no_profile_data() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);

    let witness = the_witness_path_of(&locator);

    assert!(
        witness.contains("/collection/login/"),
        "{witness} is not in the login collection"
    );
    assert_eq!(SESSION.read_value(&witness), Vec::<u8>::new());
    let described: Vec<String> = SESSION
        .describe(&witness)
        .into_iter()
        .filter(|line| line != DAEMON_SCHEMA_ATTRIBUTE)
        .collect();
    assert_eq!(
        described,
        [
            format!("attribute account {}", name_in(&locator).as_str()),
            "attribute service pigeon-swarm-witness".to_owned(),
            "label Pigeon Swarm key witness".to_owned(),
        ]
    );
    assert_eq!(SESSION.item_count(), 1, "a witness is not a T1 item");
    assert_eq!(SESSION.marks().0.len(), 1, "a witness is not a store mark");
}

/// W7 (killers K9, the witness `Delete` skipped, and K10, the two `Delete` calls
/// swapped): a removal of a present item deletes the item, then its witness, each
/// `Delete` right after the search that listed its path, and answers `Deleted` with
/// no witness left.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_removal_deletes_the_item_then_its_witness_and_leaves_no_witness() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);

    let (removal, calls) = calls_of(|| removal_of(&locator));

    assert_eq!(removal, Ok(Removal::Deleted));
    assert_eq!(calls, RULED_CALLS_OF_A_PRESENT_REMOVAL);
    assert_eq!(
        (items_named(&locator), witnesses_of(&locator)),
        (0, (Vec::new(), Vec::new()))
    );
}

/// W8 (killers K11, the witness `CreateItem` sent before the one of the item, and
/// K12, the closing mark read sent before the witness `CreateItem`): the daemon
/// switches to a database with another mark right before the second `CreateItem`.
/// The witness lands there, the closing mark read differs, and `create` is
/// temporary; the original database holds the item and no witness, the other one
/// the witness and no item.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_switch_before_the_witness_create_is_temporary_and_leaves_the_item_in_the_store_of_its_mark() {
    require_the_session();
    let databases = Databases::with_another_mark();
    let attempt = a_prepared_locator();
    plant_before_the_nth("CreateItem", 2, a_switch_to(&databases, Database::Other));

    let created = store_value(&attempt, MARKER_VALUE);

    assert_the_switches(&databases, &[Database::Other]);
    assert_eq!(created, Err(UNCLASSIFIED));
    let in_the_other = (items_named(&attempt), witnesses_named(&attempt));
    switch(&databases, Database::Original);
    assert_eq!(in_the_other, (0, 1), "the other database holds the witness");
    assert_eq!(
        (items_named(&attempt), witnesses_named(&attempt)),
        (1, 0),
        "the store of the mark holds the item"
    );
}

/// W9 (row R-C, restated: at most two `Delete` calls per removal, each right after
/// the search that listed its path): the other database keeps two items of another
/// application, the second at the path of the witness in the original one. The
/// daemon switches there right before the second `Delete`, which removes that
/// second item only. The removal is temporary and keeps the record; the original
/// database lost the item and kept its witness, so the next removal is pending.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_switch_before_the_witness_delete_deletes_at_most_the_item_at_that_path_and_keeps_the_record() {
    require_the_session();
    let databases = Databases::with_another_mark_and_two_foreign_items();
    let locator = stored(MARKER_VALUE);
    let foreign = foreign_paths(&databases);
    assert_eq!(foreign.len(), 2, "two items of another application");
    assert_eq!(
        the_witness_path_of(&locator),
        foreign[1],
        "the second foreign item sits at the path of the witness"
    );
    plant_before_the_nth("Delete", 2, a_switch_to(&databases, Database::Other));

    let removal = removal_of(&locator);

    assert_the_switches(&databases, &[Database::Other]);
    assert_eq!(removal, Err(UNCLASSIFIED));
    assert!(!retires_the_record(&removal), "the record stays");
    assert_eq!(
        (
            SESSION.matches(FOREIGN_ACCOUNT).0,
            SESSION.matches(SECOND_FOREIGN_ACCOUNT).0
        ),
        (vec![foreign[0].clone()], Vec::new()),
        "only the item at the path of the witness is gone in the other database"
    );
    switch(&databases, Database::Original);
    restart_the_daemon(&databases);
    assert_eq!(
        (items_named(&locator), witnesses_named(&locator)),
        (0, 1),
        "the original database lost the item and kept its witness"
    );
    assert_eq!(removal_of(&locator), Ok(Removal::AbsentPending));
}

/// W10 (killer K13, a key loss released before the closing mark read, or the
/// witness search outside the window): the item is gone in the original database
/// beside its witness, and a database with another mark holds a witness of the same
/// name. The daemon switches there right before the witness search, which lists
/// it; the closing mark read differs, so the read is temporary, never key loss, and
/// writes no byte. In the original database alone the read is key loss.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_switch_before_the_witness_search_to_a_store_with_the_witness_and_another_mark_is_temporary() {
    require_the_session();
    let databases = Databases::with_another_mark_and_a_foreign_item();
    let locator = stored(MARKER_VALUE);
    switch(&databases, Database::Other);
    plant_the_witness_of(&locator);
    switch(&databases, Database::Original);
    delete_the_item_past_the_adapter(&locator);
    plant_before_the_nth(SEARCH_ITEMS, 3, a_switch_to(&databases, Database::Other));

    let inside = read_answer(&locator);

    assert_the_switches(
        &databases,
        &[Database::Other, Database::Original, Database::Other],
    );
    assert_eq!(inside, (Err(UNCLASSIFIED), [0; T1Value::LEN]));
    switch(&databases, Database::Original);
    assert_eq!(read_answer(&locator), (Err(KEY_MISSING), [0; T1Value::LEN]));
}
