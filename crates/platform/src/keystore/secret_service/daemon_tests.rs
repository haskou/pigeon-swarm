// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter against a real `dbus-daemon` and `gnome-keyring-daemon`, with the
//! recorded name, the boot and the store mark.
//!
//! Each test is `#[ignore]` and runs only under `just secret-service`, in a fresh
//! session and keyring (`tools/dev/secret-service/session.sh`), one at a time,
//! with an exact count of tests. It panics without the daemons and never skips.
//! The test of `cross_namespace` runs instead in a container of its own, against a
//! bus in another pid namespace (`tools/dev/secret-service/cross-ns.sh`).

mod call_seam;
mod cross_namespace;
mod harness;
// Tests and their switch helper only, as this module is; the attribute declares it to
// the size count (`tools/refactor/loc.py`), which does not follow the `cfg` of a parent.
#[cfg(test)]
mod mark_window;
// The witness tests; test code, as above.
#[cfg(test)]
mod witness;

use std::ffi::{OsStr, OsString};
use std::io::{ErrorKind, Write as _};
use std::net::{Shutdown, TcpListener};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::{SocketAddr, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pigeon_secret_bus::{CALL_BOUND, OPERATION_DEADLINE};
use rustix::fd::OwnedFd;
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, connect, listen, socket_with,
};
use zbus::OwnedObjectPath;

use self::harness::{
    Control, FOREIGN_SOCKET_NAME, FOREIGN_SOCKET_PATH, PrivateBus, SESSION, Stopped,
    foreign_bytes_seen, hex_of, in_child, processes_named, require_the_session, run_in_child,
    stop_every_keyring_process, wait_for_foreign_bytes,
};
use super::locator::StoreTag;
use super::*;
use crate::keystore::{
    Created, FactorSource as _, NewKey, RecordedAttempt, TemporaryReason,
    os_keychain_source_ungated, retires_the_record,
};
use crate::profile_lock::ProfileLock;

const SERVICE_UNAVAILABLE: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::ServiceUnavailable);
const SERVICE_INTERRUPTED: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::ServiceInterrupted);
const STORE_LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);
const UNCLASSIFIED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::Unclassified);
const ANOTHER_STORE: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::AnotherStore);
const KEY_MISSING: FactorSourceError = FactorSourceError::KeyLost(KeyLossReason::KeyMissing);
const LOGIN: &str = "login";

/// The one pair the daemon may add by itself, on some runs: the adapter sends
/// `service`, `account` and the label only, and any other line fails the test.
const DAEMON_SCHEMA_ATTRIBUTE: &str = "attribute xdg:schema org.freedesktop.Secret.Generic";

/// 32 distinct bytes, with `0x00` and `0xff`, so that any truncation or text
/// conversion shows, and so that a dump of it can be searched for.
const MARKER_VALUE: [u8; T1Value::LEN] = [
    0x00, 0xff, 0x01, 0xfe, 0x5a, 0xa5, 0x13, 0x37, 0xde, 0xad, 0xbe, 0xef, 0x10, 0x20, 0x30, 0x40,
    0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b,
];

/// The largest time a port call may take: the deadline plus scheduling slack.
const BOUND: Duration = OPERATION_DEADLINE.saturating_add(Duration::from_secs(2));

fn t1_value(bytes: [u8; T1Value::LEN]) -> T1Value {
    let mut value = T1Value::zeroed();
    value.bytes_mut().copy_from_slice(&bytes);
    value
}

fn a_new_buffer() -> RawOutput {
    RawOutput::with_length(T1Value::LEN).expect("a valid length")
}

/// The name a locator of this adapter holds.
fn name_in(locator: &KeyLocator) -> ItemName {
    ItemName::from_locator(locator.bytes()).expect("a canonical locator")
}

fn this_boot() -> BootTag {
    BootTag::of_this_boot().expect("a canonical boot id")
}

/// A new name of this boot, for a store mark that no store holds.
fn a_new_name() -> ItemName {
    let boot = this_boot();
    ItemName::prepared(&boot, &StoreTag::new_unique(&boot))
}

/// A name of this boot for the store that answers, through the public source.
fn a_prepared_locator() -> KeyLocator {
    os_keychain_source_ungated()
        .prepare_locator()
        .expect("the store names the next item")
        .locator()
        .clone()
}

/// The name of an attempt, newly prepared. The tests write no attempt list, so
/// they mint the attempt of each `create` themselves ([`with_an_attempt`]).
fn a_prepared_attempt() -> KeyLocator {
    a_prepared_locator()
}

/// The name of an attempt that no store prepared: a canonical name of this boot,
/// for a store that cannot answer `prepare`.
fn an_unprepared_attempt() -> KeyLocator {
    a_new_locator()
}

/// Runs `body` with an attempt minted for `name` under a held profile lock in a
/// temporary directory (the tests write no attempt list).
fn with_an_attempt<T>(name: &KeyLocator, body: impl FnOnce(RecordedAttempt<'_>) -> T) -> T {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let mut lock = ProfileLock::acquire(&directory.path().join("profile.db")).expect("a lock");
    body(RecordedAttempt::for_tests(&mut lock, name.clone()))
}

/// Stores `bytes` under `name` through the public source; the attempt comes back
/// only on success.
fn store_value(name: &KeyLocator, bytes: [u8; T1Value::LEN]) -> Result<(), FactorSourceError> {
    with_an_attempt(name, |attempt| {
        match os_keychain_source_ungated().create(NewKey::Stored {
            attempt,
            value: &t1_value(bytes),
        })? {
            Created::Stored(returned) => {
                assert_eq!(
                    returned.locator().bytes(),
                    name.bytes(),
                    "the attempt comes back"
                );
                Ok(())
            }
            Created::Hardware => panic!("a T1 store answers a stored item"),
        }
    })
}

/// Stores `bytes` under a newly prepared name and returns its locator.
fn stored(bytes: [u8; T1Value::LEN]) -> KeyLocator {
    let name = a_prepared_attempt();
    store_value(&name, bytes).expect("the store takes the value");
    name
}

/// The locator of `name` with the boot tag of another boot and the store tag
/// `store`: a name made before a reboot.
fn of_another_boot(store: &StoreTag) -> KeyLocator {
    KeyLocator::new(ItemName::from_parts(&this_boot().another_boot(), store, 1, 2, 3).to_locator())
}

/// Reads through the public source.
fn read_back(locator: &KeyLocator) -> [u8; T1Value::LEN] {
    let mut out = a_new_buffer();
    let count = os_keychain_source_ungated()
        .raw_output(locator, HardwareInput::Stored, &mut out)
        .expect("the store returns the value");
    assert_eq!(count, T1Value::LEN);
    out.bytes().try_into().expect("32 bytes")
}

/// The answer of a read that must fail, and proof that it wrote nothing.
fn failed_read(locator: &KeyLocator) -> FactorSourceError {
    let mut out = a_new_buffer();
    let error = os_keychain_source_ungated()
        .raw_output(locator, HardwareInput::Stored, &mut out)
        .expect_err("the read fails");
    assert_eq!(out.bytes(), &[0_u8; T1Value::LEN], "out stays untouched");
    error
}

fn environment_at(address: &str) -> BusEnvironment {
    BusEnvironment::at(Some(OsString::from(address)), None)
}

fn a_new_locator() -> KeyLocator {
    KeyLocator::new(a_new_name().to_locator())
}

/// Deletes the one item of `locator` past the adapter, as another program would: the
/// witness of its name stays, so the store holds the evidence that the item landed
/// there and proves it lost.
fn delete_the_item_past_the_adapter(locator: &KeyLocator) {
    let name = name_in(locator);
    let (unlocked, locked) = SESSION.matches(name.as_str());
    assert_eq!(
        (unlocked.len(), locked.len()),
        (1, 0),
        "one item of the name"
    );
    let path = unlocked[0].clone();
    let prompt = run_on_bus(&BusEnvironment::of_process(), |bus| async move {
        // The first call of a connection is the one call repeated on its first-call
        // race answer, so the name search goes first, as in the adapter.
        service_calls::search(&bus, &name).await?;
        let reply = bus
            .call(&path, service_calls::ITEM_INTERFACE, "Delete", &())
            .await?;
        service_calls::parse_reply::<OwnedObjectPath>(&reply)
    })
    .expect("the store deletes the item");
    assert_eq!(prompt.as_str(), "/", "a Delete without a prompt");
    assert_eq!(
        SESSION.matches(name_in(locator).as_str()),
        (Vec::new(), Vec::new())
    );
}

/// Creates `locator` past the boot check of `create`, as a `create` of the boot of
/// the name did: the item and the witness of the name land in the store of its mark.
fn create_of_its_boot(locator: &KeyLocator) {
    create_named_on(
        &BusEnvironment::of_process(),
        &name_in(locator),
        &t1_value(MARKER_VALUE),
    )
    .expect("the store takes the item and its witness");
}

/// A bus with no service directory: nothing can own or activate the Secret Service.
fn a_bus_without_a_secret_service() -> PrivateBus {
    PrivateBus::at_path(tempfile::tempdir().expect("a temporary directory"))
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn create_stores_the_value_in_the_default_collection_and_it_reads_back() {
    require_the_session();
    SESSION.start_keyring();

    let locator = stored(MARKER_VALUE);

    assert_eq!(read_back(&locator), MARKER_VALUE);
    let (unlocked, locked) = SESSION.matches(name_in(&locator).as_str());
    assert_eq!(locked, Vec::<String>::new());
    assert_eq!(unlocked.len(), 1);
    assert!(
        unlocked[0].contains("/collection/login/"),
        "{unlocked:?} is not in the login collection"
    );
    assert_eq!(SESSION.read_value(&unlocked[0]), MARKER_VALUE);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn create_never_overwrites_an_item_of_the_same_name() {
    require_the_session();
    SESSION.start_keyring();
    // A name of the store that answers: its mark exists, so the
    // mark check passes and the search of the name is the refusal asserted.
    let name = name_in(&a_prepared_locator());
    let planted = SESSION.plant(LOGIN, name.as_str(), &[7; T1Value::LEN]);

    let answer = create_named_on(
        &BusEnvironment::of_process(),
        &name,
        &t1_value(MARKER_VALUE),
    );

    assert_eq!(answer, Err(UNCLASSIFIED));
    assert_eq!(SESSION.matches(name.as_str()).0, vec![planted.clone()]);
    assert_eq!(SESSION.read_value(&planted), [7; T1Value::LEN]);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn the_create_call_alone_leaves_an_item_of_the_same_name_untouched() {
    require_the_session();
    SESSION.start_keyring();
    let name = a_new_name();
    let planted = SESSION.plant(LOGIN, name.as_str(), &[7; T1Value::LEN]);
    let value = t1_value(MARKER_VALUE);

    let answer = run_on_bus(&BusEnvironment::of_process(), |bus| {
        service_calls::create_item_past_the_search(bus, &name, &value)
    });

    assert_eq!(answer, Ok(()));
    assert_eq!(SESSION.matches(name.as_str()).0.len(), 2);
    assert_eq!(SESSION.read_value(&planted), [7; T1Value::LEN]);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn two_set_ups_make_two_items_and_each_locator_reads_its_own() {
    require_the_session();
    SESSION.start_keyring();

    let first = stored([1; T1Value::LEN]);
    let second = stored([2; T1Value::LEN]);

    assert_ne!(first.bytes(), second.bytes());
    assert_eq!(SESSION.item_count(), 2);
    assert_eq!(read_back(&first), [1; T1Value::LEN]);
    assert_eq!(read_back(&second), [2; T1Value::LEN]);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn create_on_a_locked_store_is_store_locked_and_leaves_no_item() {
    require_the_session();
    SESSION.start_keyring();
    let attempt = a_prepared_attempt();
    SESSION.lock_login();

    // The mark of the name is only in the locked list now.
    let answer = store_value(&attempt, MARKER_VALUE);

    assert_eq!(answer, Err(STORE_LOCKED));
    assert_eq!(SESSION.item_count(), 0);
    assert_eq!(
        os_keychain_source_ungated().prepare_locator().err(),
        Some(STORE_LOCKED)
    );
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn create_without_a_default_collection_is_temporary_and_leaves_no_item() {
    require_the_session();
    SESSION.start_keyring_without_login();

    let answer = store_value(&an_unprepared_attempt(), MARKER_VALUE);

    assert_eq!(answer, Err(UNCLASSIFIED));
    assert_eq!(SESSION.item_count(), 0);
    assert_eq!(
        os_keychain_source_ungated().prepare_locator().err(),
        Some(UNCLASSIFIED)
    );
    assert_eq!(SESSION.marks(), (Vec::new(), Vec::new()), "no mark is made");
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn remove_deletes_only_the_named_item() {
    require_the_session();
    SESSION.start_keyring();
    let (removed, kept) = (stored([1; T1Value::LEN]), stored([2; T1Value::LEN]));

    assert_eq!(
        os_keychain_source_ungated().remove(&removed),
        Ok(Removal::Deleted)
    );

    assert_eq!(SESSION.item_count(), 1);
    assert_eq!(read_back(&kept), [2; T1Value::LEN]);
}

/// A name of this boot may still land, so its proven
/// absence keeps the record.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_remove_of_an_absent_name_of_this_boot_is_pending() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);

    assert_eq!(
        os_keychain_source_ungated().remove(&locator),
        Ok(Removal::Deleted)
    );
    let again = os_keychain_source_ungated().remove(&locator);
    assert_eq!(again, Ok(Removal::AbsentPending), "the second time");
    assert!(!retires_the_record(&again));
    assert_eq!(
        os_keychain_source_ungated().remove(&a_prepared_locator()),
        Ok(Removal::AbsentPending),
        "a name that never existed"
    );
}

/// A name of another boot can no longer land, so its
/// proven absence is final, but only in the store whose mark it carries and beside
/// the witness of the name (spec section 3.15.5, The witness of a name): a name that
/// never landed there has no witness, and its record stays.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_remove_of_an_absent_name_of_another_boot_is_final_only_in_its_store() {
    require_the_session();
    SESSION.start_keyring();
    let here = name_in(&a_prepared_locator()).store_tag();
    let lost = of_another_boot(&here);
    create_of_its_boot(&lost);
    delete_the_item_past_the_adapter(&lost);

    let final_absence = os_keychain_source_ungated().remove(&lost);
    assert_eq!(final_absence, Ok(Removal::AbsentFinal));
    assert!(retires_the_record(&final_absence));
    let never_created = KeyLocator::new(
        ItemName::from_parts(&this_boot().another_boot(), &here, 1, 2, 5).to_locator(),
    );
    assert_eq!(
        os_keychain_source_ungated().remove(&never_created),
        Ok(Removal::AbsentPending),
        "a name that never landed here has no witness"
    );
    let elsewhere = StoreTag::new_unique(&this_boot());
    assert_eq!(
        os_keychain_source_ungated().remove(&of_another_boot(&elsewhere)),
        Ok(Removal::AbsentPending),
        "a mark of another store"
    );

    let present = of_another_boot(&here);
    SESSION.plant(LOGIN, name_in(&present).as_str(), &[7; T1Value::LEN]);
    assert_eq!(
        os_keychain_source_ungated().remove(&present),
        Ok(Removal::Deleted)
    );
    assert_eq!(SESSION.item_count(), 0);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn remove_on_a_locked_store_is_temporary_and_the_item_stays() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    SESSION.lock_login();

    assert_eq!(
        os_keychain_source_ungated().remove(&locator),
        Err(STORE_LOCKED)
    );

    assert_eq!(SESSION.matches(name_in(&locator).as_str()).1.len(), 1);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn two_items_under_one_name_are_ambiguous_and_neither_is_read_or_removed() {
    require_the_session();
    SESSION.start_keyring();
    let name = a_new_name();
    let locator = KeyLocator::new(name.to_locator());
    SESSION.plant(LOGIN, name.as_str(), &[1; T1Value::LEN]);
    SESSION.plant(LOGIN, name.as_str(), &[2; T1Value::LEN]);

    assert_eq!(failed_read(&locator), UNCLASSIFIED);
    assert_eq!(
        os_keychain_source_ungated().remove(&locator),
        Err(UNCLASSIFIED)
    );

    assert_eq!(SESSION.matches(name.as_str()).0.len(), 2);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_missing_item_in_an_unlocked_store_is_key_loss() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    delete_the_item_past_the_adapter(&locator);

    assert_eq!(failed_read(&locator), KEY_MISSING);
}

/// The store proves the item absent, but the name was
/// prepared in another store, which may still hold it: `AnotherStore`.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_missing_item_of_a_name_prepared_in_another_store_is_temporary_not_key_loss() {
    require_the_session();
    SESSION.start_keyring();
    let _mark_of_this_store = a_prepared_locator();

    assert_eq!(failed_read(&a_new_locator()), ANOTHER_STORE);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_missing_item_with_a_locked_collection_is_temporary_not_key_loss() {
    require_the_session();
    SESSION.start_keyring();
    SESSION.lock_login();
    let locator = a_new_locator();

    assert_eq!(failed_read(&locator), STORE_LOCKED);
    assert_eq!(
        os_keychain_source_ungated().remove(&locator),
        Err(STORE_LOCKED)
    );
}

/// The one listing rule (`service_calls::one_listed`): with the mark of the name
/// unlocked in one collection, an item of the name listed only locked, in another
/// collection that is locked, is `Temporary(StoreLocked)` on a read and on a
/// removal, never unclassified, and the item stays.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn an_item_listed_only_locked_beside_an_unlocked_mark_is_store_locked() {
    require_the_session();
    SESSION.start_keyring();
    let boot = this_boot();
    let tag = StoreTag::new_unique(&boot);
    SESSION.plant_mark("session", tag.as_str());
    let name = ItemName::prepared(&boot, &tag);
    SESSION.plant(LOGIN, name.as_str(), &MARKER_VALUE);
    SESSION.lock_login();
    let locator = KeyLocator::new(name.to_locator());

    assert_eq!(failed_read(&locator), STORE_LOCKED);
    assert_eq!(
        os_keychain_source_ungated().remove(&locator),
        Err(STORE_LOCKED)
    );
    let (unlocked, locked) = SESSION.matches(name.as_str());
    assert_eq!((unlocked.len(), locked.len()), (0, 1), "the item stays");
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_missing_item_without_a_default_collection_is_temporary_and_nothing_is_removed() {
    require_the_session();
    SESSION.start_keyring_without_login();
    let other = SESSION.plant("session", a_new_name().as_str(), &[7; T1Value::LEN]);
    let locator = a_new_locator();

    assert_eq!(failed_read(&locator), UNCLASSIFIED);
    assert_eq!(
        os_keychain_source_ungated().remove(&locator),
        Err(UNCLASSIFIED)
    );

    assert_eq!(SESSION.item_count(), 1);
    assert_eq!(SESSION.read_value(&other), [7; T1Value::LEN]);
}

/// Residual R4 (ADR 0008 section 3): a new provider holds no mark of the old store, so a read
/// there is `Temporary(AnotherStore)`, not key loss, and a removal keeps the record; once the
/// old store answers again, the item reads back and the kept record removes it.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_new_provider_keeps_the_record_and_reads_temporary_not_key_lost() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    let old_store = name_in(&locator).store_tag();
    SESSION.stop_keyring();
    let new_provider_storage = tempfile::tempdir().expect("a temporary directory");

    SESSION.start_keyring_storing_in(new_provider_storage.path());

    assert_eq!(failed_read(&locator), ANOTHER_STORE);
    let removal = os_keychain_source_ungated().remove(&locator);
    assert_eq!(removal, Ok(Removal::AbsentPending));
    assert!(!retires_the_record(&removal));
    assert_eq!(
        os_keychain_source_ungated().remove(&of_another_boot(&old_store)),
        Ok(Removal::AbsentPending),
        "another boot, but the mark of the old store is not here"
    );
    SESSION.stop_keyring();
    SESSION.start_keyring();
    assert_eq!(read_back(&locator), MARKER_VALUE);
    assert_eq!(
        os_keychain_source_ungated().remove(&locator),
        Ok(Removal::Deleted)
    );
    assert_eq!(
        os_keychain_source_ungated().remove(&of_another_boot(&old_store)),
        Ok(Removal::AbsentPending),
        "the mark of the old store is here again, but the name has no witness"
    );
}

/// ADR 0008 section 3, "Another Secret Service provider": a login keyring rebuilt
/// under the same data home (its database deleted while the daemon was stopped)
/// lost the item, its witness and the mark of its store. A read is
/// `Temporary(AnotherStore)`, never key loss; a removal is `AbsentPending` for a name
/// of either boot, so the record is kept; nothing is written to the new keyring.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_rebuilt_login_keyring_reads_another_store_and_keeps_the_record() {
    require_the_session();
    let data_home = tempfile::tempdir().expect("a temporary directory");
    SESSION.start_keyring_storing_in(data_home.path());
    let of_this_boot = stored(MARKER_VALUE);
    let of_another = of_another_boot(&name_in(&of_this_boot).store_tag());
    create_of_its_boot(&of_another);
    SESSION.stop_keyring();
    pigeon_test_support::files::remove_file(mark_window::database_file_in(data_home.path()))
        .expect("the login keyring is deleted");

    SESSION.start_keyring_storing_in(data_home.path());

    assert_eq!(failed_read(&of_this_boot), ANOTHER_STORE);
    for name in [&of_this_boot, &of_another] {
        let removal = os_keychain_source_ungated().remove(name);
        assert_eq!(removal, Ok(Removal::AbsentPending));
        assert!(!retires_the_record(&removal), "the record stays");
    }
    assert_eq!(
        (SESSION.item_count(), SESSION.marks()),
        (0, (Vec::new(), Vec::new())),
        "nothing is written to the rebuilt keyring"
    );
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn an_item_in_a_locked_collection_returns_no_bytes() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    SESSION.lock_login();

    assert_eq!(failed_read(&locator), STORE_LOCKED);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn an_item_in_another_collection_is_found_not_reported_lost() {
    require_the_session();
    SESSION.start_keyring();
    let name = a_new_name();
    let planted = SESSION.plant("session", name.as_str(), &MARKER_VALUE);
    assert!(!planted.contains("/collection/login/"), "{planted}");
    let locator = KeyLocator::new(name.to_locator());

    assert_eq!(read_back(&locator), MARKER_VALUE);
    assert_eq!(
        os_keychain_source_ungated().remove(&locator),
        Ok(Removal::Deleted)
    );
    assert_eq!(SESSION.item_count(), 0);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn available_is_present_on_an_unlocked_store() {
    require_the_session();
    SESSION.start_keyring();

    assert_eq!(
        os_keychain_source_ungated().available(),
        Availability::Present
    );
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn available_is_store_locked_on_a_locked_store() {
    require_the_session();
    SESSION.start_keyring();
    SESSION.lock_login();

    assert_eq!(
        os_keychain_source_ungated().available(),
        Availability::Temporary(TemporaryReason::StoreLocked)
    );
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn available_is_absent_without_a_secret_service() {
    require_the_session();
    let bus = a_bus_without_a_secret_service();

    assert_eq!(
        available_on(&environment_at(bus.address())),
        Availability::Absent
    );
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn raw_output_is_temporary_without_a_secret_service() {
    require_the_session();
    let bus = a_bus_without_a_secret_service();

    let mut out = a_new_buffer();
    let answer = raw_output_on(
        &environment_at(bus.address()),
        &a_new_locator(),
        HardwareInput::Stored,
        &mut out,
    );

    assert_eq!(answer, Err(SERVICE_UNAVAILABLE));
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn available_is_absent_without_a_session_bus() {
    const TEST: &str = "available_is_absent_without_a_session_bus";
    if in_child() {
        assert_eq!(
            os_keychain_source_ungated().available(),
            Availability::Absent
        );
        return;
    }
    require_the_session();
    // A planted `dbus-launch` first on the PATH: autolaunch must not run it.
    let directory = tempfile::tempdir().expect("a temporary directory");
    let launch_marker = directory.path().join("launched");
    let launcher = directory.path().join("dbus-launch");
    pigeon_test_support::files::write(
        &launcher,
        format!("#!/bin/sh\ntouch {}\n", launch_marker.display()),
    )
    .expect("the planted launcher");
    let mut mode = std::fs::metadata(&launcher)
        .expect("its metadata")
        .permissions();
    mode.set_mode(0o755);
    pigeon_test_support::files::set_permissions(&launcher, mode).expect("an executable launcher");
    let mut search_path = OsString::from(directory.path());
    search_path.push(":");
    search_path.push(std::env::var_os("PATH").expect("a PATH"));

    let empty_runtime = tempfile::tempdir().expect("a temporary directory");
    run_in_child(
        TEST,
        &[
            ("PATH", search_path.as_os_str()),
            ("XDG_RUNTIME_DIR", empty_runtime.path().as_os_str()),
        ],
        &["DBUS_SESSION_BUS_ADDRESS"],
    );

    assert!(!launch_marker.exists(), "dbus-launch was spawned");
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_tcp_session_bus_gets_no_connection() {
    const TEST: &str = "a_tcp_session_bus_gets_no_connection";
    if in_child() {
        assert_eq!(
            os_keychain_source_ungated().available(),
            Availability::Absent
        );
        assert_eq!(failed_read(&a_new_locator()), SERVICE_UNAVAILABLE);
        return;
    }
    require_the_session();
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a local listener");
    listener
        .set_nonblocking(true)
        .expect("a nonblocking listener");
    let port = listener.local_addr().expect("its address").port();
    let address = OsString::from(format!("tcp:host=127.0.0.1,port={port}"));

    run_in_child(
        TEST,
        &[("DBUS_SESSION_BUS_ADDRESS", address.as_os_str())],
        &[],
    );

    assert_eq!(
        listener.accept().map(|_| ()).map_err(|error| error.kind()),
        Err(ErrorKind::WouldBlock),
        "the TCP listener saw a connection"
    );
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_stopped_daemon_answers_temporary_within_the_bound() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    let _stopped = stop_every_keyring_process();

    let started = Instant::now();
    assert_eq!(
        os_keychain_source_ungated().available(),
        Availability::Temporary(TemporaryReason::ServiceInterrupted)
    );
    assert!(
        started.elapsed() < BOUND,
        "available: {:?}",
        started.elapsed()
    );

    let started = Instant::now();
    assert_eq!(failed_read(&locator), SERVICE_INTERRUPTED);
    assert!(started.elapsed() < BOUND, "read: {:?}", started.elapsed());

    let started = Instant::now();
    assert_eq!(
        os_keychain_source_ungated().remove(&locator),
        Err(SERVICE_INTERRUPTED)
    );
    assert!(started.elapsed() < BOUND, "remove: {:?}", started.elapsed());

    let started = Instant::now();
    assert_eq!(
        store_value(&an_unprepared_attempt(), MARKER_VALUE),
        Err(SERVICE_INTERRUPTED)
    );
    assert!(started.elapsed() < BOUND, "create: {:?}", started.elapsed());

    let started = Instant::now();
    assert_eq!(
        os_keychain_source_ungated().prepare_locator().err(),
        Some(SERVICE_INTERRUPTED)
    );
    assert!(
        started.elapsed() < BOUND,
        "prepare: {:?}",
        started.elapsed()
    );
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn no_call_opens_a_prompt() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    let pending = a_prepared_attempt();
    SESSION.lock_login();
    let source = os_keychain_source_ungated();

    let started = Instant::now();
    assert_eq!(
        source.available(),
        Availability::Temporary(TemporaryReason::StoreLocked)
    );
    assert_eq!(failed_read(&locator), STORE_LOCKED);
    assert_eq!(source.remove(&locator), Err(STORE_LOCKED));
    // The mark of the store is only in the locked list now.
    assert_eq!(store_value(&pending, MARKER_VALUE), Err(STORE_LOCKED));
    assert_eq!(source.prepare_locator().err(), Some(STORE_LOCKED));

    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the calls waited: {:?}",
        started.elapsed()
    );
    assert_eq!(processes_named("gcr-prompter"), Vec::<i32>::new());
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn the_value_never_reaches_output_or_errors() {
    const TEST: &str = "the_value_never_reaches_output_or_errors";
    if in_child() {
        // Every path the value takes, with each error printed in its `Debug` form.
        let locator = stored(MARKER_VALUE);
        assert_eq!(read_back(&locator), MARKER_VALUE);
        SESSION.lock_login();
        println!("{:?}", failed_read(&locator));
        println!("{:?}", os_keychain_source_ungated().remove(&locator));
        println!("{:?}", store_value(&an_unprepared_attempt(), MARKER_VALUE));
        println!("{:?}", os_keychain_source_ungated().prepare_locator().err());
        return;
    }
    require_the_session();
    SESSION.start_keyring();

    let output = run_in_child(TEST, &[("RUST_LOG", OsStr::new("trace"))], &[]);

    let everything = [output.stdout.as_slice(), output.stderr.as_slice()].concat();
    let text = String::from_utf8_lossy(&everything).to_lowercase();
    assert!(
        !everything
            .windows(MARKER_VALUE.len())
            .any(|bytes| bytes == MARKER_VALUE),
        "the raw value"
    );
    assert!(!text.contains(&hex_of(&MARKER_VALUE)), "the value in hex");
    let list = format!("{MARKER_VALUE:?}");
    assert!(!text.contains(&list), "the value as a byte list");
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn item_attributes_and_label_hold_no_profile_data() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    let name = name_in(&locator);
    let (unlocked, _) = SESSION.matches(name.as_str());

    let described: Vec<String> = SESSION
        .describe(&unlocked[0])
        .into_iter()
        .filter(|line| line != DAEMON_SCHEMA_ATTRIBUTE)
        .collect();
    assert_eq!(
        described,
        [
            format!("attribute account {}", name.as_str()),
            "attribute service pigeon-swarm".to_owned(),
            "label Pigeon Swarm device key".to_owned(),
        ]
    );
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn the_item_survives_a_daemon_restart() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);

    SESSION.stop_keyring();
    SESSION.start_keyring();

    assert_eq!(read_back(&locator), MARKER_VALUE);
}

/// Proves the listener of the other uid is alive and counting: a byte sent past
/// the adapter arrives, after every byte the adapter sent, on one queue.
fn assert_only_the_control_byte_arrives(before: u64, mut control: UnixStream) {
    control.write_all(b"x").expect("the control byte");
    control
        .shutdown(Shutdown::Both)
        .expect("the end of the control connection");
    wait_for_foreign_bytes(before + 1);
    assert_eq!(foreign_bytes_seen(), before + 1, "the adapter sent bytes");
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_socket_of_another_uid_gets_no_bytes() {
    require_the_session();
    let socket = std::fs::metadata(FOREIGN_SOCKET_PATH)
        .expect("the listener of the other uid runs in the derived image; this test never skips");
    assert_ne!(
        socket.uid(),
        rustix::process::geteuid().as_raw(),
        "the listener is ours"
    );

    let by_name = SocketAddr::from_abstract_name(FOREIGN_SOCKET_NAME).expect("a name");
    for address in [
        format!("unix:path={FOREIGN_SOCKET_PATH}"),
        format!("unix:abstract={FOREIGN_SOCKET_NAME}"),
    ] {
        let before = foreign_bytes_seen();
        let environment = environment_at(&address);

        assert_eq!(available_on(&environment), Availability::Absent);
        let mut out = a_new_buffer();
        assert_eq!(
            raw_output_on(
                &environment,
                &a_new_locator(),
                HardwareInput::Stored,
                &mut out
            ),
            Err(SERVICE_UNAVAILABLE)
        );
        let value = t1_value(MARKER_VALUE);
        with_an_attempt(&an_unprepared_attempt(), |attempt| {
            assert_eq!(
                create_on(&environment, &attempt, &value),
                Err(SERVICE_UNAVAILABLE)
            );
        });
        assert_eq!(prepare_on(&environment).err(), Some(SERVICE_UNAVAILABLE));

        // The listener serves one connection at a time, in order, so the control
        // connection opened now is counted after those of the adapter.
        let control = if address.contains("abstract") {
            UnixStream::connect_addr(&by_name)
        } else {
            UnixStream::connect(FOREIGN_SOCKET_PATH)
        };
        assert_only_the_control_byte_arrives(before, control.expect("a control connection"));
    }
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_stopped_bus_is_bounded_at_the_handshake() {
    require_the_session();
    let bus = a_bus_without_a_secret_service();
    let environment = environment_at(bus.address());
    let _stopped = bus.stop();

    let started = Instant::now();
    let answer = available_on(&environment);
    let elapsed = started.elapsed();

    assert_eq!(
        answer,
        Availability::Temporary(TemporaryReason::ServiceInterrupted)
    );
    assert!(elapsed < BOUND, "{elapsed:?}");
    assert!(
        elapsed >= OPERATION_DEADLINE,
        "{elapsed:?}: the handshake did not wait for the deadline, so this test proved nothing"
    );
}

fn a_nonblocking_socket() -> OwnedFd {
    socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .expect("a socket")
}

/// A listener with a backlog of one that never accepts, and the connections that
/// fill the backlog.
fn a_full_backlog(path: &Path) -> (OwnedFd, Vec<OwnedFd>) {
    let address = SocketAddrUnix::new(path).expect("a socket path");
    let listener = a_nonblocking_socket();
    bind(&listener, &address).expect("bind");
    listen(&listener, 1).expect("listen");
    let mut waiting = Vec::new();
    loop {
        let client = a_nonblocking_socket();
        match connect(&client, &address) {
            Ok(()) => waiting.push(client),
            Err(rustix::io::Errno::AGAIN) => break,
            Err(errno) => panic!("an unexpected connect error: {errno}"),
        }
        assert!(waiting.len() < 64, "the backlog does not fill");
    }
    (listener, waiting)
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_full_backlog_answers_temporary_without_blocking() {
    require_the_session();
    let directory = tempfile::tempdir().expect("a temporary directory");
    let path = directory.path().join("bus");
    let _backlog = a_full_backlog(&path);
    let environment = environment_at(&format!("unix:path={}", path.display()));

    let started = Instant::now();
    assert_eq!(
        available_on(&environment),
        Availability::Temporary(TemporaryReason::ServiceInterrupted)
    );
    let mut out = a_new_buffer();
    assert_eq!(
        raw_output_on(
            &environment,
            &a_new_locator(),
            HardwareInput::Stored,
            &mut out
        ),
        Err(SERVICE_INTERRUPTED)
    );

    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the calls waited for the backlog: {:?}",
        started.elapsed()
    );
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn an_adapter_call_on_a_tokio_task_completes() {
    require_the_session();
    SESSION.start_keyring();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a tokio runtime");

    let answer = runtime.block_on(async { os_keychain_source_ungated().available() });

    assert_eq!(answer, Availability::Present);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_bus_on_an_abstract_address_round_trips() {
    require_the_session();
    let bus = PrivateBus::abstract_name(&format!("pigeon-secret-service-{}", std::process::id()));
    assert!(
        bus.address().starts_with("unix:abstract="),
        "{}",
        bus.address()
    );
    Control::on(bus.address()).start_keyring();
    let environment = environment_at(bus.address());

    let attempt = prepare_on(&environment)
        .expect("the store names the next item")
        .locator()
        .clone();
    let value = t1_value(MARKER_VALUE);
    with_an_attempt(&attempt, |minted| create_on(&environment, &minted, &value))
        .expect("the store takes the value");
    let mut out = a_new_buffer();
    raw_output_on(&environment, &attempt, HardwareInput::Stored, &mut out)
        .expect("the store returns the value");

    assert_eq!(out.bytes(), MARKER_VALUE);
}

/// The stopped keyring of [`stop_the_keyring_before`], kept until
/// [`resume_the_keyring`], [`kill_the_held_keyring`] or `stalled_before_the_nth_search`.
type HeldKeyring = Arc<Mutex<Option<Stopped>>>;

/// Plants the pause of the call seam before the next call of `method`: right before
/// it is sent, every keyring process stops, so the call is routed to a daemon that
/// cannot answer within the call bound.
fn stop_the_keyring_before(method: &'static str) -> HeldKeyring {
    let held = HeldKeyring::default();
    let slot = Arc::clone(&held);
    call_seam::plant_pause_before(method, move || {
        let stopped = stop_every_keyring_process();
        *slot.lock().expect("the held keyring") = Some(stopped);
    });
    held
}

/// Plants the stop of [`stop_the_keyring_before`] at `CreateItem`: once both
/// searches of `create` answered and before `CreateItem` is sent.
fn stop_the_keyring_at_the_create_item() -> HeldKeyring {
    stop_the_keyring_before("CreateItem")
}

/// Lets the stopped keyring continue, and proves the pause ran.
fn resume_the_keyring(held: &HeldKeyring) {
    let stopped = held.lock().expect("the held keyring").take();
    assert!(stopped.is_some(), "the planted stop never ran");
}

/// Kills the stopped keyring and starts a new one on the same storage: the call
/// routed to the stopped daemon is never served, so the store keeps what it held.
fn kill_the_held_keyring(held: &HeldKeyring) {
    let stopped = held.lock().expect("the held keyring").take();
    assert!(stopped.is_some(), "the planted stop never ran");
    for process in processes_named("gnome-keyring-d") {
        let pid = rustix::process::Pid::from_raw(process).expect("a process id is not zero");
        // A zombie of an earlier test takes the signal; a process gone since the list
        // was read is the one other answer.
        match rustix::process::kill_process(pid, rustix::process::Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(errno) => panic!("the keyring process {process} refused SIGKILL: {errno}"),
        }
    }
    // The killed processes need no continue, and a reaped pid would refuse it.
    std::mem::forget(stopped);
    // Waits until no keyring process lives and the bus name is free.
    SESSION.stop_keyring();
    SESSION.start_keyring();
}

/// True once the store holds one item named `name`, polled within [`BOUND`].
fn landed_within_the_bound(name: &ItemName) -> bool {
    let started = Instant::now();
    while started.elapsed() < BOUND {
        if SESSION.matches(name.as_str()).0.len() == 1 {
            return true;
        }
    }
    false
}

/// A `CreateItem` routed to the daemon
/// before it stopped answers past the call bound, so `create` reports
/// `ServiceInterrupted` within the operation deadline, and the item lands once
/// the daemon resumes. If it never lands, this
/// test fails and says so, and the record still names the item that could.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_create_routed_before_a_stop_lands_after_the_resume() {
    require_the_session();
    SESSION.start_keyring();
    let attempt = a_prepared_attempt();
    let name = name_in(&attempt);
    let held = stop_the_keyring_at_the_create_item();
    call_seam::start_recording();

    let started = Instant::now();
    let answer = store_value(&attempt, MARKER_VALUE);
    let elapsed = started.elapsed();
    resume_the_keyring(&held);

    assert_eq!(
        call_seam::take_the_recorded_calls(),
        CALLS_OF_A_STALLED_CREATE,
        "one CreateItem, never retried"
    );
    assert_eq!(answer, Err(SERVICE_INTERRUPTED));
    assert!(elapsed < OPERATION_DEADLINE, "create took {elapsed:?}");
    assert!(
        landed_within_the_bound(&name),
        "the CreateItem routed before the stop never landed"
    );
}

/// The item of a stalled `create` lands under the recorded name, and a removal of that
/// name deletes it and retires the record.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_stalled_create_leaves_an_item_that_a_remove_of_the_recorded_name_deletes() {
    require_the_session();
    SESSION.start_keyring();
    let attempt = a_prepared_attempt();
    let name = name_in(&attempt);
    let held = stop_the_keyring_at_the_create_item();
    assert_eq!(
        store_value(&attempt, MARKER_VALUE),
        Err(SERVICE_INTERRUPTED)
    );
    resume_the_keyring(&held);
    assert!(landed_within_the_bound(&name), "the late item did not land");

    let removal = os_keychain_source_ungated().remove(&attempt);

    assert_eq!(removal, Ok(Removal::Deleted));
    assert!(retires_the_record(&removal));
    assert_eq!(SESSION.item_count(), 0);
}

/// Spec section 3.15.5, Bounds: a `Delete` routed to a keyring that stopped answers
/// past the call bound, so the removal of a name of another boot, with its mark and
/// witness here, is `ServiceInterrupted`, never `ServiceUnavailable`, and keeps the
/// record. The stopped keyring never served that `Delete`: the item is still there,
/// and the next removal deletes it.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_removal_whose_delete_stalls_is_interrupted_and_the_next_removal_deletes() {
    require_the_session();
    SESSION.start_keyring();
    let present = stored(MARKER_VALUE);
    let of_another = of_another_boot(&name_in(&present).store_tag());
    create_of_its_boot(&of_another);
    let held = stop_the_keyring_before("Delete");

    let started = Instant::now();
    let removal = os_keychain_source_ungated().remove(&of_another);
    let elapsed = started.elapsed();
    kill_the_held_keyring(&held);

    assert_eq!(removal, Err(SERVICE_INTERRUPTED));
    assert!(!retires_the_record(&removal), "the record stays");
    assert!(
        (CALL_BOUND..OPERATION_DEADLINE).contains(&elapsed),
        "the Delete did not wait for the call bound: {elapsed:?}"
    );
    let name = name_in(&of_another);
    assert_eq!(
        SESSION.matches(name.as_str()).0.len(),
        1,
        "the item is still there"
    );
    assert_eq!(
        os_keychain_source_ungated().remove(&of_another),
        Ok(Removal::Deleted)
    );
    assert_eq!(SESSION.matches(name.as_str()), (Vec::new(), Vec::new()));
}

/// Spec section 3.15.5, Bounds: the first call of a read routed to a keyring that
/// stopped answers past the call bound, so the read is `ServiceInterrupted`, never
/// `ServiceUnavailable` and never key loss, and writes no byte; once the keyring
/// continues, the next read returns the same bytes.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_read_whose_first_call_stalls_is_interrupted_and_the_next_read_returns_the_value() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    let held = stop_the_keyring_before("SearchItems");
    call_seam::start_recording();

    let started = Instant::now();
    let error = failed_read(&locator);
    let elapsed = started.elapsed();
    resume_the_keyring(&held);

    assert_eq!(
        call_seam::take_the_recorded_calls(),
        ["SearchItems"],
        "the first call"
    );
    assert_eq!(error, SERVICE_INTERRUPTED);
    assert!(
        (CALL_BOUND..OPERATION_DEADLINE).contains(&elapsed),
        "the first call did not wait for the call bound: {elapsed:?}"
    );
    assert_eq!(read_back(&locator), MARKER_VALUE);
}

/// A removal that
/// fails keeps the record, and a later removal of the recorded name finishes it.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_failed_rollback_remove_is_finished_by_a_later_remove_of_the_recorded_name() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    SESSION.lock_login();

    let failed = os_keychain_source_ungated().remove(&locator);
    assert_eq!(failed, Err(STORE_LOCKED));
    assert!(!retires_the_record(&failed), "the record stays");
    SESSION.stop_keyring();
    SESSION.start_keyring();

    let finished = os_keychain_source_ungated().remove(&locator);
    assert_eq!(finished, Ok(Removal::Deleted));
    assert!(retires_the_record(&finished));
    assert_eq!(SESSION.item_count(), 0);
}

/// A recorded name reaches `CreateItem` at most once;
/// the second `create` finds it in the search and writes nothing.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_recorded_name_is_created_at_most_once() {
    require_the_session();
    SESSION.start_keyring();
    let attempt = a_prepared_attempt();

    assert_eq!(store_value(&attempt, MARKER_VALUE), Ok(()));
    assert_eq!(store_value(&attempt, [2; T1Value::LEN]), Err(UNCLASSIFIED));

    let (unlocked, locked) = SESSION.matches(name_in(&attempt).as_str());
    assert_eq!((unlocked.len(), locked.len()), (1, 0));
    assert_eq!(SESSION.read_value(&unlocked[0]), MARKER_VALUE);
}

/// Every prepared name is new, of this boot, and
/// carries the one mark of the store; `prepare` stores no T1 item.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn two_prepared_names_differ_and_share_the_one_mark_of_the_store() {
    require_the_session();
    SESSION.start_keyring();

    let (first, second) = (
        name_in(&a_prepared_locator()),
        name_in(&a_prepared_locator()),
    );

    assert_ne!(first, second);
    assert!(first.is_from_boot(&this_boot()));
    assert_eq!(first.store_tag(), second.store_tag());
    assert_eq!(SESSION.marks().0.len(), 1);
    assert_eq!(SESSION.item_count(), 0, "prepare stores no item");
}

/// `gnome-keyring` takes a mark with
/// an empty secret; the mark holds the service and its tag only, and the constant
/// label, and is not an item of the application.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_store_mark_has_an_empty_secret_and_no_profile_data() {
    require_the_session();
    SESSION.start_keyring();
    let name = name_in(&a_prepared_locator());

    let (unlocked, locked) = SESSION.marks();
    assert_eq!((unlocked.len(), locked.len()), (1, 0));
    assert_eq!(SESSION.read_value(&unlocked[0]), Vec::<u8>::new());
    let described: Vec<String> = SESSION
        .describe(&unlocked[0])
        .into_iter()
        .filter(|line| line != DAEMON_SCHEMA_ATTRIBUTE)
        .collect();
    assert_eq!(
        described,
        [
            "attribute service pigeon-swarm-store".to_owned(),
            format!("attribute store {}", name.store_tag().as_str()),
            "label Pigeon Swarm store mark".to_owned(),
        ]
    );
    assert_eq!(SESSION.item_count(), 0, "a mark is not a T1 item");
}

/// A second mark (a race, or a mark whose `CreateItem`
/// landed late) is as valid as the first; a new name takes the smallest tag, and
/// no mark is deleted. Under each mark, a lost item of this boot reads as key loss
/// and a lost item of another boot is a final absence, each beside its witness.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_second_mark_after_a_race_keeps_both_valid() {
    require_the_session();
    SESSION.start_keyring();
    let first = name_in(&a_prepared_locator()).store_tag();
    let smaller = StoreTag::from_attribute(&"0".repeat(72)).expect("a canonical tag");
    SESSION.plant_mark(LOGIN, smaller.as_str());

    assert_eq!(name_in(&a_prepared_locator()).store_tag(), smaller);
    for tag in [&first, &smaller] {
        let of_this_boot =
            KeyLocator::new(ItemName::from_parts(&this_boot(), tag, 1, 2, 4).to_locator());
        store_value(&of_this_boot, MARKER_VALUE).expect("the store takes the value");
        delete_the_item_past_the_adapter(&of_this_boot);
        assert_eq!(failed_read(&of_this_boot), KEY_MISSING, "{tag:?}");
        let of_another = of_another_boot(tag);
        create_of_its_boot(&of_another);
        delete_the_item_past_the_adapter(&of_another);
        assert_eq!(
            os_keychain_source_ungated().remove(&of_another),
            Ok(Removal::AbsentFinal),
            "{tag:?}"
        );
    }
    assert_eq!(SESSION.marks().0.len(), 2, "no mark is added or deleted");
}

/// The calls `create` sends after the handshake, in order (spec section 3.15.5,
/// Create): eight with the handshake, under the one deadline. `OpenSession` is not the
/// first: `gnome-keyring` 42.1 aborts when it is the first message of a connection
/// and races the record of its caller. The name search, the opening search of the
/// mark, the `CreateItem` of the item and the one of its witness stay adjacent, and
/// the closing search of the mark comes last.
const CALLS_OF_CREATE: [&str; 7] = [
    "ReadAlias",
    "OpenSession",
    "SearchItems",
    "SearchItems",
    "CreateItem",
    "CreateItem",
    "SearchItems",
];

/// The calls of a `create` whose `CreateItem` answers past the call bound: the list
/// ends at that call, so no closing search of the mark is sent.
const CALLS_OF_A_STALLED_CREATE: [&str; 5] = [
    "ReadAlias",
    "OpenSession",
    "SearchItems",
    "SearchItems",
    "CreateItem",
];

/// The calls of a read of a present item after the handshake: the opening search of
/// the mark first, then the search of the name, the session only right before
/// `GetSecret`, and the closing search of the mark (spec section 3.15.5, The bus).
const CALLS_OF_A_PRESENT_READ: [&str; 5] = [
    "SearchItems",
    "SearchItems",
    "OpenSession",
    "GetSecret",
    "SearchItems",
];

/// Spec section 3.15.5, Create and The bus: `create` sends exactly the alias, the
/// session, the name search, the opening search of the mark of the name, the
/// `CreateItem` of the item, the one of its witness and the closing search of the
/// mark; a read of a present item sends the opening search of the mark, the name
/// search, the session, `GetSecret` and the closing search of the mark; a read of a
/// proven absence of a name that never landed (no witness) is temporary, opens no
/// session and asks nothing of the item. No connection starts with `OpenSession`.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn create_and_read_send_their_calls_in_the_pinned_order() {
    require_the_session();
    SESSION.start_keyring();
    let attempt = a_prepared_attempt();
    call_seam::start_recording();
    assert_eq!(store_value(&attempt, MARKER_VALUE), Ok(()));
    let create = call_seam::take_the_recorded_calls();
    call_seam::start_recording();
    assert_eq!(read_back(&attempt), MARKER_VALUE);
    let present_read = call_seam::take_the_recorded_calls();
    let absent = a_prepared_locator();
    call_seam::start_recording();
    assert_eq!(failed_read(&absent), UNCLASSIFIED);
    let absent_read = call_seam::take_the_recorded_calls();

    assert_eq!(create, CALLS_OF_CREATE);
    assert_eq!(present_read, CALLS_OF_A_PRESENT_READ);
    assert_eq!(absent_read.first().map(String::as_str), Some("SearchItems"));
    assert!(
        !absent_read
            .iter()
            .any(|call| call == "OpenSession" || call == "GetSecret"),
        "an absence opens no session: {absent_read:?}"
    );
    for calls in [&create, &present_read, &absent_read] {
        assert_ne!(
            calls.first().map(String::as_str),
            Some("OpenSession"),
            "{calls:?}"
        );
    }
}

/// `prepare` sends at most four
/// calls after the handshake on both of its paths, a new mark in an empty store
/// and the tags of three marks.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn prepare_sends_at_most_four_calls_after_the_handshake() {
    require_the_session();
    SESSION.start_keyring();
    call_seam::start_recording();
    let _first = a_prepared_locator();
    let with_a_new_mark = call_seam::take_the_recorded_calls();
    for _ in 1..RULED_MARKS_READ {
        SESSION.plant_mark(LOGIN, StoreTag::new_unique(&this_boot()).as_str());
    }
    call_seam::start_recording();
    let _second = a_prepared_locator();
    let with_three_marks = call_seam::take_the_recorded_calls();

    assert_eq!(
        with_a_new_mark,
        ["SearchItems", "OpenSession", "ReadAlias", "CreateItem"]
    );
    assert_eq!(with_three_marks, ["SearchItems", "Get", "Get", "Get"]);
}

/// The owner that answered the first call of `available`
/// leaves before the next one. The pinned call answers `ServiceUnknown`, which is
/// an owner that left: temporary, never `Absent`, because a first-run `Absent`
/// would set up T2 for good (ADR 0008 section 2.3 rule 3).
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn an_owner_that_leaves_inside_available_is_temporary_not_absent() {
    require_the_session();
    SESSION.start_keyring();
    call_seam::plant_pause_before("Get", || {
        SESSION.stop_keyring();
        SESSION.start_keyring();
    });

    let started = Instant::now();
    let answer = os_keychain_source_ungated().available();
    let elapsed = started.elapsed();

    assert!(
        !call_seam::take_the_unrun_pause(),
        "the restart before Get never ran"
    );
    assert!(elapsed < OPERATION_DEADLINE, "available took {elapsed:?}");
    assert_eq!(
        answer,
        Availability::Temporary(TemporaryReason::ServiceInterrupted)
    );
    assert_eq!(
        os_keychain_source_ungated().available(),
        Availability::Present
    );
}

/// The most marks `prepare` reads, written out so that the tests do not move
/// with a change of `t1_verdicts::STORE_MARKS_READ`.
const RULED_MARKS_READ: usize = 3;

/// Three marks of other set-ups land between the empty mark search of a set-up
/// and its own mark, as when all of them listed an empty store. The store then
/// holds more marks than are read: the first name is valid under its own mark, and
/// the next `prepare` reads three marks, names under a listed one and changes no
/// mark.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_store_with_more_marks_than_are_read_prepares_after_three_gets() {
    require_the_session();
    SESSION.start_keyring();
    let mut planted: Vec<StoreTag> = (0..RULED_MARKS_READ)
        .map(|_| StoreTag::new_unique(&this_boot()))
        .collect();
    let landing = planted.clone();
    call_seam::plant_pause_before("OpenSession", move || {
        for tag in &landing {
            SESSION.plant_mark(LOGIN, tag.as_str());
        }
    });
    let raced = a_prepared_locator();
    assert!(
        !call_seam::take_the_unrun_pause(),
        "the marks never landed after the empty search"
    );
    planted.push(name_in(&raced).store_tag());
    let marks = SESSION.marks();
    assert_eq!(marks.0.len(), RULED_MARKS_READ + 1);

    call_seam::start_recording();
    let next = a_prepared_locator();
    let calls = call_seam::take_the_recorded_calls();

    assert_eq!(calls, ["SearchItems", "Get", "Get", "Get"]);
    assert!(planted.contains(&name_in(&next).store_tag()));
    for name in [&raced, &next] {
        store_value(name, MARKER_VALUE).expect("the store takes the value");
        assert_eq!(read_back(name), MARKER_VALUE);
    }
    assert_eq!(SESSION.marks(), marks, "no mark is added or deleted");
}

/// A store that holds marks, none of them the mark of the
/// name, gets no `CreateItem`: the item could not be found as absent in the store
/// of its mark. Both planted marks are smaller than the tag of the name, so a check
/// of the smallest mark instead of the mark of the name would create the item.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_create_whose_store_lacks_the_mark_of_the_name_sends_no_create_item() {
    require_the_session();
    SESSION.start_keyring();
    let boot = this_boot();
    let name = ItemName::prepared(&boot, &StoreTag::new_unique(&boot));
    for digit in ["0", "1"] {
        SESSION.plant_mark(LOGIN, &digit.repeat(72));
    }
    let attempt = KeyLocator::new(name.to_locator());
    call_seam::plant_pause_before("CreateItem", || {});

    assert_eq!(store_value(&attempt, MARKER_VALUE), Err(UNCLASSIFIED));

    assert!(call_seam::take_the_unrun_pause(), "a CreateItem was sent");
    assert_eq!(SESSION.item_count(), 0);
    assert_eq!(SESSION.marks().0.len(), 2, "no mark is made by create");
}

/// Another provider that takes the bus name
/// between the search and the `Delete` of one removal never answers the `Delete`,
/// because it goes to the owner that answered the search. That owner is gone, so
/// the removal is temporary and the record stays; the item is still in the old
/// store and the kept record removes it once that store answers again.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_provider_swap_inside_a_removal_keeps_the_record() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    let new_provider_storage = tempfile::tempdir().expect("a temporary directory");
    let new_provider_path = new_provider_storage.path().to_path_buf();
    call_seam::plant_pause_before("Delete", move || {
        SESSION.stop_keyring();
        SESSION.start_keyring_storing_in(&new_provider_path);
    });

    let started = Instant::now();
    let removal = os_keychain_source_ungated().remove(&locator);
    let elapsed = started.elapsed();

    assert!(
        !call_seam::take_the_unrun_pause(),
        "the swap before Delete never ran"
    );
    assert!(elapsed < OPERATION_DEADLINE, "remove took {elapsed:?}");
    assert_eq!(removal, Err(SERVICE_INTERRUPTED));
    assert!(!retires_the_record(&removal));
    SESSION.stop_keyring();
    SESSION.start_keyring();
    assert_eq!(read_back(&locator), MARKER_VALUE);
    assert_eq!(
        os_keychain_source_ungated().remove(&locator),
        Ok(Removal::Deleted)
    );
}

/// The repeat bound and pause (ADR 0008 section 2.7 Create),
/// written out so that the tests do not move with a change of `bus::first_call`.
const RULED_RACE_REPEATS: u32 = 2;
const RULED_RACE_PAUSE: Duration = Duration::from_millis(50);

/// A store without a default collection answers `/` to
/// `ReadAlias` for real, which is the race answer, so the first call of `available`
/// is sent twice more, each after the pause, to the owner its reply pinned; then the
/// answer is the one without repeats. The repeats are recorded apart from the calls.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn available_without_a_default_collection_repeats_the_alias_twice_then_is_temporary() {
    require_the_session();
    SESSION.start_keyring_without_login();
    call_seam::start_recording();

    let started = Instant::now();
    let answer = os_keychain_source_ungated().available();
    let elapsed = started.elapsed();
    let repeats = call_seam::take_the_recorded_repeats();
    let calls = call_seam::take_the_recorded_calls();

    assert_eq!(
        answer,
        Availability::Temporary(TemporaryReason::Unclassified)
    );
    assert_eq!(calls, ["ReadAlias"]);
    assert_eq!(repeats, ["ReadAlias", "ReadAlias"]);
    assert!(
        RULED_RACE_PAUSE * RULED_RACE_REPEATS <= elapsed && elapsed < OPERATION_DEADLINE,
        "available took {elapsed:?}"
    );
}

/// The `ReadAlias` of the absence proof is not the first
/// call of its connection, so its real `/` is never repeated.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn the_absence_proof_never_repeats_its_alias() {
    require_the_session();
    SESSION.start_keyring_without_login();
    SESSION.plant("session", a_new_name().as_str(), &[7; T1Value::LEN]);
    let locator = a_new_locator();
    call_seam::start_recording();

    let answer = failed_read(&locator);
    let repeats = call_seam::take_the_recorded_repeats();
    let calls = call_seam::take_the_recorded_calls();

    assert_eq!(answer, UNCLASSIFIED);
    assert!(
        calls.iter().any(|call| call == "ReadAlias"),
        "the absence proof reads the alias: {calls:?}"
    );
    assert!(
        !repeats.iter().any(|repeat| repeat == "ReadAlias"),
        "the alias of the absence proof was repeated: {repeats:?}"
    );
}

/// Spec section 3.15.5, Create, The bus and The witness of a name: `remove` of a
/// present item sends the opening search of the mark, the one call that can be
/// repeated, and the name search before the `Delete` of the item, then the witness
/// search before the `Delete` of the witness, neither `Delete` ever repeated, and the
/// closing search of the mark after them.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn remove_searches_before_each_delete() {
    require_the_session();
    SESSION.start_keyring();
    let locator = stored(MARKER_VALUE);
    call_seam::start_recording();

    let removal = os_keychain_source_ungated().remove(&locator);
    let calls = call_seam::take_the_recorded_calls();

    assert_eq!(removal, Ok(Removal::Deleted));
    assert_eq!(
        calls,
        [
            "SearchItems",
            "SearchItems",
            "Delete",
            "SearchItems",
            "Delete",
            "SearchItems"
        ]
    );
}

/// The owner that answered `/` to the first
/// `ReadAlias` of `available` leaves before the repeat, and a new owner takes the
/// name. The repeat goes to the pinned owner and finds none: an owner that left,
/// temporary, never `Absent` (ADR 0008 section 2.3 rule 3).
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn an_owner_that_leaves_during_a_repeat_is_temporary_not_absent() {
    require_the_session();
    SESSION.start_keyring_without_login();
    call_seam::plant_pause_before_the_repeat("ReadAlias", || {
        SESSION.stop_keyring();
        SESSION.start_keyring_without_login();
    });

    let started = Instant::now();
    let answer = os_keychain_source_ungated().available();
    let elapsed = started.elapsed();

    assert!(
        !call_seam::take_the_unrun_repeat_pause(),
        "the restart before the repeat never ran"
    );
    assert!(elapsed < OPERATION_DEADLINE, "available took {elapsed:?}");
    assert_eq!(
        answer,
        Availability::Temporary(TemporaryReason::ServiceInterrupted)
    );
}
