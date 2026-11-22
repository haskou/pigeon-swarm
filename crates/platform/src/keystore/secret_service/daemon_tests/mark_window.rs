// SPDX-License-Identifier: AGPL-3.0-only
//! The mark window against a real `gnome-keyring-daemon` whose backing database is
//! switched under one unique bus name (spec section 3.15.5, The bus; card PS-1071,
//! holder SL-HOLD-PS1071 T1 to T10 and its probe runs 1 to 5).
//!
//! `gnome-keyring` 42.1 serves a replaced `login.keyring` from its next request on
//! when the file and its folder carry a modification time in a new whole second
//! (probe run 5); a second replacement inside the same second is never seen (run 4).
//! [`Databases::switch_to`] renames a saved file over the live one, gives both a
//! fresh second and asserts through the control script that the daemon serves the
//! target. The owner of the bus name never changes, so the owner pin of the bus
//! cannot see the switch: only the two reads of the store mark can.
//!
//! A switch inside an operation runs from a pause of the call seam, chained so that
//! it lands right before the n-th call of a method ([`plant_before_the_nth`]). A
//! pause that panics ends the operation as `Unclassified`, the answer most of these
//! tests expect, so every test also asserts the switches that completed
//! ([`assert_the_switches`]) and that no planted pause is left.

use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;

use super::super::bus::OPERATION_DEADLINE;
use super::super::locator::StoreTag;
use super::harness::{SESSION, Stopped, require_the_session, stop_every_keyring_process};
use super::{
    KEY_MISSING, LOGIN, MARKER_VALUE, SERVICE_UNAVAILABLE, UNCLASSIFIED, a_new_buffer,
    a_prepared_locator, call_seam, name_in, of_another_boot, read_back, store_value, stored,
    this_boot,
};
use crate::clock::{Clock as _, SystemClock};
use crate::key_files::MAX_ATTEMPTS;
use crate::keystore::{
    Availability, FactorSource as _, FactorSourceError, HardwareInput, KeyLocator, Removal,
    T1Value, os_keychain_source, retires_the_record,
};

/// The method of every search of the adapter: the mark reads and the name search.
const SEARCH_ITEMS: &str = "SearchItems";

/// The account of the item another application keeps at the path where the
/// original database keeps the item under test.
const FOREIGN_ACCOUNT: &str = "an-item-of-another-application";

/// The 32-byte value of that item: a read that returns it read the wrong database.
const FOREIGN_VALUE: [u8; T1Value::LEN] = [0xc3; T1Value::LEN];

/// The collections `gnome-keyring` 42.1 lists in a session with a login collection:
/// `login` and `session` (the two collections of `tools/dev/secret-service/control.py`).
const COLLECTIONS_OF_THE_SESSION: usize = 2;

/// How far ahead of the clock the first switch stamps its files, so that no write
/// of the daemon itself shares a second with a switch.
const STAMP_LEAD: Duration = Duration::from_secs(100);

/// A database a test switches the daemon to (holder SL-HOLD-PS1071, the helper).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Database {
    /// A: the store whose mark the names under test carry.
    Original,
    /// B: a store with another mark, built in a data home of its own.
    Other,
    /// A': a copy of `Original` taken after its mark and before its items.
    StaleCopy,
}

/// What the control script sees of the database the daemon serves: the sorted tags
/// of the unlocked marks, the number of locked marks, and the number of items of
/// this application.
type Fingerprint = (Vec<String>, usize, usize);

/// The databases of one test and which of them the daemon serves.
struct Databases {
    /// The data home of the running daemon; its `keyrings/login.keyring` is live.
    live_home: TempDir,
    /// The saved database files, one per [`Database`].
    saved: TempDir,
    /// What the control script saw of each saved database when it was saved.
    fingerprints: HashMap<Database, Fingerprint>,
    /// The path of the item of another application in `Other`, when it has one.
    foreign_path: Option<String>,
    /// The database the daemon serves.
    current: Database,
    /// The modification time of the next switch, in seconds since the epoch.
    next_second: u64,
    /// Every switch that completed, in order.
    switches: Vec<Database>,
}

/// The databases, shared with the pauses that run on the worker of an operation.
type Shared = Arc<Mutex<Databases>>;

/// A pause of the call seam.
type Pause = Box<dyn FnOnce() + Send>;

/// The database file under the data home `home`.
fn database_file_in(home: &Path) -> PathBuf {
    home.join("keyrings").join("login.keyring")
}

fn a_temporary_directory() -> TempDir {
    tempfile::tempdir().expect("a temporary directory")
}

/// What the control script sees of the live database.
fn fingerprint_of_the_live_database() -> Fingerprint {
    let (unlocked, locked) = SESSION.marks();
    let mut tags: Vec<String> = unlocked
        .iter()
        .flat_map(|mark| SESSION.describe(mark))
        .filter_map(|line| line.strip_prefix("attribute store ").map(str::to_owned))
        .collect();
    tags.sort();
    (tags, locked.len(), SESSION.item_count())
}

impl Databases {
    /// `Other` with one mark of a new tag, and the daemon started on the live data
    /// home, which then serves `Original` (still empty).
    fn with_another_mark() -> Shared {
        Self::build(false)
    }

    /// As [`Self::with_another_mark`], and `Other` also holds an item of another
    /// application, created right after its mark: at the path the first item of
    /// `Original` takes after its mark (probe run 1: items are numbered per
    /// collection, in each database).
    fn with_another_mark_and_a_foreign_item() -> Shared {
        Self::build(true)
    }

    fn build(with_a_foreign_item: bool) -> Shared {
        let other_home = a_temporary_directory();
        SESSION.start_keyring_storing_in(other_home.path());
        SESSION.plant_mark(LOGIN, StoreTag::new_unique(&this_boot()).as_str());
        let foreign_path =
            with_a_foreign_item.then(|| SESSION.plant(LOGIN, FOREIGN_ACCOUNT, &FOREIGN_VALUE));
        let other = fingerprint_of_the_live_database();
        SESSION.stop_keyring();
        let lead = SystemClock
            .now()
            .duration_since(UNIX_EPOCH)
            .expect("a clock after the epoch")
            .saturating_add(STAMP_LEAD);
        let databases = Self {
            live_home: a_temporary_directory(),
            saved: a_temporary_directory(),
            fingerprints: HashMap::from([(Database::Other, other)]),
            foreign_path,
            current: Database::Original,
            next_second: lead.as_secs(),
            switches: Vec::new(),
        };
        fs::copy(
            database_file_in(other_home.path()),
            databases.saved_file(Database::Other),
        )
        .expect("the database of the other store is saved");
        SESSION.start_keyring_storing_in(databases.live_home.path());
        Arc::new(Mutex::new(databases))
    }

    fn live_file(&self) -> PathBuf {
        database_file_in(self.live_home.path())
    }

    fn saved_file(&self, database: Database) -> PathBuf {
        self.saved.path().join(format!("{database:?}.keyring"))
    }

    /// Saves the live database file as `database`, with what the control script
    /// sees of it.
    fn save_the_live_database_as(&mut self, database: Database) {
        let fingerprint = fingerprint_of_the_live_database();
        fs::copy(self.live_file(), self.saved_file(database))
            .expect("the live database file is saved");
        self.fingerprints.insert(database, fingerprint);
    }

    /// The next modification time of a switch: a whole second no earlier switch
    /// and no write of the daemon used.
    fn fresh_second(&mut self) -> SystemTime {
        let second = UNIX_EPOCH + Duration::from_secs(self.next_second);
        self.next_second += 1;
        second
    }

    /// Makes the running daemon serve `target`: saves the live file as the current
    /// database (an operation may have changed it), renames the saved file of
    /// `target` over the live one, gives the file and its folder a fresh second,
    /// and asserts that the control script now sees `target`.
    fn switch_to(&mut self, target: Database) {
        let current = self.current;
        assert_ne!(target, current, "a switch to the database already served");
        self.save_the_live_database_as(current);
        let wanted = self.fingerprints[&target].clone();
        assert_ne!(
            wanted, self.fingerprints[&current],
            "the control script cannot tell {target:?} from {current:?}"
        );
        let live = self.live_file();
        let swap = live.with_file_name(".swap");
        fs::copy(self.saved_file(target), &swap).expect("the target database is copied");
        crate::test_files::rename(&swap, &live).expect("the target database replaces the live one");
        let second = self.fresh_second();
        let folder = live.parent().expect("the keyrings folder");
        for path in [live.as_path(), folder] {
            File::open(path)
                .and_then(|opened| opened.set_modified(second))
                .expect("the switch stamps a fresh second");
        }
        assert_eq!(
            fingerprint_of_the_live_database(),
            wanted,
            "the daemon serves {target:?} after the switch"
        );
        self.current = target;
        self.switches.push(target);
    }
}

/// Saves the live database as `database` between two operations.
fn save_as(databases: &Shared, database: Database) {
    databases
        .lock()
        .expect("no switch panicked")
        .save_the_live_database_as(database);
}

/// Restarts the daemon on the live data home, between two operations: a new daemon
/// exports every item of the database it serves (finding F5).
fn restart_the_daemon(databases: &Shared) {
    let databases = databases.lock().expect("no switch panicked");
    SESSION.stop_keyring();
    SESSION.start_keyring_storing_in(databases.live_home.path());
}

/// Switches the daemon to `target` between two operations.
fn switch(databases: &Shared, target: Database) {
    databases
        .lock()
        .expect("no switch panicked")
        .switch_to(target);
}

/// A pause that switches the daemon to `target` inside the operation.
fn a_switch_to(databases: &Shared, target: Database) -> Pause {
    let databases = Arc::clone(databases);
    Box::new(move || switch(&databases, target))
}

/// A pause that switches the daemon to `first`, then plants the switch back to
/// `then` before the next search of the same operation.
fn a_switch_and_back_before_the_next_search(
    databases: &Shared,
    first: Database,
    then: Database,
) -> Pause {
    let databases = Arc::clone(databases);
    Box::new(move || {
        switch(&databases, first);
        call_seam::plant_pause_before(SEARCH_ITEMS, a_switch_to(&databases, then));
    })
}

/// Plants `pause` before the `nth` call of `method` from now on (1: the next one);
/// the pauses before the earlier calls of `method` only plant the next one.
fn plant_before_the_nth(method: &'static str, nth: usize, pause: Pause) {
    assert!(nth >= 1, "the first call is the call 1");
    if nth == 1 {
        call_seam::plant_pause_before(method, pause);
    } else {
        call_seam::plant_pause_before(method, move || {
            plant_before_the_nth(method, nth - 1, pause);
        });
    }
}

/// Asserts that every planted pause ran and that exactly the switches `expected`
/// completed so far: a pause that panicked or never ran fails here, never as the
/// `Unclassified` answer of the operation.
fn assert_the_switches(databases: &Shared, expected: &[Database]) {
    assert!(
        !call_seam::take_the_unrun_pause(),
        "a planted pause never ran: the operation sent fewer calls than the holder rules"
    );
    let switches = databases
        .lock()
        .expect("no switch panicked inside the operation")
        .switches
        .clone();
    assert_eq!(switches, expected, "the switches that completed");
}

/// The path of the item of another application in `Other`.
fn foreign_path(databases: &Shared) -> String {
    databases
        .lock()
        .expect("no switch panicked")
        .foreign_path
        .clone()
        .expect("a database built with a foreign item")
}

/// The one unlocked item named as in `locator` in the live database.
fn the_one_path_of(locator: &KeyLocator) -> String {
    let (unlocked, locked) = SESSION.matches(name_in(locator).as_str());
    assert!(locked.is_empty(), "{locked:?}");
    match unlocked.as_slice() {
        [path] => path.clone(),
        other => panic!("one item expected, found {other:?}"),
    }
}

/// How many unlocked items named as in `locator` the live database holds.
fn items_named(locator: &KeyLocator) -> usize {
    SESSION.matches(name_in(locator).as_str()).0.len()
}

/// A read through the public source, and the bytes it left in a new buffer.
fn read_answer(locator: &KeyLocator) -> (Result<usize, FactorSourceError>, [u8; T1Value::LEN]) {
    let mut out = a_new_buffer();
    let answer = os_keychain_source().raw_output(locator, HardwareInput::Stored, &mut out);
    let left = out.bytes().try_into().expect("a buffer of 32 bytes");
    (answer, left)
}

fn removal_of(locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
    os_keychain_source().remove(locator)
}

/// A name of another boot carrying `store`, planted in the live database past the
/// adapter, with its path.
fn planted_of_another_boot(store: &StoreTag) -> (KeyLocator, String) {
    let locator = of_another_boot(store);
    let path = SESSION.plant(LOGIN, name_in(&locator).as_str(), &[7; T1Value::LEN]);
    (locator, path)
}

/// Holder SL-HOLD-PS1071 T1 (H2 case (a); killers K1, M2 skipped in a read, and
/// K8, the opening read moved after the search): the opening mark read runs in the
/// store of the mark, then the daemon switches before the search of the name to a
/// database with another mark and a foreign item at the item's path. The search and
/// the absence proof run there; the closing mark read differs from the opening one.
/// Temporary, never key loss, and the item reads back from the original database.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_backing_database_switch_inside_a_read_of_an_absent_item_is_temporary_not_key_lost() {
    require_the_session();
    let databases = Databases::with_another_mark_and_a_foreign_item();
    let locator = stored(MARKER_VALUE);
    assert_eq!(the_one_path_of(&locator), foreign_path(&databases));
    plant_before_the_nth(SEARCH_ITEMS, 2, a_switch_to(&databases, Database::Other));

    let (answer, left) = read_answer(&locator);

    assert_the_switches(&databases, &[Database::Other]);
    assert_eq!(answer, Err(UNCLASSIFIED));
    assert_eq!(left, [0; T1Value::LEN], "out stays untouched");
    switch(&databases, Database::Original);
    assert_eq!(read_back(&locator), MARKER_VALUE);
}

/// Holder SL-HOLD-PS1071 T2 (H2 case (a), c5; killer K1): the search finds the item
/// in the original database, then the daemon switches before `GetSecret`, which
/// reads the 32-byte item of another application at the same path. The closing mark
/// read differs: temporary, and the output buffer holds no byte of either value.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_backing_database_switch_before_get_secret_is_temporary_and_writes_no_value() {
    require_the_session();
    let databases = Databases::with_another_mark_and_a_foreign_item();
    let locator = stored(MARKER_VALUE);
    assert_eq!(the_one_path_of(&locator), foreign_path(&databases));
    call_seam::plant_pause_before("GetSecret", a_switch_to(&databases, Database::Other));

    let (answer, left) = read_answer(&locator);

    assert_the_switches(&databases, &[Database::Other]);
    assert_eq!(answer, Err(UNCLASSIFIED));
    assert_eq!(
        left,
        [0; T1Value::LEN],
        "no byte of the foreign value is written"
    );
    switch(&databases, Database::Original);
    assert_eq!(read_back(&locator), MARKER_VALUE);
}

/// Holder SL-HOLD-PS1071 T3 (H2 case (a); killers K2, M2 skipped in a removal, and
/// K8): a removal of a name of another boot whose mark is the original store's. The
/// opening mark read runs in the original database, the search and the absence
/// proof in the other one. Without the closing read this is `AbsentFinal` and the
/// record goes while the item is still in the original database: it must be
/// temporary, the record kept, the item there.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_backing_database_switch_inside_a_removal_of_an_absent_name_is_not_final() {
    require_the_session();
    let databases = Databases::with_another_mark_and_a_foreign_item();
    let tag = name_in(&a_prepared_locator()).store_tag();
    let (locator, path) = planted_of_another_boot(&tag);
    assert_eq!(path, foreign_path(&databases));
    plant_before_the_nth(SEARCH_ITEMS, 2, a_switch_to(&databases, Database::Other));

    let removal = removal_of(&locator);

    assert_the_switches(&databases, &[Database::Other]);
    assert_ne!(removal, Ok(Removal::AbsentFinal));
    assert_eq!(removal, Err(UNCLASSIFIED));
    assert!(!retires_the_record(&removal), "the record stays");
    switch(&databases, Database::Original);
    assert_eq!(
        items_named(&locator),
        1,
        "the item stays in the original database"
    );
}

/// Holder SL-HOLD-PS1071 T4 (H2 case (a)): the search finds the item, then the
/// daemon switches before `Delete` to a database with no item at that path. The
/// removal is temporary, the record is kept, and the item is still in the original
/// database. `gnome-keyring` 42.1 answers this `Delete` with
/// `org.freedesktop.Secret.Error.NoSuchObject`, not with the `UnknownMethod` that
/// reads as an item already gone (probe SL-PS1071-T run 2), so this test is green
/// before the card too: it pins the answer, and the killer of a skipped closing
/// read in a removal is T3.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_backing_database_switch_before_delete_is_not_deleted_and_keeps_the_record() {
    require_the_session();
    let databases = Databases::with_another_mark();
    let locator = stored(MARKER_VALUE);
    call_seam::plant_pause_before("Delete", a_switch_to(&databases, Database::Other));

    let removal = removal_of(&locator);

    assert_the_switches(&databases, &[Database::Other]);
    assert_ne!(removal, Ok(Removal::Deleted));
    assert_eq!(removal, Err(UNCLASSIFIED));
    assert!(!retires_the_record(&removal), "the record stays");
    switch(&databases, Database::Original);
    assert_eq!(read_back(&locator), MARKER_VALUE);
}

/// Holder SL-HOLD-PS1071 T5 (H2 case (d); killer K3, M2 skipped in a create): the
/// name search and the mark read before `CreateItem` run in the original database,
/// then the daemon switches before `CreateItem`, so the item lands in a database
/// without the mark of the name. The closing mark read differs: temporary, the
/// attempt is not handed back, and its record is all that names the item; the
/// original database never holds it, so a removal there stays pending.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_backing_database_switch_before_create_item_is_temporary_and_keeps_the_record() {
    require_the_session();
    let databases = Databases::with_another_mark();
    let attempt = a_prepared_locator();
    call_seam::plant_pause_before("CreateItem", a_switch_to(&databases, Database::Other));

    let created = store_value(&attempt, MARKER_VALUE);

    assert_the_switches(&databases, &[Database::Other]);
    assert_eq!(created, Err(UNCLASSIFIED));
    assert_eq!(
        items_named(&attempt),
        1,
        "the item landed in the other database"
    );
    switch(&databases, Database::Original);
    assert_eq!(
        items_named(&attempt),
        0,
        "the original database never held it"
    );
    assert_eq!(removal_of(&attempt), Ok(Removal::AbsentPending));
}

/// The calls of a read of a present item after the handshake (holder H4): the
/// opening mark read, the name search, the session, `GetSecret`, the closing mark
/// read. Five; `OpenSession` is never the first call (card PS-1100).
const RULED_CALLS_OF_A_PRESENT_READ: [&str; 5] = [
    SEARCH_ITEMS,
    SEARCH_ITEMS,
    "OpenSession",
    "GetSecret",
    SEARCH_ITEMS,
];

/// The calls of a removal of a present item (holder H4): the opening mark read,
/// the name search, `Delete`, the closing mark read. Four.
const RULED_CALLS_OF_A_PRESENT_REMOVAL: [&str; 4] =
    [SEARCH_ITEMS, SEARCH_ITEMS, "Delete", SEARCH_ITEMS];

/// The calls of `create` (holder H4): the alias, the session, the name search, the
/// opening mark read, `CreateItem`, the closing mark read. Six.
const RULED_CALLS_OF_CREATE: [&str; 6] = [
    "ReadAlias",
    "OpenSession",
    SEARCH_ITEMS,
    SEARCH_ITEMS,
    "CreateItem",
    SEARCH_ITEMS,
];

/// The calls of `available`, unchanged (holder H1: out of the window).
const RULED_CALLS_OF_AVAILABLE: [&str; 2] = ["ReadAlias", "Get"];

/// The calls of `prepare` in a store with one mark, unchanged (holder H1).
const RULED_CALLS_OF_PREPARE_WITH_ONE_MARK: [&str; 2] = [SEARCH_ITEMS, "Get"];

/// The calls of a read or a removal of a proven absence, of either boot (holder
/// H4): the opening mark read, the name search, the alias, the list of collections,
/// the lock flag of each, the closing mark read. Five plus one per collection.
fn ruled_calls_of_a_proven_absence() -> Vec<&'static str> {
    let mut calls = vec![SEARCH_ITEMS, SEARCH_ITEMS, "ReadAlias", "Get"];
    calls.extend(["Get"; COLLECTIONS_OF_THE_SESSION]);
    calls.push(SEARCH_ITEMS);
    calls
}

/// The calls `body` sends, recorded by the call seam, with its answer.
fn calls_of<Answer>(body: impl FnOnce() -> Answer) -> (Answer, Vec<String>) {
    call_seam::start_recording();
    let answer = body();
    (answer, call_seam::take_the_recorded_calls())
}

/// Holder SL-HOLD-PS1071 T6 (H4, H6; killer K9, the gate of the closing read
/// flipped): with no switch every operation answers as before and sends exactly
/// the calls H4 rules, call for call. The first call of each operation is the one
/// it sent before the card (`SearchItems` for a read and a removal, `ReadAlias`
/// for `create`), so `bus/first_call.rs` is unchanged, and no operation starts
/// with `OpenSession`. `available` and `prepare` stay outside the window.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn without_a_switch_every_operation_sends_exactly_the_ruled_calls() {
    require_the_session();
    SESSION.start_keyring();
    let attempt = a_prepared_locator();
    let tag = name_in(&attempt).store_tag();
    let never_created = a_prepared_locator();

    let (prepared, prepare) = calls_of(|| os_keychain_source().prepare_locator().is_ok());
    let (created, create) = calls_of(|| store_value(&attempt, MARKER_VALUE));
    let (read, present_read) = calls_of(|| read_answer(&attempt));
    let (absent_read_answer, absent_read) = calls_of(|| read_answer(&never_created).0);
    let (removed, present_removal) = calls_of(|| removal_of(&attempt));
    let (pending, absent_removal_of_this_boot) = calls_of(|| removal_of(&attempt));
    let (final_absence, absent_removal_of_another_boot) =
        calls_of(|| removal_of(&of_another_boot(&tag)));
    let (availability, available) = calls_of(|| os_keychain_source().available());

    assert!(prepared, "prepare names the next item");
    assert_eq!(created, Ok(()));
    assert_eq!(read, (Ok(T1Value::LEN), MARKER_VALUE));
    assert_eq!(absent_read_answer, Err(KEY_MISSING));
    assert_eq!(removed, Ok(Removal::Deleted));
    assert_eq!(pending, Ok(Removal::AbsentPending));
    assert_eq!(final_absence, Ok(Removal::AbsentFinal));
    assert_eq!(availability, Availability::Present);
    let absence = ruled_calls_of_a_proven_absence();
    let recorded = [
        (
            "prepare",
            prepare,
            RULED_CALLS_OF_PREPARE_WITH_ONE_MARK.to_vec(),
        ),
        ("create", create, RULED_CALLS_OF_CREATE.to_vec()),
        (
            "present read",
            present_read,
            RULED_CALLS_OF_A_PRESENT_READ.to_vec(),
        ),
        ("absent read", absent_read, absence.clone()),
        (
            "present removal",
            present_removal,
            RULED_CALLS_OF_A_PRESENT_REMOVAL.to_vec(),
        ),
        (
            "absent removal, this boot",
            absent_removal_of_this_boot,
            absence.clone(),
        ),
        (
            "absent removal, another boot",
            absent_removal_of_another_boot,
            absence,
        ),
        ("available", available, RULED_CALLS_OF_AVAILABLE.to_vec()),
    ];
    let differing: Vec<String> = recorded
        .iter()
        .filter(|(_, calls, ruled)| calls != ruled)
        .map(|(operation, calls, ruled)| format!("{operation}: sent {calls:?}, ruled {ruled:?}"))
        .collect();
    assert!(differing.is_empty(), "{differing:#?}");
    for (operation, calls, _) in &recorded {
        assert_ne!(
            calls.first().map(String::as_str),
            Some("OpenSession"),
            "{operation}"
        );
    }
}

/// The stopped keyring of [`stop_the_keyring_before_the_nth_search`], kept until
/// [`resume_the_keyring`].
type HeldKeyring = Arc<Mutex<Option<Stopped>>>;

/// Plants a pause that stops every keyring process right before the `nth` search
/// of the next operation, so that search is routed to a daemon that cannot answer
/// within the call bound.
fn stop_the_keyring_before_the_nth_search(nth: usize) -> HeldKeyring {
    let held = HeldKeyring::default();
    let slot = Arc::clone(&held);
    plant_before_the_nth(
        SEARCH_ITEMS,
        nth,
        Box::new(move || {
            let stopped = stop_every_keyring_process();
            *slot.lock().expect("the held keyring") = Some(stopped);
        }),
    );
    held
}

/// Lets the stopped keyring continue, and proves the pause ran.
fn resume_the_keyring(held: &HeldKeyring) {
    let stopped = held.lock().expect("the held keyring").take();
    assert!(
        stopped.is_some(),
        "the stop before the closing mark read never ran"
    );
}

/// The answer of `body` and the time it took.
fn timed<Answer>(body: impl FnOnce() -> Answer) -> (Answer, Duration) {
    let started = Instant::now();
    let answer = body();
    (answer, started.elapsed())
}

/// Holder SL-HOLD-PS1071 T7 (H4, ruling SL-TRIAGE-M16 V1): a store that stops right
/// before the closing mark read still ends each operation within
/// `OPERATION_DEADLINE`, as `ServiceUnavailable`: a read writes no byte, a removal
/// that would be final keeps its record, and `create` does not hand the attempt
/// back. The closing read is the third search of each.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_stalled_store_still_ends_under_the_operation_deadline_with_the_end_read() {
    require_the_session();
    SESSION.start_keyring();
    let present = stored(MARKER_VALUE);
    let tag = name_in(&present).store_tag();
    let attempt = a_prepared_locator();

    let held = stop_the_keyring_before_the_nth_search(3);
    let ((read, left), read_took) = timed(|| read_answer(&present));
    resume_the_keyring(&held);
    let held = stop_the_keyring_before_the_nth_search(3);
    let (removal, removal_took) = timed(|| removal_of(&of_another_boot(&tag)));
    resume_the_keyring(&held);
    let held = stop_the_keyring_before_the_nth_search(3);
    let (created, create_took) = timed(|| store_value(&attempt, [3; T1Value::LEN]));
    resume_the_keyring(&held);

    assert_eq!(read, Err(SERVICE_UNAVAILABLE));
    assert_eq!(left, [0; T1Value::LEN], "out stays untouched");
    assert_eq!(removal, Err(SERVICE_UNAVAILABLE));
    assert!(!retires_the_record(&removal), "the record stays");
    assert_eq!(created, Err(SERVICE_UNAVAILABLE));
    for (operation, took) in [
        ("read", read_took),
        ("remove", removal_took),
        ("create", create_took),
    ] {
        assert!(took < OPERATION_DEADLINE, "{operation} took {took:?}");
    }
}

/// Holder SL-HOLD-PS1071 T8, the pin of row R-A (H2 case (b); ADR 0008 section 3):
/// a copy of the store taken after its mark and before its items holds the same mark
/// at the same path, so no mark read tells it from the store. Served between two
/// operations, or switched in before the search of the name, it answers as ruled: a
/// read of an item of this boot is `KeyLost(KeyMissing)` and a removal of a name of
/// another boot is `AbsentFinal`, while both items are still in the original
/// database. The bound of R-A is pinned here: at most `MAX_ATTEMPTS` (8) entries per
/// profile path per clean-up, one 32-byte item each; the live name is never removed
/// by a clean-up (`a_clean_up_never_removes_the_live_locator_name`, crate
/// `pigeon-store`). The closer is card PS-1480.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_switch_between_two_stores_of_the_same_mark_tag_answers_as_ruled() {
    require_the_session();
    let databases = Databases::with_another_mark();
    let tag = name_in(&a_prepared_locator()).store_tag();
    save_as(&databases, Database::StaleCopy);
    let of_this_boot = stored(MARKER_VALUE);
    let (of_another_boot, _) = planted_of_another_boot(&tag);

    switch(&databases, Database::StaleCopy);
    let read_between = read_answer(&of_this_boot).0;
    let removal_between = removal_of(&of_another_boot);
    switch(&databases, Database::Original);
    let kept_between = (items_named(&of_this_boot), items_named(&of_another_boot));
    plant_before_the_nth(
        SEARCH_ITEMS,
        2,
        a_switch_to(&databases, Database::StaleCopy),
    );
    let read_inside = read_answer(&of_this_boot).0;
    assert_the_switches(
        &databases,
        &[Database::StaleCopy, Database::Original, Database::StaleCopy],
    );
    switch(&databases, Database::Original);
    plant_before_the_nth(
        SEARCH_ITEMS,
        2,
        a_switch_to(&databases, Database::StaleCopy),
    );
    let removal_inside = removal_of(&of_another_boot);
    assert_the_switches(
        &databases,
        &[
            Database::StaleCopy,
            Database::Original,
            Database::StaleCopy,
            Database::Original,
            Database::StaleCopy,
        ],
    );
    switch(&databases, Database::Original);

    assert_eq!(read_between, Err(KEY_MISSING));
    assert_eq!(removal_between, Ok(Removal::AbsentFinal));
    assert!(retires_the_record(&removal_between));
    assert_eq!(
        kept_between,
        (1, 1),
        "both items stay in the original database"
    );
    assert_eq!(read_inside, Err(KEY_MISSING));
    assert_eq!(removal_inside, Ok(Removal::AbsentFinal));
    assert_eq!(items_named(&of_another_boot), 1, "the item stays");
    assert_eq!(read_back(&of_this_boot), MARKER_VALUE);
    assert_eq!(MAX_ATTEMPTS, 8, "the count bound of R-A");
    assert_eq!(T1Value::LEN, 32, "the size bound of R-A");
}

/// Holder SL-HOLD-PS1071 T9, the pin of row R-B (H2 case (c); ADR 0008 section 3):
/// the daemon switches to another database after the opening mark read and back
/// before the closing one, so both reads run in the original database and agree.
/// A read answers `KeyLost(KeyMissing)` and a removal of a name of another boot
/// `AbsentFinal` while the items are in the original database, and `create`
/// answers `Ok` with its item in the other database only. Closed by PS-1071 as a
/// bounded consequence: on `gnome-keyring` 42.1 it needs two replacements across a
/// whole-second boundary inside one operation (probe runs 2 to 5).
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_switch_and_a_switch_back_answers_as_ruled() {
    require_the_session();
    let databases = Databases::with_another_mark_and_a_foreign_item();
    let tag = name_in(&a_prepared_locator()).store_tag();
    let of_this_boot = stored(MARKER_VALUE);
    let (of_another_boot, _) = planted_of_another_boot(&tag);
    let attempt = a_prepared_locator();
    let there_and_back = || {
        a_switch_and_back_before_the_next_search(&databases, Database::Other, Database::Original)
    };

    plant_before_the_nth(SEARCH_ITEMS, 2, there_and_back());
    let (read, left) = read_answer(&of_this_boot);
    assert_the_switches(&databases, &[Database::Other, Database::Original]);
    plant_before_the_nth(SEARCH_ITEMS, 2, there_and_back());
    let removal = removal_of(&of_another_boot);
    assert_the_switches(&databases, &[Database::Other, Database::Original].repeat(2));
    call_seam::plant_pause_before("CreateItem", there_and_back());
    let created = store_value(&attempt, MARKER_VALUE);
    assert_the_switches(&databases, &[Database::Other, Database::Original].repeat(3));

    assert_eq!(read, Err(KEY_MISSING));
    assert_eq!(left, [0; T1Value::LEN], "out stays untouched");
    assert_eq!(removal, Ok(Removal::AbsentFinal));
    assert_eq!(created, Ok(()));
    let in_the_original = (
        items_named(&of_this_boot),
        items_named(&of_another_boot),
        items_named(&attempt),
    );
    switch(&databases, Database::Other);
    assert_eq!(
        in_the_original,
        (1, 1, 0),
        "the original keeps its items, not the new one"
    );
    assert_eq!(
        items_named(&attempt),
        1,
        "the created item is in the other database"
    );
}

/// Holder SL-HOLD-PS1071 T10, the pin of row R-C (ADR 0008 section 3): the search
/// finds the item, then the daemon switches before `Delete` to a database that
/// keeps an item of another application at that path. `Delete` removes that item:
/// the API has no conditional delete. Pigeon answers temporary and keeps its
/// record, and its own item is still in the original database. Closed by PS-1071
/// as a bounded consequence: one item per removal. The daemon serves that item
/// again only after a restart (finding F5, [`restart_the_daemon`]).
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_backing_database_switch_before_delete_deletes_the_item_at_that_path_in_the_new_store() {
    require_the_session();
    let databases = Databases::with_another_mark_and_a_foreign_item();
    let locator = stored(MARKER_VALUE);
    assert_eq!(the_one_path_of(&locator), foreign_path(&databases));
    call_seam::plant_pause_before("Delete", a_switch_to(&databases, Database::Other));

    let removal = removal_of(&locator);

    assert_the_switches(&databases, &[Database::Other]);
    assert_eq!(removal, Err(UNCLASSIFIED));
    assert!(!retires_the_record(&removal), "the record stays");
    assert_eq!(
        SESSION.matches(FOREIGN_ACCOUNT).0,
        Vec::<String>::new(),
        "the Delete removed the item at that path in the other database"
    );
    switch(&databases, Database::Original);
    restart_the_daemon(&databases);
    assert_eq!(read_back(&locator), MARKER_VALUE);
}

/// Finding F5 of SL-PS1071-T (LOW; pick: closed in PS-1071, Delete answer): once a
/// `Delete` removed the item at a path, `gnome-keyring` 42.1 never exports that
/// path again while it runs, also when a replaced database brings an item back at
/// it: the search lists the path and every call to it answers `UnknownMethod`
/// (probe SL-PS1071-T run 1). After the removal of T10 and the original database
/// served again, the item of the name sits on such a path. Its `Delete` answers
/// `UnknownMethod`, which alone reads as an item already gone, so the record would
/// be retired while the database still holds the item (an R-A effect with no copy
/// of the store). A removal answers `Deleted` on `UnknownMethod` only when the name
/// search that follows lists no item: here it lists the item, so the removal is
/// temporary and the record is kept; a read is temporary too, never key loss; a
/// fresh daemon serves the item again.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_delete_at_a_listed_path_without_an_object_is_not_deleted() {
    require_the_session();
    let databases = Databases::with_another_mark_and_a_foreign_item();
    let locator = stored(MARKER_VALUE);
    assert_eq!(the_one_path_of(&locator), foreign_path(&databases));
    call_seam::plant_pause_before("Delete", a_switch_to(&databases, Database::Other));
    let removal_in_the_other_database = removal_of(&locator);
    assert_the_switches(&databases, &[Database::Other]);
    switch(&databases, Database::Original);
    let listed = the_one_path_of(&locator);

    let (read, left) = read_answer(&locator);
    let removal = removal_of(&locator);

    assert_eq!(removal_in_the_other_database, Err(UNCLASSIFIED));
    assert_eq!(read, Err(UNCLASSIFIED));
    assert_eq!(left, [0; T1Value::LEN], "out stays untouched");
    assert_ne!(removal, Ok(Removal::Deleted));
    assert_eq!(removal, Err(UNCLASSIFIED));
    assert!(!retires_the_record(&removal), "the record stays");
    assert_eq!(
        the_one_path_of(&locator),
        listed,
        "the database still holds the item"
    );
    restart_the_daemon(&databases);
    assert_eq!(read_back(&locator), MARKER_VALUE);
}
