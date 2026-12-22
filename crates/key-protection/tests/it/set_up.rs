// SPDX-License-Identifier: AGPL-3.0-only
//! The set-up of the key files of a new profile: the tier the selection gives,
//! the order of the T1 steps with a scripted store, and what each crash point
//! leaves behind.

use std::{
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::atomic::{AtomicBool, Ordering},
};

use pigeon_crypto::local_protection::protection::ProtectionLevel;
use pigeon_key_protection::{
    clean_up::clean_up_under_lock,
    error::KeyProtectionError,
    test_support::{
        CountingKeyStore, Crash, Script, StoreCall, TestPorts,
        file_system::{FileOverrides, Forwarding},
    },
};
use pigeon_platform::{
    key_files::{KeyFileTarget, SiblingFile, TargetRole},
    keystore::{Availability, FactorSourceError, KeyLocator, Removal, TemporaryReason},
    profile_lock::ProfileLock,
};
use pigeon_store::{
    error::StoreError,
    key_files::{FileSystem, PlatformFiles},
};

use crate::support::{
    self, KEY_FILE, T1_LOCATOR, Tier, create_over, created_name, is_remove, key_files, listed,
    sibling,
};

const T1_KIND: u8 = 0x10;
const T2_KIND: u8 = 0x20;

fn position(calls: &[StoreCall], wanted: impl Fn(&StoreCall) -> bool) -> usize {
    calls.iter().position(wanted).expect("the call was made")
}

#[test]
fn a_first_run_writes_the_key_file_of_the_tier_the_selection_gives() {
    let t1 = support::create(Tier::OsKeychain);
    let t2 = support::create(Tier::PasswordOnly);

    let (t1_file, t1_locator) = t1.files().read_for_unlock().unwrap();
    let (t2_file, t2_locator) = t2.files().read_for_unlock().unwrap();

    assert_eq!(t1_file.factor_kind(), T1_KIND);
    assert_eq!(t1_locator.unwrap().payload(), created_name(&t1.store));
    assert_eq!(t2_file.factor_kind(), T2_KIND);
    assert!(t2_locator.is_none());
    assert_eq!(t1.opened.protection.level(), ProtectionLevel::SystemLogin);
    assert_eq!(t2.opened.protection.level(), ProtectionLevel::PasswordOnly);
    assert!(sibling(&t1.path, T1_LOCATOR).exists());
    assert!(!sibling(&t2.path, T1_LOCATOR).exists());
    assert_eq!(
        t2.store.count(|call| !matches!(call, StoreCall::Available)),
        0
    );
}

#[test]
fn the_t1_steps_run_in_the_order_selection_name_record_item_read_back_key_file() {
    let profile = support::create(Tier::OsKeychain);
    let calls = profile.store.calls();
    let name = created_name(&profile.store);

    let available = position(&calls, |call| matches!(call, StoreCall::Available));
    let prepare = position(&calls, |call| matches!(call, StoreCall::Prepare));
    let create = position(&calls, |call| matches!(call, StoreCall::Create(_)));
    let read_back = position(&calls, |call| matches!(call, StoreCall::RawOutput(_)));

    assert!(
        available < prepare && prepare < create && create < read_back,
        "{calls:?}"
    );
    assert_eq!(calls[create], StoreCall::Create(name.clone()));
    assert_eq!(calls[read_back], StoreCall::RawOutput(name.clone()));
    assert_eq!(profile.store.count(support::is_available), 1);
    assert_eq!(
        listed(&profile.path),
        None,
        "the key file consumed its entry"
    );
    assert_eq!(profile.store.item_names(), vec![name]);
}

fn crash_a_creation(store: &CountingKeyStore, path: &std::path::Path) {
    let crashed = catch_unwind(AssertUnwindSafe(|| {
        create_over(path, store, &PlatformFiles)
    }));
    assert!(crashed.is_err(), "the scripted crash did not happen");
}

fn clean_up_at(store: &CountingKeyStore, path: &std::path::Path) {
    let ports = TestPorts::with_store(Box::new(store.clone()));
    let mut lock = ProfileLock::acquire(path).unwrap();
    clean_up_under_lock(&key_files(path, &ports), &mut lock, &ports.ports());
}

#[test]
fn a_crash_after_the_record_before_the_item_leaves_a_listed_name_and_no_item() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let mut script = Script::present();
    script.crash = Some(Crash::BeforeTheItem);
    let store = CountingKeyStore::new(script);

    crash_a_creation(&store, &path);
    let name = created_name(&store);

    assert_eq!(
        listed(&path),
        Some(vec![name.clone()]),
        "recorded before the store was asked"
    );
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    let mut pending = Script::present();
    pending.removals = vec![Ok(Removal::AbsentPending)];
    store.set_script(pending);
    clean_up_at(&store, &path);
    assert_eq!(
        listed(&path),
        Some(vec![name]),
        "AbsentPending keeps the entry"
    );
    let mut finished = Script::present();
    finished.removals = vec![Ok(Removal::AbsentFinal)];
    store.set_script(finished);
    clean_up_at(&store, &path);
    assert_eq!(listed(&path), None, "AbsentFinal retires it");
}

#[test]
fn a_crash_after_the_item_leaves_an_item_that_the_next_clean_up_deletes() {
    for crash in [Crash::BeforeTheReply, Crash::AtTheReadBack] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let mut script = Script::present();
        script.crash = Some(crash);
        let store = CountingKeyStore::new(script);

        crash_a_creation(&store, &path);
        let name = created_name(&store);
        assert_eq!(store.item_names(), vec![name.clone()], "{crash:?}");
        assert!(!sibling(&path, KEY_FILE).exists(), "{crash:?}");
        store.set_script(Script::present());
        clean_up_at(&store, &path);

        assert_eq!(store.item_names(), Vec::<Vec<u8>>::new(), "{crash:?}");
        assert_eq!(listed(&path), None, "{crash:?}");
        assert!(
            store.calls().contains(&StoreCall::Remove(name)),
            "{crash:?}"
        );
    }
}

/// The real file system whose one chosen write fails.
struct OneWriteFails {
    locator: bool,
    key_file: bool,
    retire: bool,
    failed: AtomicBool,
}

impl OneWriteFails {
    fn new(locator: bool, key_file: bool, retire: bool) -> Forwarding<Self> {
        Forwarding(Self {
            locator,
            key_file,
            retire,
            failed: AtomicBool::new(false),
        })
    }
}

impl FileOverrides for OneWriteFails {
    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if self.locator && target.role() == TargetRole::Sibling(SiblingFile::Locator(T1_KIND)) {
            self.failed.store(true, Ordering::SeqCst);
            return Err(io::Error::other("disk full"));
        }
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if self.key_file && target.role() == TargetRole::Sibling(SiblingFile::KeyFile) {
            self.failed.store(true, Ordering::SeqCst);
            return Err(io::Error::other("disk full"));
        }
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        if self.retire {
            self.failed.store(true, Ordering::SeqCst);
            return Err(io::Error::other("disk full"));
        }
        PlatformFiles.retire_attempts(target, names)
    }
}

#[test]
fn a_failed_locator_or_key_file_write_keeps_the_entry_and_removes_no_item() {
    for files in [
        OneWriteFails::new(true, false, false),
        OneWriteFails::new(false, true, false),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let store = Tier::OsKeychain.store();

        let failed = create_over(&path, &store, &files);
        let name = created_name(&store);

        assert!(files.0.failed.load(Ordering::SeqCst));
        assert!(matches!(
            failed,
            Err(KeyProtectionError::Store(StoreError::Io(_)))
        ));
        assert_eq!(
            store.count(is_remove),
            0,
            "the crate removes nothing itself"
        );
        assert_eq!(listed(&path), Some(vec![name.clone()]));
        assert!(!sibling(&path, KEY_FILE).exists());
        assert!(!path.exists());
        clean_up_at(&store, &path);
        assert_eq!(
            store.item_names(),
            Vec::<Vec<u8>>::new(),
            "the next clean-up deletes it"
        );
        assert_eq!(listed(&path), None);
    }
}

#[test]
fn a_wrap_whose_name_is_still_listed_is_dropped_without_a_call_at_the_next_unlock() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = Tier::OsKeychain.store();
    let files = OneWriteFails::new(false, false, true);

    drop(create_over(&path, &store, &files).unwrap());
    let name = created_name(&store);
    assert_eq!(
        listed(&path),
        Some(vec![name.clone()]),
        "the retire write failed"
    );

    support::open_and_clean_up(
        &path,
        &store,
        pigeon_key_protection::held_lock::HeldLock::take(&path).unwrap(),
    )
    .unwrap();

    assert_eq!(
        store.count(is_remove),
        0,
        "a live name is dropped, never removed"
    );
    assert_eq!(listed(&path), None);
    assert_eq!(store.item_names(), vec![name]);
}

#[test]
fn a_failed_rollback_removal_is_finished_by_the_next_clean_up() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let mut script = Script::present();
    script.read_back = Some(FactorSourceError::Temporary(TemporaryReason::AdapterFault));
    script.removals = vec![Err(support::LOCKED)];
    let store = CountingKeyStore::new(script);

    assert!(create_over(&path, &store, &PlatformFiles).is_err());
    let name = created_name(&store);
    assert_eq!(store.item_names(), vec![name], "the undo failed");
    store.set_script(Script::present());
    clean_up_at(&store, &path);

    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert_eq!(listed(&path), None);
}

#[test]
fn a_store_that_is_absent_gives_t2_and_is_asked_once() {
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");

    let opened = create_over(&path, &store, &PlatformFiles).unwrap();

    assert_eq!(opened.protection.level(), ProtectionLevel::PasswordOnly);
    assert_eq!(store.calls(), vec![StoreCall::Available]);
}

#[test]
fn a_t1_creation_that_cannot_write_its_key_file_is_not_hidden_by_the_password_only_choice() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = Tier::OsKeychain.store();
    let ports = TestPorts::with_store(Box::new(store.clone())).with_first_run_choice(
        pigeon_key_protection::tier::FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    );
    let files = OneWriteFails::new(false, true, false);
    let mut lock = pigeon_key_protection::held_lock::HeldLock::take(&path).unwrap();
    let seed = support::seed();
    let records = |_: &pigeon_store::database::Database,
                   _: &pigeon_key_protection::handle::RootKeyHandle| Ok(());

    let failed = pigeon_key_protection::open::unlock_or_create(
        &pigeon_store::key_files::KeyFiles::with_kdf_cost(
            &path,
            &files as &dyn FileSystem,
            ports.ports().kdf_cost,
        )
        .unwrap(),
        &mut lock,
        &path,
        support::PASSWORD,
        pigeon_key_protection::open::OpenIntent::CreateNew,
        Some(&pigeon_key_protection::open::Creation {
            seed: &seed,
            records: &records,
        }),
        &ports.ports(),
    );

    assert!(failed.is_err(), "no fallback once the T1 key file began");
    assert!(!sibling(&path, KEY_FILE).exists());
}

#[test]
fn a_clean_up_that_keeps_an_entry_warns_with_its_counts_and_a_clean_one_is_silent() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let mut script = Script::present();
    script.crash = Some(Crash::BeforeTheItem);
    let store = CountingKeyStore::new(script);
    crash_a_creation(&store, &path);
    let mut pending = Script::present();
    pending.removals = vec![Ok(Removal::AbsentPending)];
    store.set_script(pending);

    let ((), kept) = support::log::capture(|| clean_up_at(&store, &path));
    let mut finished = Script::present();
    finished.removals = vec![Ok(Removal::AbsentFinal)];
    store.set_script(finished);
    let ((), retired) = support::log::capture(|| clean_up_at(&store, &path));

    let says_kept = |event: &&support::log::Logged| event.text.contains("kept entries");
    let warned: Vec<_> = kept.iter().filter(says_kept).collect();
    assert_eq!(warned.len(), 1, "{kept:?}");
    assert_eq!(warned[0].level, tracing::Level::WARN);
    assert!(warned[0].text.contains("kept=1"), "{}", warned[0].text);
    assert!(warned[0].text.contains("retired=0"), "{}", warned[0].text);
    assert_eq!(retired.iter().filter(says_kept).count(), 0, "{retired:?}");
    assert_eq!(listed(&path), None);
}

/// The two refusals a first run meets after the selection chose T1, before
/// anything but the record of the attempt was written: the list that cannot be
/// read, and a store that cannot make a name now.
#[derive(Debug, Clone, Copy)]
enum AfterTheSelection {
    DamagedList,
    StoreCannotPrepare,
}

impl AfterTheSelection {
    const ALL: [Self; 2] = [Self::DamagedList, Self::StoreCannotPrepare];

    fn store(self, path: &std::path::Path) -> CountingKeyStore {
        match self {
            Self::DamagedList => {
                std::fs::write(sibling(path, support::ATTEMPT_LIST), b"not a list").unwrap();
                Tier::OsKeychain.store()
            }
            Self::StoreCannotPrepare => {
                let mut script = Script::present();
                script.prepare = Some(support::LOCKED);
                CountingKeyStore::new(script)
            }
        }
    }

    fn is_the_refusal(self, error: &KeyProtectionError) -> bool {
        match self {
            Self::DamagedList => matches!(error, KeyProtectionError::KeyStoreSetUp(_)),
            Self::StoreCannotPrepare => matches!(error, KeyProtectionError::Protection(_)),
        }
    }
}

#[test]
fn a_refusal_after_the_selection_makes_a_t2_profile_only_under_the_password_only_choice() {
    for cause in AfterTheSelection::ALL {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let store = cause.store(&path);
        let following = TestPorts::with_store(Box::new(store.clone()));
        let choosing = TestPorts::with_store(Box::new(store.clone())).with_first_run_choice(
            pigeon_key_protection::tier::FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
        );
        let mut lock = pigeon_key_protection::held_lock::HeldLock::take(&path).unwrap();

        let followed = support::create_at(
            &path,
            &mut lock,
            &following,
            &support::seed(),
            support::PASSWORD,
        );

        let error = followed.err().expect("the refusal is not hidden");
        assert!(cause.is_the_refusal(&error), "{cause:?}: {error:?}");
        assert!(!sibling(&path, KEY_FILE).exists(), "{cause:?}");
        let chosen = support::create_at(
            &path,
            &mut lock,
            &choosing,
            &support::seed(),
            support::PASSWORD,
        );
        assert!(chosen.is_ok(), "{cause:?}: {:?}", chosen.err());
        let (key_file, locator) = key_files(&path, &choosing).read_for_unlock().unwrap();
        assert_eq!(key_file.factor_kind(), T2_KIND, "{cause:?}");
        assert!(locator.is_none(), "{cause:?}");
        assert_eq!(store.item_names(), Vec::<Vec<u8>>::new(), "{cause:?}");
    }
}
