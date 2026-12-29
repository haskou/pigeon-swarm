// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection of a linked device at its activation: the draft
//! holds a T2 wrap and makes no item; the activation re-wraps the draft root key
//! onto T1 when the store answers, and cleans up the attempt list after each
//! clearing, never before it.
//!
//! Real Argon2id, real wraps and a real `SQLCipher` database; the T1 store is
//! the counting store of `profile::test_environment`, installed on the thread
//! while the draft is made, so the environment of the draft holds it.

use crate::profile::environment::ProfileEnvironment;
use crate::profile::environment::kdf_cost_of_this_build;
use std::{
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use pigeon_key_protection::test_support::chip::{ChipScript, SoftwareChip};
use pigeon_platform::{
    key_files::{KeyFileTarget, SiblingFile, StagingPromotion, TargetRole},
    keystore::{FactorSourceError, KeyLocator, KeyLossReason, Removal, TemporaryReason},
};
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};

use super::{
    Drafted,
    activation::{
        DEVICE, database_path, device, key_file_path, listed, names, real_stat,
        still_holds_everything,
    },
    drafted, drafted_choosing,
    moved_database::files_of,
    seed,
};
use crate::{
    new_device_draft::{
        ActivationError,
        activate::{LinkedFacts, Ports},
    },
    profile::{
        FirstRunChoice, KeyStoreClass, Profile, ProtectionLevel,
        test_environment::{
            CountingKeyStore, Script, StoreCall, with_key_store, with_security_chip,
        },
    },
    test_file_system::{FileOverrides, Forwarding},
};

use crate::profile::test_environment::a_locked_store;
/// The password the drafter of `super::drafter` sets.
use crate::test_support::seed::NEW_DEVICE_PASSWORD as PASSWORD;

/// The kind byte of tier T1, `os-keychain` (ADR 0008 section 2.8).
const T1_KIND: u8 = 0x10;

/// The seed of the tests, as the profile entries take it.
const SEED_TEXT: &[u8] = super::SEED_TEXT;

fn is_remove(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Remove(_))
}

fn is_prepare(call: &StoreCall) -> bool {
    matches!(call, StoreCall::Prepare)
}

/// `<db>.t1-attempts`.
fn attempt_list_path(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".t1-attempts");
    name.into()
}

/// A draft made while `store` is the T1 store of the thread, in an environment
/// that follows the selection.
pub(super) fn drafted_on(store: &CountingKeyStore) -> Drafted {
    with_key_store(store, drafted)
}

/// A draft made while `store` is the T1 store of the thread, in an environment
/// that carries `choice`.
fn drafted_choosing_on(store: &CountingKeyStore, choice: FirstRunChoice) -> Drafted {
    with_key_store(store, || drafted_choosing(choice))
}

/// Activates `drafted` as the linking listed it, over `files`; the first-run
/// choice is the one of the environment `drafted` was made in.
pub(super) fn activate_on(
    store: &CountingKeyStore,
    drafted: &Drafted,
    database: &Path,
    files: &dyn FileSystem,
) -> Result<Profile, ActivationError> {
    let seed = seed();
    let facts: LinkedFacts<'_> = listed(drafted, &seed, device(DEVICE));
    let ports = Ports {
        files,
        stat: &real_stat,
    };
    with_key_store(store, || {
        drafted.drafter.activate_in(&facts, database, &ports)
    })
}

/// The names of the items `store` was asked to create, in order.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`StoreCall` is a test double enum, not a state: only `Create` is read"
)]
fn created_names(store: &CountingKeyStore) -> Vec<Vec<u8>> {
    store
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            StoreCall::Create(name) => Some(name),
            _ => None,
        })
        .collect()
}

/// Leaves at `database` one attempt entry that `store` keeps answering
/// `AbsentPending` for: a T1 creation through the profile entry whose `create`
/// failed, which writes nothing but the entry. Returns its name.
fn leave_a_pending_entry(store: &CountingKeyStore, database: &Path) -> Vec<u8> {
    let mut failing = Script::present();
    failing.create = Some(FactorSourceError::Temporary(TemporaryReason::StoreLocked));
    store.set_script(failing);
    let refused = {
        with_key_store(store, || {
            Profile::open_or_create(database, PASSWORD.as_bytes(), SEED_TEXT)
        })
    };
    assert!(refused.is_err());
    let mut pending = Script::present();
    pending.removals = vec![Ok(Removal::AbsentPending); 64];
    store.set_script(pending);
    created_names(store).pop().unwrap()
}

/// Where the activation of [`Scripted`] stops.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// The promotion of the staging database fails before it renames.
    PromotionFails,
    /// The process ends at the promotion (a panic, caught by the test), after
    /// the key file was written; the retire of the entry failed before, so its
    /// name is still listed and live.
    CrashAtThePromotionWithTheNameListed,
}

/// The file system of the platform that stops an activation at its promotion.
struct Scripted(Stop);

impl FileOverrides for Scripted {
    fn promote_staging(&self, _promotion: StagingPromotion<'_>) -> io::Result<()> {
        assert!(
            self.0 != Stop::CrashAtThePromotionWithTheNameListed,
            "the process ends before the staging database is promoted"
        );
        Err(io::Error::other("disk full"))
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        if self.0 == Stop::CrashAtThePromotionWithTheNameListed {
            return Err(io::Error::other("disk full"));
        }
        PlatformFiles.retire_attempts(target, names)
    }
}

/// The kind byte and the T1 locator payload of the key file at `database`.
fn key_file_on_disk(database: &Path) -> (u8, Option<Vec<u8>>) {
    let (key_file, locator) =
        KeyFiles::with_kdf_cost(database, &PlatformFiles, kdf_cost_of_this_build())
            .unwrap()
            .read_for_unlock()
            .unwrap();
    (
        key_file.factor_kind(),
        locator.map(|locator| locator.payload().to_vec()),
    )
}

/// The draft root key moves onto a new key of the chip at the activation, and the
/// draft itself asks the chip nothing.
#[test]
fn a_linked_profile_on_a_device_with_a_security_chip_is_at_the_hardware_level() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let chip = SoftwareChip::new(ChipScript::present());
    let store = CountingKeyStore::new(Script::present());
    with_security_chip(&chip, || {
        let drafted = drafted_on(&store);
        let draft_key = drafted.draft.device_key();
        assert_eq!(chip.calls(), []);

        let linked = activate_on(&store, &drafted, &database, &PlatformFiles).unwrap();
        assert_eq!(linked.protection().level(), ProtectionLevel::Hardware);
        drop(linked);
        assert_eq!(key_file_on_disk(&database).0, 0x05);

        let environment = ProfileEnvironment::for_open();
        let reopened =
            Profile::open_existing_in(&database, PASSWORD.as_bytes(), &environment).unwrap();
        assert_eq!(
            reopened.signer().public_key().unwrap(),
            draft_key.to_crypto()
        );
    });
    assert_eq!(store.calls(), Vec::new(), "no item and no attempt");
}

#[test]
fn a_linked_profile_on_an_answering_store_is_t1_with_the_draft_root_key() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let drafted = drafted_on(&store);
    let draft_key = drafted.draft.device_key();

    let linked = activate_on(&store, &drafted, &database, &PlatformFiles).unwrap();
    assert_eq!(linked.protection().level(), ProtectionLevel::SystemLogin);
    drop(linked);
    let reopened = {
        with_key_store(&store, || {
            Profile::open_existing_in(
                &database,
                PASSWORD.as_bytes(),
                &ProfileEnvironment::for_open(),
            )
        })
    }
    .unwrap();

    let names_created = created_names(&store);
    assert_eq!(names_created.len(), 1);
    assert_eq!(
        key_file_on_disk(&database),
        (T1_KIND, Some(names_created[0].clone())),
        "the key file is the T1 wrap, not the T2 wrap of the draft"
    );
    // The database key of the draft opens under the re-wrapped root key, and the
    // device key of the draft is the one of the profile.
    assert_eq!(
        reopened.signer().public_key().unwrap(),
        draft_key.to_crypto()
    );
    assert_eq!(store.item_names(), names_created);
    assert!(!attempt_list_path(&database).exists());
}

#[test]
fn a_draft_holds_no_item() {
    let store = CountingKeyStore::new(Script::present());

    let drafted = drafted_on(&store);

    assert!(still_holds_everything(&drafted));
    assert_eq!(
        store.count(is_prepare),
        0,
        "no name is prepared before activation"
    );
    assert_eq!(store.calls(), Vec::<StoreCall>::new());
}

#[test]
fn a_temporary_store_at_activation_keeps_the_draft_when_the_environment_follows_the_selection() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let store = a_locked_store();
    let drafted = drafted_on(&store);

    let refused = activate_on(&store, &drafted, &database, &PlatformFiles);

    let Err(ActivationError::KeyProtection(error)) = refused else {
        panic!("the refusal is a key protection error: {:?}", refused.err());
    };
    assert_eq!(error.key_store_class(), Some(KeyStoreClass::Temporary));
    assert!(
        still_holds_everything(&drafted),
        "a refusal keeps the draft for the retry"
    );
    assert_eq!(names(&directory), Vec::<String>::new());

    store.set_script(Script::present());
    let retried = activate_on(&store, &drafted, &database, &PlatformFiles);

    assert_eq!(
        retried.unwrap().protection().level(),
        ProtectionLevel::SystemLogin
    );
}

#[test]
fn a_temporary_store_at_activation_gives_t2_when_the_environment_carries_the_choice() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let store = a_locked_store();
    let drafted = drafted_choosing_on(&store, FirstRunChoice::PasswordOnlyIfStoreCannotAnswer);

    let chosen = activate_on(&store, &drafted, &database, &PlatformFiles);

    assert_eq!(
        chosen.unwrap().protection().level(),
        ProtectionLevel::PasswordOnly
    );
    assert_eq!(store.count(is_prepare), 0);
}

#[test]
fn a_failed_activation_cleans_after_its_clear() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let drafted = drafted_on(&store);

    let failed = activate_on(
        &store,
        &drafted,
        &database,
        &Forwarding(Scripted(Stop::PromotionFails)),
    );
    let names_created = created_names(&store);

    assert!(matches!(failed, Err(ActivationError::Step(_))));
    assert_eq!(names_created.len(), 1);
    // The clearing removed the key file and listed the name of its locator; the
    // clean-up after it removed the item. A clean-up before the clearing would
    // have found the name live and kept the item.
    assert!(
        store
            .calls()
            .contains(&StoreCall::Remove(names_created[0].clone()))
    );
    assert_eq!(store.item_names(), Vec::<Vec<u8>>::new());
    assert!(!key_file_path(&database).exists());
    assert!(!attempt_list_path(&database).exists());
}

#[test]
fn a_crashed_activation_with_a_live_listed_name_is_cleaned_after_the_clear() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let first = drafted_on(&store);
    let crashed = catch_unwind(AssertUnwindSafe(|| {
        activate_on(
            &store,
            &first,
            &database,
            &Forwarding(Scripted(Stop::CrashAtThePromotionWithTheNameListed)),
        )
    }));
    assert!(crashed.is_err(), "the scripted crash did not happen");
    let left = created_names(&store).remove(0);
    assert_eq!(
        key_file_on_disk(&database).1,
        Some(left.clone()),
        "its name is live"
    );
    let second = drafted_on(&store);

    let linked = activate_on(&store, &second, &database, &PlatformFiles).unwrap();

    let calls = store.calls();
    let removed = calls
        .iter()
        .position(|call| *call == StoreCall::Remove(left.clone()))
        .expect("the item of the crashed activation is removed, not dropped");
    let prepared_again = calls.iter().rposition(is_prepare).unwrap();
    assert!(removed < prepared_again, "it goes before the new record");
    let new_name = created_names(&store).pop().unwrap();
    assert_ne!(new_name, left);
    assert_eq!(store.item_names(), vec![new_name]);
    assert_eq!(linked.protection().level(), ProtectionLevel::SystemLogin);
}

/// A successful activation runs the clean-up after its step-1 clear and once more at its open (2);
/// a failed build adds one run after its error-arm clear to the one after the step-1 clear (P3:
/// after each clear, never before one).
#[test]
fn an_activation_cleans_up_after_each_clear_and_at_its_open() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let pending = leave_a_pending_entry(&store, &database);
    let asks_for_the_pending =
        |store: &CountingKeyStore| store.count(|call| *call == StoreCall::Remove(pending.clone()));
    let first = drafted_on(&store);
    let before = asks_for_the_pending(&store);

    let failed = activate_on(
        &store,
        &first,
        &database,
        &Forwarding(Scripted(Stop::PromotionFails)),
    );
    let after_the_failure = asks_for_the_pending(&store);
    let second = drafted_on(&store);
    let linked = activate_on(&store, &second, &database, &PlatformFiles);
    let after_the_success = asks_for_the_pending(&store);

    assert!(failed.is_err());
    assert!(linked.is_ok());
    assert_eq!(
        after_the_failure - before,
        2,
        "after the step-1 clear and after the error-arm clear"
    );
    assert_eq!(
        after_the_success - after_the_failure,
        2,
        "after the step-1 clear and at the open"
    );
}

/// A refusal of the store before a write, as the tests below script it.
const LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);

/// The profile at the path has a key that the store refuses to this build, while
/// it would delete the item for it (ADR 0008 section 2.3 rule 7 (b)): the
/// activation takes nothing of that profile for a leftover.
#[test]
fn an_activation_over_a_profile_of_another_build_removes_no_item_and_no_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let pending = leave_a_pending_entry(&store, &database);
    drop(
        with_key_store(&store, || {
            Profile::open_or_create(&database, PASSWORD.as_bytes(), SEED_TEXT)
        })
        .unwrap(),
    );
    let (kind, live) = key_file_on_disk(&database);
    assert_eq!(kind, T1_KIND);
    assert_ne!(live, Some(pending), "the list holds one more name");
    assert!(attempt_list_path(&database).exists());
    let mut another_build = Script::present();
    another_build.read_back = Some(FactorSourceError::Temporary(
        TemporaryReason::PermissionDenied,
    ));
    another_build.removals = vec![Ok(Removal::Deleted); 64];
    store.set_script(another_build);
    let drafted = drafted_on(&store);
    let (files, items) = (files_of(directory.path()), store.item_names());
    let removals_before = store.count(is_remove);

    let refused = activate_on(&store, &drafted, &database, &PlatformFiles);

    assert!(
        matches!(refused, Err(ActivationError::AlreadyExists)),
        "{:?}",
        refused.err()
    );
    assert_eq!(store.count(is_remove), removals_before);
    assert_eq!(store.item_names(), items);
    assert_eq!(files_of(directory.path()), files);
}

/// Which clearing of an activation [`ClearFails`] makes fail.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FailedClear {
    /// The clearing of step 1, before anything of this activation is written.
    TheFirst,
    /// The clearing of the error arm, after the promotion failed.
    TheErrorArm,
}

/// The file system of the platform whose removal of the key file fails during
/// one clearing (`clear_incomplete_creation` always removes the key file, so
/// its result is the result of that removal); with [`FailedClear::TheErrorArm`]
/// the promotion fails too, so the error arm runs.
struct ClearFails {
    clear: FailedClear,
    promoted: AtomicBool,
}

impl ClearFails {
    fn new(clear: FailedClear) -> Forwarding<Self> {
        Forwarding(Self {
            clear,
            promoted: AtomicBool::new(false),
        })
    }

    fn fails_now(&self) -> bool {
        match self.clear {
            FailedClear::TheFirst => true,
            FailedClear::TheErrorArm => self.promoted.load(Ordering::SeqCst),
        }
    }
}

impl FileOverrides for ClearFails {
    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile) && self.fails_now() {
            return Err(io::Error::other("the key file cannot be removed"));
        }
        PlatformFiles.remove(target)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        if self.clear == FailedClear::TheErrorArm {
            self.promoted.store(true, Ordering::SeqCst);
            return Err(io::Error::other("disk full"));
        }
        PlatformFiles.promote_staging(promotion)
    }
}

/// The step-1 clearing failed, and P3 still ran once after it, before the activation stopped.
#[test]
fn a_failed_first_clear_is_cleaned_up_after_once() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let pending = leave_a_pending_entry(&store, &database);
    let drafted = drafted_on(&store);
    let before = store.count(|call| *call == StoreCall::Remove(pending.clone()));

    let failed = activate_on(
        &store,
        &drafted,
        &database,
        &ClearFails::new(FailedClear::TheFirst),
    );

    assert!(matches!(failed, Err(ActivationError::Leftover(_))));
    assert_eq!(
        store.count(|call| *call == StoreCall::Remove(pending.clone())) - before,
        1,
        "P3 once, after the failed clearing"
    );
    assert_eq!(
        created_names(&store).len(),
        1,
        "only the creation that left the entry"
    );
}

/// The error-arm clearing failed too, and P3 still ran after it: once after each clearing.
#[test]
fn a_failed_error_arm_clear_is_cleaned_up_after_once() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    let pending = leave_a_pending_entry(&store, &database);
    let drafted = drafted_on(&store);
    let before = store.count(|call| *call == StoreCall::Remove(pending.clone()));

    let failed = activate_on(
        &store,
        &drafted,
        &database,
        &ClearFails::new(FailedClear::TheErrorArm),
    );

    assert!(matches!(failed, Err(ActivationError::Leftover(_))));
    assert_eq!(
        store.count(|call| *call == StoreCall::Remove(pending.clone())) - before,
        2,
        "P3 after the step-1 clearing and after the failed error-arm clearing"
    );
}

/// The kind of the key file at `database`, if one is there.
fn kind_of_a_key_file(database: &Path) -> Option<u8> {
    key_file_path(database)
        .exists()
        .then(|| key_file_on_disk(database).0)
}

/// On a store that answers, a prepare or a re-wrap that the store refuses
/// before a write gives the draft's password-only profile with the explicit
/// choice, and without it a temporary error that leaves at most the attempt
/// entry and keeps the draft.
#[test]
fn a_refused_link_set_up_gives_t2_only_with_the_choice() {
    let mut prepare_refused = Script::present();
    prepare_refused.prepare = Some(LOCKED);
    let mut create_refused = Script::present();
    create_refused.create = Some(LOCKED);
    let rows: [(&str, Script, &[&str]); 2] = [
        ("prepare refused", prepare_refused, &[]),
        (
            "re-wrap refused",
            create_refused,
            &["profile.db.t1-attempts"],
        ),
    ];

    for (row, script, files_left) in rows {
        let directory = tempfile::tempdir().unwrap();
        let database = database_path(&directory);
        let store = CountingKeyStore::new(script);
        let drafted = drafted_on(&store);
        let choosing = drafted_choosing_on(&store, FirstRunChoice::PasswordOnlyIfStoreCannotAnswer);

        let refused = activate_on(&store, &drafted, &database, &PlatformFiles);
        let kept = still_holds_everything(&drafted);
        let files_after_the_refusal = names(&directory);
        let chosen = activate_on(&store, &choosing, &database, &PlatformFiles);

        let Err(ActivationError::KeyProtection(error)) = refused else {
            panic!("{row}: a key protection error: {:?}", refused.err());
        };
        assert_eq!(
            error.key_store_class(),
            Some(KeyStoreClass::Temporary),
            "{row}"
        );
        assert!(kept, "{row}: a refusal keeps the draft for the retry");
        assert_eq!(files_after_the_refusal, files_left.to_vec(), "{row}");
        assert_eq!(
            chosen.unwrap().protection().level(),
            ProtectionLevel::PasswordOnly,
            "{row}"
        );
        assert_eq!(
            kind_of_a_key_file(&database),
            Some(0x20),
            "{row}: the draft's T2 wrap"
        );
    }
}

/// The activation twin of the creation test
/// `a_store_that_answers_key_loss_to_the_name_request_is_not_lowered_by_the_choice`: a store that lost its key when the activation asks for the item name is no
/// store that cannot answer now, so the explicit choice does not give the
/// draft's password-only profile; the activation fails as key loss, before it
/// records or creates anything and before it writes a file. The choice is
/// `PasswordOnlyIfStoreCannotAnswer`: under `FollowSelection` a lowered
/// failure would still be an error.
#[test]
fn a_store_that_answers_key_loss_to_the_name_request_at_activation_is_not_lowered_by_the_choice() {
    for reason in [KeyLossReason::KeyMissing, KeyLossReason::KeyRejected] {
        let directory = tempfile::tempdir().unwrap();
        let database = database_path(&directory);
        let mut script = Script::present();
        script.prepare = Some(FactorSourceError::KeyLost(reason));
        let store = CountingKeyStore::new(script);
        let drafted = drafted_choosing_on(&store, FirstRunChoice::PasswordOnlyIfStoreCannotAnswer);

        let refused = activate_on(&store, &drafted, &database, &PlatformFiles);

        let Err(ActivationError::KeyProtection(error)) = refused else {
            panic!("{reason:?}: a key protection error: {:?}", refused.err());
        };
        assert_eq!(
            error.key_store_class(),
            Some(KeyStoreClass::KeyLost),
            "{reason:?}: key loss, not a temporary refusal"
        );
        assert_eq!(
            kind_of_a_key_file(&database),
            None,
            "{reason:?}: no password-only key file"
        );
        assert!(!database.exists(), "{reason:?}: no profile database");
        assert_eq!(created_names(&store), Vec::<Vec<u8>>::new(), "{reason:?}");
        assert_eq!(names(&directory), Vec::<String>::new(), "{reason:?}");
    }
}

/// A re-wrap that fails after the store wrote (here the read-back of the new
/// item answers key loss) is no refusal: the explicit choice gives no T2
/// profile and the activation fails.
#[test]
fn a_link_re_wrap_that_failed_after_a_write_gives_no_t2_with_the_choice() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let mut failing = Script::present();
    failing.read_back = Some(FactorSourceError::KeyLost(KeyLossReason::KeyMissing));
    let store = CountingKeyStore::new(failing);
    let drafted = drafted_choosing_on(&store, FirstRunChoice::PasswordOnlyIfStoreCannotAnswer);

    let chosen = activate_on(&store, &drafted, &database, &PlatformFiles);

    assert!(chosen.is_err(), "no fallback once the store wrote");
    assert_eq!(kind_of_a_key_file(&database), None, "no T2 key file");
    assert!(!database.exists());
}
