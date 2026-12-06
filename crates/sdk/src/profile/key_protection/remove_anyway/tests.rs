// SPDX-License-Identifier: AGPL-3.0-only
//! The entry of the confirmed remove-anyway on real files under a real profile
//! lock (spec section 3.15.7, "Remove anyway").
//!
//! The key store is the counting double of the unit tests: it stands in for the
//! credential store, not for cryptography, logs every name it is asked to remove
//! and answers a scripted outcome. The names of the attempts are real T1
//! locators of this boot or of another boot, read against the boot id of the
//! kernel the tests run on, so the boot predicate of the platform is the
//! product's. The list is written by hand in its version 1 layout, because the
//! steps of the store that write a name are banned in this crate.

use std::{cell::Cell, fs, io, path::PathBuf};

use pigeon_platform::{
    key_files::{AttemptList, AttemptOrigin},
    keystore::{
        FactorSourceError, KeyLocator, NameBoot, Removal, TemporaryReason, boot_of_t1_name,
    },
    profile_lock::ProfileLock,
};
use pigeon_store::{error::KeyFileError, error::StoreError, key_files::PlatformFiles};

use super::{ForgetError, ForgetOutcome, ForgetReport, forget_through};
use crate::error::StoreCause;
use crate::profile::{
    ProfileError,
    test_environment::{CountingKeyStore, Script, StoreCall},
};

/// Where the kernel names the boot this process runs in.
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// The attempt list of a profile, beside its database.
const ATTEMPT_LIST: &str = ".t1-attempts";

/// The origin byte of an attempt (`0x01`) and of a superseded name (`0x02`).
const ATTEMPT: u8 = 0x01;
const SUPERSEDED: u8 = 0x02;

const PENDING: Result<Removal, FactorSourceError> = Ok(Removal::AbsentPending);
const STALLED: Result<Removal, FactorSourceError> = Err(FactorSourceError::Temporary(
    TemporaryReason::ServiceUnavailable,
));

/// Whether a test of the boot split stops here, with a note. Only the T1
/// adapter of Linux tells the boot of a name (the boot id of the kernel, read
/// from `/proc`); the adapter of every other target answers
/// [`NameBoot::Unknown`] for every name, so no name there is "of another
/// boot" and the fixtures below cannot be made.
fn no_boot_split_here() -> bool {
    if std::env::consts::OS == "linux" {
        return false;
    }
    eprintln!(
        "note: only the Linux key store adapter tells the boot of a name; run this test through ./dev"
    );
    true
}

/// The boot tag of this boot: the 32 lowercase hex digits of the kernel boot id.
fn this_boot_tag() -> String {
    let boot_id = fs::read_to_string(BOOT_ID_PATH).expect("a Linux kernel names its boot");
    boot_id.trim_end_matches('\n').replace('-', "")
}

/// The canonical T1 locator of a name prepared in the boot `boot_tag`, told
/// apart by `serial` (spec section 3.15.7: the prefix, the boot tag, the store
/// tag made of a boot tag and a stamp, then the stamp of the name).
fn canonical_name(boot_tag: &str, serial: u8) -> KeyLocator {
    let store_tag = format!("{boot_tag}{:040x}", 0_u8);
    KeyLocator::new(format!("pigeon-swarm-t1:{boot_tag}{store_tag}{serial:040x}").into_bytes())
}

/// The name of an attempt of another boot: this boot tag with its first digit
/// changed. Checked against the platform predicate.
fn of_another_boot(serial: u8) -> KeyLocator {
    let this = this_boot_tag();
    let first = if this.starts_with('0') { '1' } else { '0' };
    let name = canonical_name(&format!("{first}{}", &this[1..]), serial);
    assert_eq!(boot_of_t1_name(&name), NameBoot::AnotherBoot, "fixture");
    name
}

/// The name of an attempt of this boot. Checked against the platform predicate.
fn of_this_boot(serial: u8) -> KeyLocator {
    let name = canonical_name(&this_boot_tag(), serial);
    assert_eq!(boot_of_t1_name(&name), NameBoot::ThisBoot, "fixture");
    name
}

/// A profile directory with the path of a database that was never made.
struct ProfilePath {
    _directory: tempfile::TempDir,
    database: PathBuf,
}

impl ProfilePath {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        Self {
            _directory: directory,
            database,
        }
    }

    fn list_path(&self) -> PathBuf {
        let mut path = self.database.as_os_str().to_owned();
        path.push(ATTEMPT_LIST);
        PathBuf::from(path)
    }

    /// Writes the attempt list of `entries`, `(origin byte, name)` in order, in
    /// its version 1 layout.
    fn plant(&self, entries: &[(u8, &KeyLocator)]) {
        let mut bytes = vec![1, u8::try_from(entries.len()).unwrap()];
        for (origin, name) in entries {
            bytes.push(*origin);
            bytes.extend_from_slice(&u16::try_from(name.bytes().len()).unwrap().to_be_bytes());
            bytes.extend_from_slice(name.bytes());
        }
        self.write_list(&bytes);
    }

    /// Replaces the list file by `bytes`, through the one reviewed test writer of
    /// the crate: the steps of the store that write an entry name their own flow
    /// and a boot, never a name a test chooses.
    fn write_list(&self, bytes: &[u8]) {
        crate::test_files::write(self.list_path(), bytes).unwrap();
    }

    /// The bytes of the list on disk, `None` with no file.
    fn list_bytes(&self) -> Option<Vec<u8>> {
        fs::read(self.list_path()).ok()
    }

    /// The `(origin, name)` entries on disk, in order.
    fn entries(&self) -> Vec<(AttemptOrigin, Vec<u8>)> {
        let Some(bytes) = self.list_bytes() else {
            return Vec::new();
        };
        AttemptList::decode(&bytes)
            .unwrap()
            .entries()
            .iter()
            .map(|entry| (entry.origin(), entry.name().bytes().to_vec()))
            .collect()
    }

    /// The call under test, with the real file system and `store`.
    fn forget(
        &self,
        store: &CountingKeyStore,
        confirm: impl FnOnce(usize) -> io::Result<bool>,
    ) -> Result<ForgetOutcome, ForgetError<io::Error>> {
        forget_through(&self.database, &PlatformFiles, store, confirm)
    }
}

/// A store whose `remove` answers `answers` in order.
fn store_answering(answers: &[Result<Removal, FactorSourceError>]) -> CountingKeyStore {
    let mut script = Script::present();
    script.removals = answers.to_vec();
    CountingKeyStore::new(script)
}

/// The report of a call that did nothing, for the struct update of each test.
fn nothing() -> ForgetReport {
    ForgetReport::default()
}

/// S1. One attempt of another boot goes on `AbsentPending`; one of this boot and
/// one superseded name stay. The report counts each once and the list on disk
/// keeps the two that stayed, in order, with their origins.
#[test]
fn a_confirmed_remove_anyway_reports_dropped_and_kept_entries() {
    if no_boot_split_here() {
        return;
    }
    let path = ProfilePath::new();
    let (candidate, this_boot, superseded) =
        (of_another_boot(1), of_this_boot(2), of_another_boot(3));
    path.plant(&[
        (ATTEMPT, &candidate),
        (ATTEMPT, &this_boot),
        (SUPERSEDED, &superseded),
    ]);
    let store = store_answering(&[PENDING, STALLED, STALLED]);

    let outcome = path.forget(&store, |_| Ok(true)).unwrap();

    assert_eq!(
        outcome,
        ForgetOutcome::Forgot(ForgetReport {
            dropped: 1,
            kept_this_boot: 1,
            kept_superseded: 1,
            ..nothing()
        })
    );
    assert_eq!(
        store.calls(),
        [
            StoreCall::Remove(candidate.bytes().to_vec()),
            StoreCall::Remove(this_boot.bytes().to_vec()),
            StoreCall::Remove(superseded.bytes().to_vec()),
        ]
    );
    assert_eq!(
        path.entries(),
        [
            (AttemptOrigin::Attempt, this_boot.bytes().to_vec()),
            (
                AttemptOrigin::SupersededLiveName,
                superseded.bytes().to_vec()
            ),
        ]
    );
}

/// S2. A declined confirmation, and one that failed, ask the store nothing and
/// leave the list byte for byte; the lock is free again after each.
#[test]
fn a_declined_confirmation_drops_nothing() {
    if no_boot_split_here() {
        return;
    }
    let path = ProfilePath::new();
    path.plant(&[
        (ATTEMPT, &of_another_boot(1)),
        (ATTEMPT, &of_another_boot(2)),
    ]);
    let before = path.list_bytes();
    let store = store_answering(&[PENDING, PENDING]);

    let declined = path.forget(&store, |count| {
        assert_eq!(count, 2, "the question is told the count of the preview");
        Ok(false)
    });
    assert_eq!(declined.unwrap(), ForgetOutcome::Declined);
    drop(ProfileLock::acquire(&path.database).expect("no lock is held after a declined call"));

    let failed = path.forget(&store, |_| {
        Err(io::Error::other("the answer was unreadable"))
    });
    assert!(matches!(failed, Err(ForgetError::Confirm(_))), "{failed:?}");
    drop(ProfileLock::acquire(&path.database).expect("no lock is held after a failed answer"));

    assert!(store.calls().is_empty(), "the store is asked nothing");
    assert_eq!(path.list_bytes(), before);
}

/// S3. The list changes while the question waits: the call judges it again under
/// the lock, so the report holds the counts of the second judgement and the
/// preview count only reached `confirm`.
#[test]
fn the_real_counts_are_judged_under_the_lock_not_from_the_shown_count() {
    if no_boot_split_here() {
        return;
    }
    let path = ProfilePath::new();
    let (first, second) = (of_another_boot(1), of_another_boot(2));
    path.plant(&[(ATTEMPT, &first), (ATTEMPT, &second)]);
    let store = store_answering(&[PENDING, STALLED]);
    let shown = Cell::new(0);

    let outcome = path
        .forget(&store, |count| {
            shown.set(count);
            // Another process turns the second name into a superseded one.
            path.plant(&[(ATTEMPT, &first), (SUPERSEDED, &second)]);
            Ok(true)
        })
        .unwrap();

    assert_eq!(shown.get(), 2);
    assert_eq!(
        outcome,
        ForgetOutcome::Forgot(ForgetReport {
            dropped: 1,
            kept_superseded: 1,
            ..nothing()
        })
    );
    assert_eq!(
        path.entries(),
        [(AttemptOrigin::SupersededLiveName, second.bytes().to_vec())]
    );
}

/// S4. While the question waits, another handle can take the lock of the path.
#[test]
fn the_lock_is_not_held_while_the_question_waits() {
    if no_boot_split_here() {
        return;
    }
    let path = ProfilePath::new();
    path.plant(&[(ATTEMPT, &of_another_boot(1))]);
    let store = store_answering(&[]);
    let lock_was_free = Cell::new(false);

    let outcome = path
        .forget(&store, |_| {
            lock_was_free.set(ProfileLock::acquire(&path.database).is_ok());
            Ok(false)
        })
        .unwrap();

    assert!(lock_was_free.get());
    assert_eq!(outcome, ForgetOutcome::Declined);
}

/// S5. No list, and lists with only names no call may forget (of this boot, or
/// superseded): `confirm` is not called, the store is not asked and the files
/// stay as they were.
#[test]
fn nothing_to_forget_asks_nothing_and_changes_nothing() {
    if no_boot_split_here() {
        return;
    }
    let asked = Cell::new(false);
    let ask = |_: usize| {
        asked.set(true);
        Ok(true)
    };
    let store = store_answering(&[]);

    let no_list = ProfilePath::new();
    assert_eq!(
        no_list.forget(&store, ask).unwrap(),
        ForgetOutcome::NothingToForget
    );
    assert_eq!(no_list.list_bytes(), None);

    let only_kept = ProfilePath::new();
    only_kept.plant(&[
        (ATTEMPT, &of_this_boot(1)),
        (SUPERSEDED, &of_another_boot(2)),
    ]);
    let before = only_kept.list_bytes();
    assert_eq!(
        only_kept.forget(&store, ask).unwrap(),
        ForgetOutcome::NothingToForget
    );

    assert!(!asked.get(), "nobody is asked about nothing");
    assert!(store.calls().is_empty(), "the store is asked nothing");
    assert_eq!(only_kept.list_bytes(), before);
}

/// A lock that another handle holds is a lock error, before anyone is asked.
#[test]
fn a_lock_held_by_another_handle_is_refused_before_the_question() {
    if no_boot_split_here() {
        return;
    }
    let path = ProfilePath::new();
    path.plant(&[(ATTEMPT, &of_another_boot(1))]);
    let before = path.list_bytes();
    let store = store_answering(&[]);
    let _held = ProfileLock::acquire(&path.database).unwrap();

    let outcome = path.forget(&store, |_| panic!("no question while the lock is held"));

    assert!(
        matches!(outcome, Err(ForgetError::Lock(ProfileError::AlreadyOpen))),
        "{outcome:?}"
    );
    assert!(store.calls().is_empty(), "the store is asked nothing");
    assert_eq!(path.list_bytes(), before);
}

/// A list that does not decode is an attempts error, before anyone is asked, and
/// stays byte for byte.
#[test]
fn a_malformed_list_is_refused_before_the_question_and_stays_as_it_is() {
    let path = ProfilePath::new();
    path.write_list(&[9, 9, 9]);
    let store = store_answering(&[]);

    let outcome = path.forget(&store, |_| {
        panic!("no question about a list that is unusable")
    });

    assert!(
        matches!(
            outcome,
            Err(ForgetError::Attempts(ProfileError::Store(StoreCause(
                StoreError::KeyFile(KeyFileError::AttemptListMalformed)
            ))))
        ),
        "{outcome:?}"
    );
    assert!(store.calls().is_empty(), "the store is asked nothing");
    assert_eq!(path.list_bytes(), Some(vec![9, 9, 9]));
}

/// The `kept` of a report is the sum of its six kept counts: each count is told
/// apart by its own power of two.
#[test]
fn kept_is_the_sum_of_the_six_kept_counts() {
    let report = ForgetReport {
        retired: 64,
        dropped: 128,
        kept_answering: 1,
        kept_adapter_fault: 2,
        kept_this_boot: 4,
        kept_unknown_boot: 8,
        kept_superseded: 16,
        kept_named_by_the_locator: 32,
    };

    assert_eq!(report.kept(), 63);
}
