// SPDX-License-Identifier: AGPL-3.0-only
//! A real process killed at each named step of a kind change, and during a
//! replace of the key file (spec section 3.15.7, "Changing the kind": a crash
//! test covers each step; ADR 0008 section 2.10). After the kill the old pair or
//! the new pair opens, never a half. This is order proof, not lost-write proof:
//! a kill stops the process, and the kernel keeps every write it was given.
//!
//! The process is this test binary started again (the re-exec pattern): the
//! child runs [`child_process_of_the_kill_tests`], which runs the store
//! operation through a file system that reports the named step on standard
//! output and then waits on standard input, where nothing ever comes. The parent
//! reads the report, kills the child with `Child::kill` and opens what is left
//! with the real password: Argon2id at the test cost of ADR 0002 section 2.3,
//! AES-256-GCM, and a real `SQLCipher` database that holds a marker.
//!
//! The kind change is the move of a password-only profile onto T1
//! (`change_kind_to_t1`) from the token of a real re-wrap
//! (`rewrap_onto_os_keychain`): the locator `0x10` (step 1), then the key file
//! (step 2, the commit), then the drop of the attempt. The T1 store is the
//! in-memory stand-in of `key_file_attempts`; the child also writes its item into
//! the test directory, because the OS credential store outlives the process that
//! a kill stops. It stands in for the credential store, not for cryptography.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside a #[test] function unwrap like the tests"
)]

use std::env;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Child, ChildStdout, Stdio};

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::database_key::open_database_key;
use pigeon_crypto::local_protection::factor_modes::{FactorAccess, unlock_with_factor};
use pigeon_crypto::local_protection::{RootKey, change_password, unlock_password_only};
use pigeon_crypto::password::Password;
use pigeon_platform::key_files::{
    KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, SiblingFile, StagingPromotion,
    TargetRole,
};
use pigeon_platform::keystore::{KeyLocator, PreparedLocator, T1Value};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::database::Database;
use pigeon_store::key_files::{FileSystem, KeyFile, KeyFiles, PlatformFiles, SupersededName};
use zeroize::Zeroizing;

use crate::key_file_attempts::support::fixtures::{
    Profile, name, prepared, sibling, t1_locator_path, t1_locator_payload,
};
use crate::key_file_attempts::support::real_rewrap::{
    MemoryKeychain, TYPED, password, real_t2_key_file, rewrap_token, with_environment,
};

/// The variable that names the step of [`child_process_of_the_kill_tests`].
/// Unset in every ordinary run of the test binary, where the child test returns
/// at once.
const STEP_VARIABLE: &str = "PIGEON_KEY_FILE_KILL_STEP";

/// The variable that names the database of the child's profile.
const DATABASE_VARIABLE: &str = "PIGEON_KEY_FILE_KILL_DATABASE";

/// The full name of [`child_process_of_the_kill_tests`] for `--exact`.
const CHILD_TEST: &str = "key_file_kill::child_process_of_the_kill_tests";

/// What the child prints before the name of the step it reached. Not at the
/// start of its line: the test harness of the child prints `test <name> ... `
/// with no line end before the test runs.
const REPORTED: &str = "KEY-FILE-KILL-STEP=";

/// The exit code of a child whose parent is gone (its standard input ended):
/// the child stops without taking its step.
const PARENT_GONE: i32 = 3;

/// The attempt the move onto T1 records; its name is the payload of the new
/// locator `0x10`.
const ATTEMPT: u8 = 1;

/// The second password of the replace loop.
const SECOND_PASSWORD: &str = "the second password of the replace loop";

/// The record the real database of every profile here holds.
const MARKER_NAME: &str = "kill test marker";
const MARKER: &[u8] = b"the database of this profile";

/// How many replace reports the parent reads before each kill of
/// [`a_kill_during_a_replace_never_leaves_a_half_written_key_file`]: different
/// counts put the kill into different rounds of the loop.
const REPLACES_BEFORE_THE_KILL: [usize; 3] = [1, 4, 16];

/// The kind of a password-only key file.
const PASSWORD_ONLY: u8 = 0x20;
/// The kind of an `os-keychain` key file.
const OS_KEYCHAIN: u8 = 0x10;

const KEY_FILE: TargetRole = TargetRole::Sibling(SiblingFile::KeyFile);
const T1_LOCATOR: TargetRole = TargetRole::Sibling(SiblingFile::Locator(OS_KEYCHAIN));

/// A named step at which the child reports and waits for its kill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KillStep {
    /// The move onto T1, before the barrier of its new locator: nothing of the
    /// move is on the disk.
    BeforeTheLocatorBarrier,
    /// The move onto T1, after the barrier of the new locator returned and
    /// before the key file is written.
    BetweenTheLocatorAndTheWrap,
    /// The move onto T1, after the barrier of the new key file returned (the
    /// commit) and before the attempt is dropped.
    AfterTheWrapBarrier,
    /// A loop of password re-wraps that replaces the key file again and again:
    /// the child reports at the start of each replace and does nothing else.
    DuringAReplace,
}

const EVERY_STEP: [KillStep; 4] = [
    KillStep::BeforeTheLocatorBarrier,
    KillStep::BetweenTheLocatorAndTheWrap,
    KillStep::AfterTheWrapBarrier,
    KillStep::DuringAReplace,
];

impl KillStep {
    const fn name(self) -> &'static str {
        match self {
            Self::BeforeTheLocatorBarrier => "before-the-locator-barrier",
            Self::BetweenTheLocatorAndTheWrap => "between-the-locator-and-the-wrap",
            Self::AfterTheWrapBarrier => "after-the-wrap-barrier",
            Self::DuringAReplace => "during-a-replace",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        EVERY_STEP.into_iter().find(|step| step.name() == name)
    }
}

/// Prints the report of `step` and flushes it.
fn report(step: KillStep) {
    println!("{REPORTED}{}", step.name());
    io::stdout().flush().unwrap();
}

/// Reports `step` and waits for the kill: the parent never writes to standard
/// input, so the read returns only when the parent is gone, and then the child
/// ends without taking the step.
fn report_and_wait_for_the_kill(step: KillStep) -> ! {
    report(step);
    let mut line = String::new();
    let _ = io::stdin().lock().read_line(&mut line);
    process::exit(PARENT_GONE);
}

/// The real file system, except that it reports its step around the writes of
/// the key file and the locator `0x10` (see [`KillStep`]).
struct ReportsTheStep {
    step: KillStep,
}

impl ReportsTheStep {
    fn before_the_write(&self, role: TargetRole) {
        let stops_here = match self.step {
            KillStep::BeforeTheLocatorBarrier => role == T1_LOCATOR,
            KillStep::BetweenTheLocatorAndTheWrap => role == KEY_FILE,
            KillStep::AfterTheWrapBarrier => false,
            KillStep::DuringAReplace => {
                if role == KEY_FILE {
                    report(self.step);
                }
                false
            }
        };
        if stops_here {
            report_and_wait_for_the_kill(self.step);
        }
    }

    fn after_the_write(&self, role: TargetRole) {
        if self.step == KillStep::AfterTheWrapBarrier && role == KEY_FILE {
            report_and_wait_for_the_kill(self.step);
        }
    }
}

impl FileSystem for ReportsTheStep {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        let role = target.role();
        self.before_the_write(role);
        PlatformFiles.write_atomically(target, bytes)?;
        self.after_the_write(role);
        Ok(())
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        PlatformFiles.remove(target)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }
}

/// Where the child keeps the item of the T1 stand-in, beside the profile.
fn kept_item_path(database: &Path) -> PathBuf {
    sibling(database, ".item-of-the-t1-stand-in")
}

/// Runs only in the child process a kill test starts (see the module
/// documentation): the step comes from [`STEP_VARIABLE`], the profile from
/// [`DATABASE_VARIABLE`].
#[test]
fn child_process_of_the_kill_tests() {
    let (Some(step), Some(database)) = (env::var_os(STEP_VARIABLE), env::var_os(DATABASE_VARIABLE))
    else {
        return;
    };
    let step = KillStep::from_name(step.to_str().unwrap()).unwrap();
    let database = PathBuf::from(database);
    let reporting = ReportsTheStep { step };
    let files = KeyFiles::with_kdf_cost(&database, &reporting, test_cost::policy()).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let (key_file, _) = files.read_for_unlock().unwrap();
    if step == KillStep::DuringAReplace {
        replace_until_killed(&files, &mut lock, &key_file);
    }
    let keychain = MemoryKeychain::for_attempt(ATTEMPT);
    let attempt = files.record_attempt(&mut lock, prepared(ATTEMPT)).unwrap();
    let token = rewrap_token(&key_file, &keychain, attempt);
    keep_the_item(&keychain, &kept_item_path(&database));
    // A step that is never reached ends the child without its report, and the
    // parent fails on the missing report.
    let _ = files.change_kind_to_t1(token);
}

/// Re-wraps the root key of `key_file` under [`SECOND_PASSWORD`], then replaces
/// the key file with the two wraps in turn until the kill.
fn replace_until_killed(files: &KeyFiles<'_>, lock: &mut ProfileLock, key_file: &KeyFile) -> ! {
    let second = with_environment(|environment| {
        change_password(
            &key_file.root_key,
            &password(),
            &Password::for_set(SECOND_PASSWORD).unwrap(),
            environment,
        )
        .unwrap()
    });
    let wraps = [second, key_file.root_key.clone()];
    loop {
        for wrap in &wraps {
            files.replace_root_key(lock, wrap).unwrap();
        }
    }
}

/// Writes the item of `keychain` to `path`, as the OS credential store keeps it.
fn keep_the_item(keychain: &MemoryKeychain, path: &Path) {
    let item = keychain.item.lock().unwrap();
    crate::test_files::write(path, &item.as_ref().unwrap()[..]).unwrap();
}

/// The T1 stand-in with the item the child kept.
fn keychain_with_the_kept_item(database: &Path) -> MemoryKeychain {
    let keychain = MemoryKeychain::for_attempt(ATTEMPT);
    let bytes = Zeroizing::new(std::fs::read(kept_item_path(database)).unwrap());
    let value: [u8; T1Value::LEN] = bytes.as_slice().try_into().unwrap();
    *keychain.item.lock().unwrap() = Some(Zeroizing::new(value));
    keychain
}

/// The child under test; killed and reaped on drop, so a failing test leaves
/// no process behind.
struct ChildUnderTest {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl ChildUnderTest {
    fn start(step: KillStep, database: &Path) -> Self {
        let mut child = crate::test_files::command(env::current_exe().unwrap())
            .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
            .env(STEP_VARIABLE, step.name())
            .env(DATABASE_VARIABLE, database)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output }
    }

    /// Reads the lines of the child until it reports `step`; panics with every
    /// line read when the child ends first.
    fn wait_for_the_report(&mut self, step: KillStep) {
        let marker = format!("{REPORTED}{}", step.name());
        let mut seen = Vec::new();
        loop {
            let mut line = String::new();
            let read = self.output.read_line(&mut line).unwrap();
            assert_ne!(
                read, 0,
                "the child ended before it reported {step:?}: {seen:?}"
            );
            if line.contains(&marker) {
                return;
            }
            seen.push(line);
        }
    }

    /// Kills the child, which must still run: after its report it waits for
    /// nothing but the kill (or, in the replace loop, replaces on).
    fn kill(&mut self) {
        assert!(
            self.child.try_wait().unwrap().is_none(),
            "the child ended before the kill"
        );
        self.child.kill().unwrap();
        assert!(!self.child.wait().unwrap().success());
    }
}

impl Drop for ChildUnderTest {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A real password-only profile (key file and database), then a child killed
/// after its `reports`-th report of `step`.
fn killed_at(step: KillStep, reports: usize) -> Profile {
    let profile = Profile::new();
    let key_file = real_t2_key_file();
    profile.t2_profile_with(&key_file);
    let root_key = unlocked_with_the_password(&key_file, TYPED).unwrap();
    let database_key = open_database_key(&root_key, &key_file.database_key).unwrap();
    let database = Database::create(&profile.database, &database_key).unwrap();
    database.put(MARKER_NAME, MARKER).unwrap();
    drop(database);
    let mut child = ChildUnderTest::start(step, &profile.database);
    for _ in 0..reports {
        child.wait_for_the_report(step);
    }
    child.kill();
    profile
}

/// The key file and the locator of its kind, as an unlock reads them: a key
/// file that does not decode whole fails here.
fn stored_pair(profile: &Profile) -> (KeyFile, Option<Vec<u8>>) {
    let (key_file, locator) = profile.files(&PlatformFiles).read_for_unlock().unwrap();
    (key_file, locator.map(|locator| locator.payload().to_vec()))
}

fn unlocked_with_the_password(
    key_file: &KeyFile,
    typed: &str,
) -> Result<RootKey, LocalProtectionError> {
    with_environment(|environment| {
        unlock_password_only(
            &key_file.root_key,
            &Password::for_unlock(typed).unwrap(),
            RamPolicy::Checked,
            environment,
        )
    })
    .map(|unlocked| unlocked.into_parts().0)
}

/// The root key opens the stored database key, and that key the real database,
/// which still holds its marker.
fn assert_the_database_opens(profile: &Profile, key_file: &KeyFile, root_key: &RootKey) {
    let database_key = open_database_key(root_key, &key_file.database_key).unwrap();
    let database = Database::open(&profile.database, &database_key).unwrap();
    assert_eq!(
        database
            .get(MARKER_NAME)
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(MARKER)
    );
}

/// The old pair: a password-only key file (no locator of its kind) that opens
/// with the password, and the database behind it.
fn assert_the_old_pair_opens(profile: &Profile) {
    let (key_file, locator) = stored_pair(profile);
    assert_eq!(key_file.factor_kind(), PASSWORD_ONLY);
    assert_eq!(locator, None);
    let root_key = unlocked_with_the_password(&key_file, TYPED).unwrap();
    assert_the_database_opens(profile, &key_file, &root_key);
}

/// The new pair: a T1 key file whose locator names the attempt's item, which
/// opens with the password and that item, and the database behind it.
fn assert_the_new_pair_opens(profile: &Profile) {
    let (key_file, locator) = stored_pair(profile);
    assert_eq!(key_file.factor_kind(), OS_KEYCHAIN);
    assert_eq!(locator.as_deref(), Some(name(ATTEMPT).bytes()));
    let keychain = keychain_with_the_kept_item(&profile.database);
    let root_key = with_environment(|environment| {
        unlock_with_factor(
            &key_file.root_key,
            Some(&Password::for_unlock(TYPED).unwrap()),
            FactorAccess::new(&keychain, &name(ATTEMPT)),
            RamPolicy::Checked,
            environment,
        )
        .unwrap()
        .into_parts()
        .0
    });
    assert_the_database_opens(profile, &key_file, &root_key);
}

/// Killed before the locator barrier: the new locator is not on the disk, and
/// the password-only pair opens.
#[test]
fn a_kill_before_the_locator_barrier_leaves_the_old_pair() {
    let profile = killed_at(KillStep::BeforeTheLocatorBarrier, 1);

    assert!(!t1_locator_path(&profile.database).exists());
    assert_the_old_pair_opens(&profile);
}

/// Killed after the locator barrier and before the key file: the new locator
/// is on the disk and names the item, the key file is still the password-only
/// one, and that pair opens (the stray locator does not change which one).
#[test]
fn a_kill_between_the_locator_and_the_wrap_leaves_the_old_pair() {
    let profile = killed_at(KillStep::BetweenTheLocatorAndTheWrap, 1);

    assert_eq!(
        t1_locator_payload(&profile.database).as_deref(),
        Some(name(ATTEMPT).bytes())
    );
    assert_the_old_pair_opens(&profile);
}

/// Killed after the barrier of the new key file: the T1 pair opens with the
/// password and the item, and the password alone no longer opens it.
#[test]
fn a_kill_after_the_wrap_barrier_opens_the_new_pair() {
    let profile = killed_at(KillStep::AfterTheWrapBarrier, 1);

    assert_the_new_pair_opens(&profile);
    let (key_file, _) = stored_pair(&profile);
    assert!(unlocked_with_the_password(&key_file, TYPED).is_err());
}

/// Killed while it replaces the key file again and again: what is left decodes
/// whole and opens with exactly one of the two passwords, each time.
#[test]
fn a_kill_during_a_replace_never_leaves_a_half_written_key_file() {
    for reports in REPLACES_BEFORE_THE_KILL {
        let profile = killed_at(KillStep::DuringAReplace, reports);

        let (key_file, locator) = stored_pair(&profile);
        assert_eq!(key_file.factor_kind(), PASSWORD_ONLY, "after {reports}");
        assert_eq!(locator, None, "after {reports}");
        let opened: Vec<RootKey> = [TYPED, SECOND_PASSWORD]
            .into_iter()
            .filter_map(|typed| unlocked_with_the_password(&key_file, typed).ok())
            .collect();
        assert_eq!(opened.len(), 1, "after {reports} reports");
        assert_the_database_opens(&profile, &key_file, &opened[0]);
    }
}
