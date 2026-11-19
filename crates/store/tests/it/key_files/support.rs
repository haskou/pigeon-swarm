// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the key file tests share: wraps, key files, locators, paths and the file systems that fail on purpose.

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::kdf::cost::{KdfCost, test_cost};
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, WrappedRootKey, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_platform::capability::Presence;
use pigeon_platform::key_files::{KeyFileTarget, ReadError, StagingPromotion, TargetRole};
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    NewKey, PreparedLocator, RawOutput, Removal,
};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_platform::profile_lock::{LockError, ProfileLock};
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{FileSystem, KeyFile, KeyFiles, Locator, PlatformFiles};
use std::cell::{Cell, RefCell};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// A password-mode wrap naming `kind` (mode 0x01 for a factor kind, 0x03 for
/// `none`), floor header, fixed nonce and sealed bytes.
pub(crate) fn wrap_of_kind(kind: u8) -> WrappedRootKey {
    let mode = if kind == 0x20 { 0x03 } else { 0x01 };
    let mut bytes = vec![1, mode, kind, 0, 1, 0x13];
    bytes.extend_from_slice(&262_144_u32.to_le_bytes());
    bytes.extend_from_slice(&3_u32.to_le_bytes());
    bytes.extend_from_slice(&4_u32.to_le_bytes());
    bytes.extend_from_slice(&[kind; 16]);
    bytes.extend_from_slice(&[0xaa; 12 + 48]);
    WrappedRootKey::from_bytes(&bytes).unwrap()
}

pub(crate) fn key_file(kind: u8) -> KeyFile {
    KeyFile {
        root_key: wrap_of_kind(kind),
        database_key: WrappedDatabaseKey::from_bytes(&[1; WrappedDatabaseKey::LEN]).unwrap(),
    }
}

pub(crate) fn locator(kind: u8) -> Locator {
    Locator::new(kind, vec![kind; 284]).unwrap()
}

/// `<db>.rootkey`, derived here from the database path by the names of ADR
/// 0008 section 2.10: the store no longer hands out the path of the key file
/// (PS-865, finding E3), so no other module can rewrite or remove it by its
/// raw path. The test directories hold no symlink, so the path as spelled is
/// the canonical one the store names the files after.
pub(crate) fn key_file_path(database: &Path) -> PathBuf {
    sibling(database, ".rootkey")
}

/// `<db>.locator-<kk>`, derived the same way (PS-862).
pub(crate) fn locator_path(database: &Path, kind: u8) -> PathBuf {
    sibling(database, &format!(".locator-{kind:02x}"))
}

pub(super) fn sibling(database: &Path, suffix: &str) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Creates the key files of a new profile at `database` under its lock, taken
/// and released around the call, as a profile creation does. A locator of kind
/// `0x10` goes the T1 way (card PS-967): its payload is recorded in the attempt
/// list and the files are written from the attempt (`KeyFiles::create_t1`).
pub(crate) fn create(
    database: &Path,
    key_file: &KeyFile,
    locator: Option<&Locator>,
) -> Result<(), StoreError> {
    let mut lock = ProfileLock::acquire(database).unwrap();
    let files = KeyFiles::new(database, &PlatformFiles).unwrap();
    match locator {
        Some(locator) if locator.kind() == 0x10 => {
            let prepared = PreparedLocator::for_tests(KeyLocator::new(locator.payload().to_vec()));
            let attempt = files.record_attempt(&mut lock, prepared)?;
            files.create_t1(attempt, key_file)
        }
        _ => files.create(&mut lock, key_file, locator),
    }
}

/// The `os-keychain` source a kind change is given (card PS-843). It stands in for
/// the credential store, not for cryptography: it answers `Deleted` to every
/// removal and counts the calls; `never_asked` panics at any call, for a kind
/// change between other kinds, which asks the source nothing.
pub(crate) struct Keychain {
    pub(super) asked_to_remove: AtomicUsize,
    pub(super) may_be_asked: bool,
}

impl Keychain {
    pub(crate) const fn deleting() -> Self {
        Self {
            asked_to_remove: AtomicUsize::new(0),
            may_be_asked: true,
        }
    }

    pub(super) const fn never_asked() -> Self {
        Self {
            asked_to_remove: AtomicUsize::new(0),
            may_be_asked: false,
        }
    }

    pub(super) fn asked(&self) {
        assert!(
            self.may_be_asked,
            "a kind change between other kinds asks the source nothing"
        );
    }

    pub(crate) fn removals(&self) -> usize {
        self.asked_to_remove.load(Ordering::SeqCst)
    }
}

impl OpenedForTests for Keychain {}

impl FactorSource for Keychain {
    fn kind(&self) -> FactorKind {
        self.asked();
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        self.asked();
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        self.asked();
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        panic!("a kind change never prepares a name");
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        panic!("a kind change never creates an item");
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.asked();
        self.asked_to_remove.fetch_add(1, Ordering::SeqCst);
        Ok(Removal::Deleted)
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        panic!("a kind change never reads a value");
    }
}

/// The names the attempt list of `database` holds, in order; empty with no list.
pub(super) fn listed_names(database: &Path) -> Vec<Vec<u8>> {
    let Ok(bytes) = std::fs::read(sibling(database, ".t1-attempts")) else {
        return Vec::new();
    };
    pigeon_platform::key_files::AttemptList::decode(&bytes)
        .unwrap()
        .entries()
        .iter()
        .map(|entry| entry.name().bytes().to_vec())
        .collect()
}

/// The real file system, counting every call of every operation, reads
/// included: a refusal "before any read, write or remove" leaves it at zero.
/// The promotions of the staging database are counted on their own too (card
/// PS-880), so a refusal after the look at the database path can show that
/// the rename was never asked.
#[derive(Default)]
pub(super) struct CountingFiles {
    pub(super) calls: Cell<usize>,
    pub(super) promotions: Cell<usize>,
}

impl CountingFiles {
    pub(super) fn count(&self) {
        self.calls.set(self.calls.get() + 1);
    }
}

impl FileSystem for CountingFiles {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        self.count();
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.count();
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.count();
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.count();
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        self.count();
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.count();
        PlatformFiles.restrict_to_owner(path)
    }

    fn is_regular_file(&self, path: &Path) -> io::Result<bool> {
        self.count();
        PlatformFiles.is_regular_file(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        self.count();
        self.promotions.set(self.promotions.get() + 1);
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// The real file system that, at every read, tries to take the lock of
/// `database` the way a second process (or a second `Profile`) would, and
/// records whether it was refused because the lock is held.
pub(super) struct SecondOpener {
    pub(super) database: PathBuf,
    pub(super) refused_while_running: RefCell<Vec<bool>>,
}

impl FileSystem for SecondOpener {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        self.try_a_second_lock();
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.try_a_second_lock();
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

impl SecondOpener {
    pub(super) fn try_a_second_lock(&self) {
        let second = ProfileLock::acquire(&self.database);
        self.refused_while_running
            .borrow_mut()
            .push(matches!(second, Err(LockError::AlreadyHeld)));
    }
}

/// Makes `link` a symbolic link to `target` with the system's `ln -s`, so this
/// crate carries no platform cfg (spec section 2.2). `false` where the system
/// has no `ln` (Windows): the caller then has nothing to check and returns.
pub(super) fn symlink(target: &str, link: &Path) -> bool {
    match std::process::Command::new("ln")
        .arg("-s")
        .arg(target)
        .arg(link)
        .status()
    {
        Ok(status) => {
            assert!(status.success(), "ln -s failed: {status}");
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => panic!("ln -s could not run: {error}"),
    }
}

/// Every file of a profile at `database` that is still there, by suffix
/// (`""` for the database itself), the lock sidecar included.
pub(super) fn files_left(database: &Path) -> Vec<String> {
    let name = database.file_name().unwrap().to_str().unwrap().to_owned();
    let mut left: Vec<String> = std::fs::read_dir(database.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter_map(|entry| entry.strip_prefix(&name).map(str::to_owned))
        .collect();
    left.sort();
    left
}

/// The real file system that records the role of every removal, in order, and
/// fails the removal of `fails` (a suffix, `""` for the database itself).
pub(super) struct RecordingRemovals {
    pub(super) fails: &'static str,
    pub(super) removed: RefCell<Vec<String>>,
}

impl RecordingRemovals {
    pub(super) fn failing(fails: &'static str) -> Self {
        Self {
            fails,
            removed: RefCell::new(Vec::new()),
        }
    }
}

/// The suffix a target names, `""` for the database itself.
pub(super) fn suffix_of(target: &KeyFileTarget<'_>) -> String {
    match target.role() {
        TargetRole::Database => String::new(),
        TargetRole::Sibling(file) => file.suffix(),
    }
}

impl FileSystem for RecordingRemovals {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        let suffix = suffix_of(&target);
        let refused = suffix == self.fails;
        self.removed.borrow_mut().push(suffix);
        if refused {
            return Err(io::Error::other("refused by the test"));
        }
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// Every entry of `directory`, sorted.
pub(crate) fn directory_listing(directory: &Path) -> Vec<String> {
    let mut listing: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    listing.sort();
    listing
}

/// Unknown memory: no advisory check and never a raise.
pub(crate) struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A real password-only root key and key file (Argon2id under `cost`,
/// AES-256-GCM). No doubles.
pub(crate) fn real_key_file_at(cost: KdfCost) -> (RootKey, KeyFile) {
    let password = Password::for_set(PASSWORD_OF_THE_REAL_CHAIN).unwrap();
    let (memory, clock, gate) = (
        UnknownMemory,
        ManualMonotonicClock::stepping(Duration::from_millis(1)),
        UpgradeGate::new(),
    );
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &memory,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: cost,
    };
    let (root_key, wrapped_root) = create_password_only(&password, &environment).unwrap();
    let (_database_key, wrapped) = create_database_key(&root_key).unwrap();
    let key_file = KeyFile {
        root_key: wrapped_root,
        database_key: wrapped,
    };
    (root_key, key_file)
}

pub(crate) const PASSWORD_OF_THE_REAL_CHAIN: &str = "store staging test password";

/// A root key and the wrapped database key it seals, from the real chain at the
/// test cost (ADR 0002 section 2.3, amendment 2026-11-10). No doubles.
pub(super) fn real_keys() -> (RootKey, WrappedDatabaseKey) {
    let (root_key, key_file) = real_key_file_at(test_cost::policy());
    (root_key, key_file.database_key)
}

/// A database key of the real chain; the derivation runs once per process.
pub(super) fn database_key() -> DatabaseKey {
    static KEYS: OnceLock<(RootKey, WrappedDatabaseKey)> = OnceLock::new();
    let (root_key, wrapped) = KEYS.get_or_init(real_keys);
    open_database_key(root_key, wrapped).unwrap()
}
