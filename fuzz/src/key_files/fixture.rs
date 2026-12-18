// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of the `key_files` family: one folder on tmpfs with its profile lock, and the key
//! files and locators the product writer wrote into it once per process.
//!
//! **Keys.** A key file holds a wrapped root key and a wrapped database key, and a product build
//! makes both only from a password wrap, so the fixture makes one password-only wrap at the
//! production Argon2id cost (ADR 0002 section 2.3) and seals one database key under its root key
//! (`create_database_key`); the root key is dropped at once. The password is a fixed marker of the
//! harness ([`HARNESS_PASSWORD`]). Nothing here leaves the process.
//!
//! **The one rewrite.** A key file of a T0 kind needs a wrap that names that kind, and a T0 wrap
//! needs the hardware of the kind. The fixture rewrites bytes 1 and 2 of the password-only wrap
//! (the mode and the kind, ADR 0008 section 2.9) to `password and factor` and the T0 kind, and the
//! product reader `WrappedRootKey::from_bytes` must accept the result; nothing else of the wrap
//! changes, and no code here derives or opens it (the key-file reader never does either). The key
//! file and the locator of each T0 kind are then written by the product writer `KeyFiles::create`
//! and read back as they lie on the disk. The T1 kind, the tier of the Linux desktop, gets the same
//! rewrite, but its files are laid out by the harness ([`super::key_file_layout`],
//! [`super::locator_layout`]): its locator has one writer, `KeyFiles::create_t1`, behind an attempt
//! only the adapter mints, so no product writer is open to the harness. The readers are the product
//! ones for every kind.
//!
//! **Each exec** places the files it fuzzes with [`Fixture::place`] and reads the folder back with
//! [`Fixture::snapshot`]; the lock file stays as the lock wrote it.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::kdf::cost::KdfCost;
use pigeon_crypto::local_protection::database_key::{WrappedDatabaseKey, create_database_key};
use pigeon_crypto::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, WrappedRootKey, create_password_only,
    factor_kind_has_locator,
};
use pigeon_crypto::password::Password;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::{SiblingFile, retire_attempts};
use pigeon_platform::keystore::{FactorKind, KeyLocator};
use pigeon_platform::memory::SystemMemoryProbe;
use pigeon_platform::monotonic::SuspendCountingClock;
use pigeon_platform::profile_lock::{ProfileLock, lock_path};
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{KeyFile, KeyFiles, Locator, PlatformFiles};

use super::{key_file_layout, locator_layout};
use crate::breach::harness_fault;
use crate::environment::{self, ProfileFolder};

/// The password of the one wrap the fixture makes: a marker of the harness that protects a root key
/// nothing outside this process ever sees.
pub const HARNESS_PASSWORD: &str = "pigeon-fuzz key_files harness wrap";

/// The payload of every product locator of the fixture: a name nothing finds.
const LOCATOR_PAYLOAD: &[u8] = b"pigeon-fuzz key_files locator";

/// Byte 1 of a wrap names its mode, byte 2 its kind (ADR 0008 section 2.9).
const MODE_OFFSET: usize = 1;
const KIND_OFFSET: usize = 2;
/// The mode byte of a wrap made from a password and a factor.
const PASSWORD_AND_FACTOR: u8 = 0x01;

/// The files of the profile folder by the suffix after the database name (`.rootkey`,
/// `.locator-01`, `.lock`), each with its bytes.
pub type Files = BTreeMap<String, Vec<u8>>;

/// The key file and the locator of one factor kind: as the product writer wrote them (T0), or by the
/// layout of the harness (T1).
pub struct FactorFiles {
    /// The kind id.
    pub kind: u8,
    /// The bytes of `<db>.rootkey`.
    pub key_file: Vec<u8>,
    /// The bytes of `<db>.locator-<kk>`.
    pub locator: Vec<u8>,
}

/// What the family keeps across execs. No value of it is secret.
pub struct Fixture {
    folder: ProfileFolder,
    database: PathBuf,
    lock: ProfileLock,
    /// The suffix of the lock file (`profile_lock::lock_path`), which every exec leaves alone.
    lock_suffix: String,
    password_only: Vec<u8>,
    factor: Vec<FactorFiles>,
}

static FIXTURE: Mutex<Option<Fixture>> = Mutex::new(None);

/// Runs `body` on the fixture of this process, made on the first call. One exec at a time: the
/// tests run the family from several threads, and every exec owns the folder while it runs.
pub fn with<R>(body: impl FnOnce(&mut Fixture) -> R) -> R {
    // A breach panics inside `body`; the next exec places its files again, so a poisoned fixture is
    // still a whole one.
    let mut guard = FIXTURE.lock().unwrap_or_else(PoisonError::into_inner);
    body(guard.get_or_insert_with(Fixture::make))
}

/// The value of `result`, or a harness fault that names `step`.
fn step<T, E>(result: Result<T, E>, step: &str) -> T {
    result.unwrap_or_else(|_| harness_fault(step))
}

impl Fixture {
    fn make() -> Self {
        let folder = environment::profile_folder();
        let database = folder.database();
        let lock = step(ProfileLock::acquire(&database), "the profile lock");
        let lock_suffix = suffix_of(&database, &lock_path(&database));
        let mut fixture = Self {
            folder,
            database,
            lock,
            lock_suffix,
            password_only: Vec::new(),
            factor: Vec::new(),
        };
        let (root_key, database_key) = password_only_wraps();
        let password_only = KeyFile {
            root_key: root_key.clone(),
            database_key: database_key.clone(),
        };
        fixture.password_only = fixture.write_and_take(&password_only, None).0;
        let t1 = FactorKind::OsKeychain.id();
        for kind in (u8::MIN..=u8::MAX).filter(|kind| factor_kind_has_locator(*kind) && *kind != t1)
        {
            let key_file = KeyFile {
                root_key: factor_wrap(&root_key, kind),
                database_key: database_key.clone(),
            };
            let locator = step(
                Locator::new(kind, LOCATOR_PAYLOAD.to_vec()),
                "a product locator",
            );
            let (key_file, locator) = fixture.write_and_take(&key_file, Some(&locator));
            fixture.factor.push(FactorFiles {
                kind,
                key_file,
                locator: locator.unwrap_or_else(|| harness_fault("the locator was not written")),
            });
        }
        let t1_key_file = KeyFile {
            root_key: factor_wrap(&root_key, t1),
            database_key,
        };
        let t1_locator = step(Locator::new(t1, LOCATOR_PAYLOAD.to_vec()), "the T1 locator");
        fixture.factor.push(FactorFiles {
            kind: t1,
            key_file: key_file_layout(&t1_key_file),
            locator: locator_layout(&t1_locator),
        });
        fixture
    }

    /// Writes `key_file` and `locator` with the product writer into the empty folder, takes their
    /// bytes back and empties the folder again.
    fn write_and_take(
        &mut self,
        key_file: &KeyFile,
        locator: Option<&Locator>,
    ) -> (Vec<u8>, Option<Vec<u8>>) {
        self.place(&Files::new());
        let files = step(
            KeyFiles::new(&self.database, &PlatformFiles),
            "the key files",
        );
        step(
            files.create(
                &mut self.lock,
                key_file,
                locator,
                &KeyProtectionCharter::mint(),
            ),
            "the product writer",
        );
        let mut written = self.snapshot();
        let key_file = written
            .remove(&SiblingFile::KeyFile.suffix())
            .unwrap_or_else(|| harness_fault("the key file was not written"));
        let locator = locator
            .and_then(|locator| written.remove(&SiblingFile::Locator(locator.kind()).suffix()));
        self.place(&Files::new());
        (key_file, locator)
    }

    /// The bytes of the key file of the password-only wrap (tier T2, no locator).
    #[must_use]
    pub fn password_only(&self) -> &[u8] {
        &self.password_only
    }

    /// The files of every factor kind, T0 then T1, in ascending order of the kind.
    #[must_use]
    pub fn factor(&self) -> &[FactorFiles] {
        &self.factor
    }

    /// Empties the folder but for the lock file, writes `files` (by suffix) and returns the folder as
    /// it now lies, the state an exec starts from.
    pub fn place(&mut self, files: &Files) -> Files {
        let kept = self.lock_suffix.clone();
        for name in self.snapshot().into_keys().filter(|name| *name != kept) {
            step(fs::remove_file(self.path_of(&name)), "a file of the folder");
        }
        for (name, bytes) in files {
            step(fs::write(self.path_of(name), bytes), "a placed file");
        }
        self.snapshot()
    }

    /// The files of the folder now, by suffix after the database name.
    #[must_use]
    pub fn snapshot(&self) -> Files {
        let entries = step(fs::read_dir(self.folder.path()), "the folder listing");
        entries
            .map(|entry| {
                let path = step(entry, "a folder entry").path();
                let bytes = step(fs::read(&path), "a file of the folder");
                (suffix_of(&self.database, &path), bytes)
            })
            .collect()
    }

    /// The device and inode numbers of the file of `suffix`, `None` when it is absent: what tells a
    /// rewrite of the same bytes from the file left alone.
    #[must_use]
    pub fn file_id(&self, suffix: &str) -> Option<(u64, u64)> {
        fs::metadata(self.path_of(suffix))
            .ok()
            .map(|metadata| (metadata.dev(), metadata.ino()))
    }

    /// What an unlock reads: the product reader over the folder.
    ///
    /// # Errors
    ///
    /// As `KeyFiles::read_for_unlock`.
    pub fn read_for_unlock(&self) -> Result<(KeyFile, Option<Locator>), StoreError> {
        step(
            KeyFiles::new(&self.database, &PlatformFiles),
            "the key files",
        )
        .read_for_unlock()
    }

    /// The product clean-up of the attempt list, under the lock of the folder.
    ///
    /// # Errors
    ///
    /// As `pigeon_platform::key_files::retire_attempts`.
    pub fn retire(&mut self, names: &[KeyLocator]) -> io::Result<()> {
        retire_attempts(self.lock.sibling_target(SiblingFile::AttemptList), names)
    }

    fn path_of(&self, suffix: &str) -> PathBuf {
        let mut name = file_name(&self.database);
        name.push_str(suffix);
        self.folder.path().join(name)
    }
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || harness_fault("a path of the folder has no file name"),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// The suffix of `path` after the name of `database`: every file of the folder is named after it.
fn suffix_of(database: &Path, path: &Path) -> String {
    let name = file_name(path);
    let Some(suffix) = name.strip_prefix(&file_name(database)) else {
        harness_fault("a file of the folder is not named after the database");
    };
    suffix.to_owned()
}

/// A fresh password-only wrap at the production cost, and a database key sealed under its root key.
fn password_only_wraps() -> (WrappedRootKey, WrappedDatabaseKey) {
    let password = step(Password::for_set(HARNESS_PASSWORD), "the harness password");
    let clock = SuspendCountingClock::process();
    let gate = UpgradeGate::new();
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory: &SystemMemoryProbe,
        clock: &*clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: KdfCost::PRODUCTION,
    };
    let (root_key, wrapped) = step(
        create_password_only(&password, &environment, &KeyProtectionCharter::mint()),
        "the password-only wrap",
    );
    let (_database_key, database_key) = step(create_database_key(&root_key), "the database key");
    (wrapped, database_key)
}

/// The password-only wrap with its mode and kind rewritten to a password-and-factor wrap of `kind`
/// (the one rewrite of the module documentation), as the product reader reads it.
fn factor_wrap(password_only: &WrappedRootKey, kind: u8) -> WrappedRootKey {
    let mut bytes = password_only.to_bytes();
    bytes[MODE_OFFSET] = PASSWORD_AND_FACTOR;
    bytes[KIND_OFFSET] = kind;
    step(
        WrappedRootKey::from_bytes(&bytes),
        "a rewritten factor wrap",
    )
}
