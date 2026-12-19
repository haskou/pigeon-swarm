// SPDX-License-Identifier: AGPL-3.0-only
//! The fixtures of the removal tests: wraps, key files, names, constants and the profile on disk.

use super::log::{Event, Fault, Files, Log};
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::{AttemptList, AttemptOrigin};
use pigeon_platform::keystore::{
    FactorSourceError, KeyLocator, PreparedLocator, Removal, TemporaryReason,
};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{
    FileSystem, KeyFile, KeyFiles, LOCATOR_MAX_LEN, Locator, PlatformFiles,
};
use std::path::{Path, PathBuf};

/// A password-mode wrap naming `kind`, as in `tests/it/key_file_attempts.rs`.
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

/// The name of attempt `byte`: a locator payload of a T1 item.
pub(crate) fn name(byte: u8) -> Vec<u8> {
    vec![byte; 24]
}

pub(crate) fn prepared(byte: u8) -> PreparedLocator {
    PreparedLocator::for_tests(KeyLocator::new(name(byte)))
}

/// A canonical locator file of kind `0x10` naming `name(byte)`.
pub(crate) fn t1_locator_bytes(byte: u8) -> Vec<u8> {
    [vec![1, 0x10], name(byte)].concat()
}

/// The unusable locator files of kind `0x10`: above the cap, of
/// another version, of another inner kind, with an empty payload, empty, and
/// bytes that are no locator.
pub(crate) fn unusable_t1_locators() -> Vec<Vec<u8>> {
    let mut oversized = vec![1, 0x10];
    oversized.resize(LOCATOR_MAX_LEN + 1, 7);
    vec![
        oversized,
        vec![2, 0x10, 1, 2, 3],
        vec![1, 0x01, 1, 2, 3],
        vec![1, 0x10],
        Vec::new(),
        b"left by a crash".to_vec(),
    ]
}

/// The `(origin, name)` entries of an attempt list, in order.
pub(crate) type Entries = Vec<(AttemptOrigin, Vec<u8>)>;

/// No entry, no file, no event: what an empty list, an empty directory and a
/// double that saw nothing hold.
pub(crate) const NO_ENTRY: [(AttemptOrigin, Vec<u8>); 0] = [];
pub(crate) const NO_FILE: [(String, Vec<u8>); 0] = [];
pub(crate) const NO_EVENT: [Event; 0] = [];
pub(crate) const NO_NAME: [Vec<u8>; 0] = [];

pub(crate) const ATTEMPT: AttemptOrigin = AttemptOrigin::Attempt;
pub(crate) const SUPERSEDED: AttemptOrigin = AttemptOrigin::SupersededLiveName;

pub(crate) const DELETED: Result<Removal, FactorSourceError> = Ok(Removal::Deleted);
pub(crate) const STALLED: Result<Removal, FactorSourceError> = Err(FactorSourceError::Temporary(
    TemporaryReason::ServiceUnavailable,
));

/// Every reason of a temporary failure (ADR 0008 section 2.3 rule 1).
pub(crate) const TEMPORARY_REASONS: [TemporaryReason; 8] = [
    TemporaryReason::StoreLocked,
    TemporaryReason::Busy,
    TemporaryReason::PermissionDenied,
    TemporaryReason::ServiceUnavailable,
    TemporaryReason::ServiceInterrupted,
    TemporaryReason::WrongAdapter,
    TemporaryReason::AdapterFault,
    TemporaryReason::Unclassified,
];

/// A profile directory with `profile.db` in it.
pub(crate) struct Profile {
    pub(crate) _directory: tempfile::TempDir,
    pub(crate) database: PathBuf,
}

impl Profile {
    pub(crate) fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        Self {
            _directory: directory,
            database,
        }
    }

    /// A T1 profile from attempt `byte`, through the attempt chain, with an empty
    /// list and no database file: the leftover of a creation, or, with
    /// [`Profile::with_database`], a profile.
    pub(crate) fn t1(byte: u8) -> Self {
        let profile = Self::new();
        let mut lock = profile.lock();
        let files = profile.files(&PlatformFiles);
        let attempt = files
            .record_attempt(&mut lock, prepared(byte), &KeyProtectionCharter::mint())
            .unwrap();
        files
            .create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint())
            .unwrap();
        drop(lock);
        assert_eq!(profile.entries(), NO_ENTRY);
        profile
    }

    /// A T1 profile from attempt `byte` whose entry stays listed because the drop
    /// after both barriers failed: the entry is
    /// live, with origin `0x01`.
    pub(crate) fn t1_with_a_live_entry(byte: u8) -> Self {
        let profile = Self::new();
        let mut lock = profile.lock();
        let log = Log::default();
        let failing = Files::with(&profile, &log, &[Fault::Retire]);
        let files = profile.files(&failing);
        let attempt = files
            .record_attempt(&mut lock, prepared(byte), &KeyProtectionCharter::mint())
            .unwrap();
        files
            .create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint())
            .unwrap();
        drop(lock);
        assert_eq!(profile.entries(), [(ATTEMPT, name(byte))]);
        profile
    }

    /// A profile of `kind` (T0 or T2) with no list and no database file.
    pub(crate) fn of_kind(kind: u8) -> Self {
        let profile = Self::new();
        let mut lock = profile.lock();
        let locator = (kind != 0x20).then(|| Locator::new(kind, vec![kind; 8]).unwrap());
        profile
            .files(&PlatformFiles)
            .create(
                &mut lock,
                &key_file(kind),
                locator.as_ref(),
                &KeyProtectionCharter::mint(),
            )
            .unwrap();
        drop(lock);
        profile
    }

    /// The database file and its sidecars, as a closed profile leaves them.
    pub(crate) fn with_database(self) -> Self {
        pigeon_test_support::files::write(&self.database, b"database").unwrap();
        for suffix in ["-wal", "-shm", "-journal"] {
            self.write(suffix, b"sidecar");
        }
        self
    }

    pub(crate) fn lock(&self) -> ProfileLock {
        ProfileLock::acquire(&self.database).unwrap()
    }

    pub(crate) fn files<'a>(&self, files: &'a dyn FileSystem) -> KeyFiles<'a> {
        KeyFiles::new(&self.database, files).unwrap()
    }

    pub(crate) fn path(&self, suffix: &str) -> PathBuf {
        let mut path = self.database.as_os_str().to_owned();
        path.push(suffix);
        PathBuf::from(path)
    }

    pub(crate) fn read(&self, suffix: &str) -> Option<Vec<u8>> {
        std::fs::read(self.path(suffix)).ok()
    }

    pub(crate) fn write(&self, suffix: &str, bytes: &[u8]) {
        pigeon_test_support::files::write(self.path(suffix), bytes).unwrap();
    }

    /// Records attempts `bytes` through the real file system.
    pub(crate) fn record(&self, bytes: &[u8]) {
        let mut lock = self.lock();
        let files = self.files(&PlatformFiles);
        for byte in bytes {
            drop(
                files
                    .record_attempt(&mut lock, prepared(*byte), &KeyProtectionCharter::mint())
                    .unwrap(),
            );
        }
    }

    /// The `(origin, name)` entries of the list, in order; empty with no list.
    pub(crate) fn entries(&self) -> Entries {
        entries_of(&self.database)
    }

    /// The payload of the locator of kind `0x10`, if it decodes.
    pub(crate) fn t1_locator_payload(&self) -> Option<Vec<u8>> {
        match self.read(".locator-10")?.as_slice() {
            [1, 0x10, payload @ ..] => Some(payload.to_vec()),
            _ => None,
        }
    }

    /// Every file of the directory but the lock sidecar, with its bytes, sorted.
    pub(crate) fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(self.database.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_name() != "profile.db.lock")
            .map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                (name, std::fs::read(entry.path()).unwrap_or_default())
            })
            .collect();
        files.sort();
        files
    }
}

pub(crate) fn entries_of(database: &Path) -> Entries {
    let mut path = database.as_os_str().to_owned();
    path.push(".t1-attempts");
    let Ok(bytes) = std::fs::read(PathBuf::from(path)) else {
        return Vec::new();
    };
    AttemptList::decode(&bytes)
        .unwrap()
        .entries()
        .iter()
        .map(|entry| (entry.origin(), entry.name().bytes().to_vec()))
        .collect()
}
