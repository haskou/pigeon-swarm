// SPDX-License-Identifier: AGPL-3.0-only
//! The fixtures of the attempt list tests: wraps, key files, locator names, paths and the profile on disk.

use super::steps::{Step, Steps};
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::AttemptOrigin;
use pigeon_platform::keystore::{FactorSource, KeyLocator, PreparedLocator};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{FileSystem, KeyFile, KeyFiles, KindChanged, Locator, PlatformFiles};
use std::path::{Path, PathBuf};

/// A password-mode wrap naming `kind`, as in `tests/it/key_files.rs`.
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

/// No name: what an empty list holds, and what a source that was asked nothing
/// recorded.
pub(crate) const NONE: [Vec<u8>; 0] = [];

/// The name of attempt `byte`: a locator payload of a T1 item.
pub(crate) fn name(byte: u8) -> KeyLocator {
    KeyLocator::new(vec![byte; 24])
}

pub(crate) fn prepared(byte: u8) -> PreparedLocator {
    PreparedLocator::for_tests(name(byte))
}

pub(crate) fn sibling(database: &Path, suffix: &str) -> PathBuf {
    let mut path = database.as_os_str().to_owned();
    path.push(suffix);
    PathBuf::from(path)
}

pub(crate) fn list_path(database: &Path) -> PathBuf {
    sibling(database, ".t1-attempts")
}

pub(crate) fn key_file_path(database: &Path) -> PathBuf {
    sibling(database, ".rootkey")
}

pub(crate) fn t1_locator_path(database: &Path) -> PathBuf {
    sibling(database, ".locator-10")
}

/// The names the list of `database` holds, in order; empty when there is none.
pub(crate) fn listed(database: &Path) -> Vec<Vec<u8>> {
    let Ok(bytes) = std::fs::read(list_path(database)) else {
        return Vec::new();
    };
    pigeon_platform::key_files::AttemptList::decode(&bytes)
        .unwrap()
        .entries()
        .iter()
        .map(|entry| entry.name().bytes().to_vec())
        .collect()
}

/// A profile directory with `profile.db` in it (no file yet).
pub(crate) struct Profile {
    pub(crate) directory: tempfile::TempDir,
    pub(crate) database: PathBuf,
}

impl Profile {
    pub(crate) fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        Self {
            directory,
            database,
        }
    }

    pub(crate) fn lock(&self) -> ProfileLock {
        ProfileLock::acquire(&self.database).unwrap()
    }

    pub(crate) fn files<'a>(&self, files: &'a dyn FileSystem) -> KeyFiles<'a> {
        KeyFiles::with_kdf_cost(&self.database, files, test_cost::policy()).unwrap()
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

    /// A T1 profile from attempt `byte` whose entry stays listed because the
    /// drop after both barriers failed (crash point c4): the entry is live.
    pub(crate) fn t1_profile_with_a_live_entry(&self, byte: u8) {
        let mut lock = self.lock();
        let steps = Steps::failing(Step::Retire);
        let files = self.files(&steps);
        let attempt = files
            .record_attempt(&mut lock, prepared(byte), &KeyProtectionCharter::mint())
            .unwrap();
        files
            .create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint())
            .unwrap();
        assert_eq!(listed(&self.database), [name(byte).bytes()]);
    }

    pub(crate) fn read(&self, suffix: &str) -> Option<Vec<u8>> {
        std::fs::read(sibling(&self.database, suffix)).ok()
    }
}

/// The `(origin, name)` entries the list of `database` holds, in order; empty when
/// there is none.
pub(crate) fn entries(database: &Path) -> Vec<(AttemptOrigin, Vec<u8>)> {
    let Ok(bytes) = std::fs::read(list_path(database)) else {
        return Vec::new();
    };
    pigeon_platform::key_files::AttemptList::decode(&bytes)
        .unwrap()
        .entries()
        .iter()
        .map(|entry| (entry.origin(), entry.name().bytes().to_vec()))
        .collect()
}

pub(crate) const SUPERSEDED: AttemptOrigin = AttemptOrigin::SupersededLiveName;

/// The payload of `database`'s locator of kind `0x10`, if it decodes.
pub(crate) fn t1_locator_payload(database: &Path) -> Option<Vec<u8>> {
    let bytes = std::fs::read(t1_locator_path(database)).ok()?;
    match bytes.as_slice() {
        [1, 0x10, payload @ ..] => Some(payload.to_vec()),
        _ => None,
    }
}

/// A canonical locator file of kind `0x10` naming `name`.
pub(crate) fn t1_locator_bytes(name: &KeyLocator) -> Vec<u8> {
    [vec![1, 0x10], name.bytes().to_vec()].concat()
}

impl Profile {
    /// A T1 profile whose live locator holds `name(byte)`, through the attempt
    /// chain, with an empty list.
    pub(crate) fn t1_profile(&self, byte: u8) {
        let mut lock = self.lock();
        let files = self.files(&PlatformFiles);
        let attempt = files
            .record_attempt(&mut lock, prepared(byte), &KeyProtectionCharter::mint())
            .unwrap();
        files
            .create_t1(attempt, &key_file(0x10), &KeyProtectionCharter::mint())
            .unwrap();
        assert_eq!(listed(&self.database), NONE);
    }

    /// A profile of `kind` (T0 or T2) with no list.
    pub(crate) fn profile_of_kind(&self, kind: u8) {
        let mut lock = self.lock();
        let locator = (kind != 0x20).then(|| Locator::new(kind, vec![kind; 8]).unwrap());
        self.files(&PlatformFiles)
            .create(
                &mut lock,
                &key_file(kind),
                locator.as_ref(),
                &KeyProtectionCharter::mint(),
            )
            .unwrap();
    }

    /// The kind change away from T1 onto T2 through `files`, with `source`.
    pub(crate) fn change_to_t2(
        &self,
        files: &dyn FileSystem,
        source: &dyn FactorSource,
    ) -> Result<KindChanged, StoreError> {
        let mut lock = self.lock();
        self.files(files).change_kind(
            &mut lock,
            &wrap_of_kind(0x20),
            None,
            source,
            &KeyProtectionCharter::mint(),
        )
    }

    /// The kind of the key file as an unlock reads it.
    pub(crate) fn kind(&self) -> u8 {
        self.files(&PlatformFiles)
            .read_for_unlock()
            .unwrap()
            .0
            .factor_kind()
    }
}

pub(crate) const ATTEMPT: AttemptOrigin = AttemptOrigin::Attempt;

/// No step: what a call that wrote and removed nothing recorded.
pub(crate) const NO_STEP: [Step; 0] = [];
