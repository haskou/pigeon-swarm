// SPDX-License-Identifier: AGPL-3.0-only
//! Wraps, key files, locators, paths and the directory readers of the key file tests.

use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{KeyFile, KeyFiles, Locator, PlatformFiles};
use std::io;
use std::path::{Path, PathBuf};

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

/// `<db>.rootkey`, derived here from the database path by the names of ADR 0008 section
/// 2.10: the store hands out the path of no key file, so no other module can rewrite or
/// remove it by its raw path. The test directories hold no symlink, so the path as spelled
/// is the canonical one the store names the files after.
pub(crate) fn key_file_path(database: &Path) -> PathBuf {
    sibling(database, ".rootkey")
}

/// `<db>.locator-<kk>`, derived the same way.
pub(crate) fn locator_path(database: &Path, kind: u8) -> PathBuf {
    sibling(database, &format!(".locator-{kind:02x}"))
}

pub(crate) fn sibling(database: &Path, suffix: &str) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Creates the key files of a new profile at `database` under its lock, taken
/// and released around the call, as a profile creation does. A locator of kind
/// `0x10` goes the T1 way: its payload is recorded in the attempt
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
            let attempt =
                files.record_attempt(&mut lock, prepared, &KeyProtectionCharter::mint())?;
            files.create_t1(attempt, key_file, &KeyProtectionCharter::mint())
        }
        _ => files.create(&mut lock, key_file, locator, &KeyProtectionCharter::mint()),
    }
}

/// The names the attempt list of `database` holds, in order; empty with no list.
pub(crate) fn listed_names(database: &Path) -> Vec<Vec<u8>> {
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

/// Makes `link` a symbolic link to `target` with the system's `ln -s`, so this
/// crate carries no platform cfg (spec section 2.2). `false` where the system
/// has no `ln` (Windows): the caller then has nothing to check and returns.
pub(crate) fn symlink(target: &str, link: &Path) -> bool {
    match pigeon_test_support::files::command("ln")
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
pub(crate) fn files_left(database: &Path) -> Vec<String> {
    let name = database.file_name().unwrap().to_str().unwrap().to_owned();
    let mut left: Vec<String> = std::fs::read_dir(database.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter_map(|entry| entry.strip_prefix(&name).map(str::to_owned))
        .collect();
    left.sort();
    left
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
