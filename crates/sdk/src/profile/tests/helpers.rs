// SPDX-License-Identifier: AGPL-3.0-only
//! The fixtures that the profile test modules share: the seeds and password, the
//! paths of a profile on disk, and the file systems and environments that the
//! open, unlock and change-password tests inject.

use super::*;
use crate::profile::environment::kdf_cost_of_this_build;

pub(super) const SEED: &[u8] = pigeon_crypto::mothers::provisioning_a();
pub(super) use crate::test_support::seed::PASSWORD;

/// The seed of [`SEED`].
pub(super) fn seed() -> Seed {
    crate::test_support::seed::from_provisioning(SEED).unwrap()
}

pub(super) fn database_path(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().join("profile.db")
}

/// The names in `directory`, without the lock sidecar `<db>.lock` that every
/// open of a profile leaves (it holds no data and is never
/// deleted). The lock tests check the sidecar on their own.
pub(super) fn file_names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.rsplit('.').next() != Some("lock"))
        .collect();
    names.sort();
    names
}

/// The name and bytes of every file of the profile directory but its lock file.
pub(super) fn files_of(directory: &Path) -> Vec<(String, Vec<u8>)> {
    file_names(directory)
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(directory.join(&name)).unwrap();
            (name, bytes)
        })
        .collect()
}

pub(super) fn public_key_of(profile: &Profile) -> Vec<u8> {
    profile.signer().public_key().unwrap().serialize().to_vec()
}

pub(super) const OTHER_SEED: &[u8] = pigeon_crypto::mothers::provisioning_b();

/// A clock that advances one millisecond per reading: a fast unlock.
pub(super) fn fast_clock() -> ManualMonotonicClock {
    ManualMonotonicClock::stepping(Duration::from_millis(1))
}

/// The real file system that can be told to fail its writes, and counts the
/// attempts. Reads and everything else are the real ones.
pub(super) struct WritesFail {
    fail: bool,
    pub(super) attempts: AtomicUsize,
}

impl WritesFail {
    pub(super) fn new(fail: bool) -> Self {
        Self {
            fail,
            attempts: AtomicUsize::new(0),
        }
    }
}

impl FileOverrides for WritesFail {
    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(io::Error::other("disk full"))
        } else {
            PlatformFiles.write_atomically(target, bytes)
        }
    }
}

/// The secrets of the profile of these tests: the password and the seed. A
/// capture must print neither in any form (`log_forms`).
pub(super) fn profile_secrets() -> [Watched; 2] {
    [
        Watched::text("password", PASSWORD),
        Watched::text("seed", std::str::from_utf8(SEED).unwrap()),
    ]
}

/// The name of a key store item in every form, whole and cut to its first four
/// bytes: a warning that names the item at all is refused (ADR 0008 section 2.10).
pub(super) fn item_name_watch(name: &[u8]) -> [Watched; 2] {
    [
        Watched::bytes("item name", name),
        Watched::bytes("item name, first four bytes", &name[..4]),
    ]
}

/// A profile on disk, made with the real file system.
pub(super) fn existing_profile(directory: &tempfile::TempDir) -> PathBuf {
    let path = database_path(directory);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    path
}

pub(super) fn key_file_bytes(directory: &tempfile::TempDir) -> Vec<u8> {
    std::fs::read(directory.path().join("profile.db.rootkey")).unwrap()
}

pub(super) fn open_with(
    path: &Path,
    files: &dyn FileSystem,
    environment: &Environment,
) -> Result<Profile, ProfileError> {
    let seed = crate::test_support::seed::from_provisioning(SEED).unwrap();
    Profile::open_in(path, PASSWORD.as_bytes(), &seed, files, environment)
}

/// The kind byte of the key file at `path`.
pub(super) fn kind_on_disk(path: &Path) -> u8 {
    KeyFiles::with_kdf_cost(path, &PlatformFiles, kdf_cost_of_this_build())
        .unwrap()
        .read_for_unlock()
        .unwrap()
        .0
        .factor_kind()
}
