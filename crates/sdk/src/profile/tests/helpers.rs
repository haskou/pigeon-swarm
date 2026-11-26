// SPDX-License-Identifier: AGPL-3.0-only
//! The fixtures that the profile test modules share: the seeds and password, the
//! paths of a profile on disk, and the file systems and environments that the
//! open, unlock and change-password tests inject.

use super::*;

pub(super) const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
pub(super) const PASSWORD: &str = "correct horse battery staple";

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

pub(super) fn public_key_of(profile: &Profile) -> Vec<u8> {
    profile
        .device()
        .auth_key()
        .public_key()
        .unwrap()
        .serialize()
        .to_vec()
}

pub(super) const OTHER_SEED: &[u8] =
    b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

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

impl FileSystem for WritesFail {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(io::Error::other("disk full"))
        } else {
            PlatformFiles.write_atomically(target, bytes)
        }
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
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
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();
    Profile::open_in(path, PASSWORD.as_bytes(), &seed, files, environment)
}
