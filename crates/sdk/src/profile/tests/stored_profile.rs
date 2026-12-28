// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::stored_in` tells apart nothing, a profile, a key file whose database is gone and a key
//! file that this version cannot use, and changes nothing in the folder. Real profiles and real
//! files in a temporary directory; only the key store is a counting double.

use pigeon_platform::{
    key_files::{KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, StagingPromotion},
    keystore::{Availability, KeyLocator, PreparedLocator},
};
use pigeon_store::{
    error::StoreError,
    key_files::{FileSystem, PlatformFiles, SupersededName},
};

use super::*;
use crate::{
    error::StoreCause,
    profile::{
        environment::ProfileEnvironment,
        test_environment::{CountingKeyStore, Script, with_key_store},
    },
    test_files::sibling,
};

/// The answer for `path`. Every call also shows that the folder is the one it was, byte for byte
/// and with no lock file more.
fn stored(path: &Path) -> Result<StoredProfile, ProfileError> {
    let folder = path.parent().unwrap();
    let before = files_of(folder);

    let answer = Profile::stored_in(path, &ProfileEnvironment::for_open());

    assert_eq!(files_of(folder), before, "the read changed the folder");
    answer
}

#[test]
fn an_empty_folder_and_a_database_without_a_key_file_are_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    assert_eq!(stored(&path).unwrap(), StoredProfile::Nothing);

    files::write(&path, b"a database of no key file").unwrap();

    assert_eq!(stored(&path).unwrap(), StoredProfile::Nothing);
}

#[test]
fn what_a_creation_that_did_not_finish_left_is_nothing_with_or_without_its_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    files::rename(&path, sibling(&path, ".creating")).unwrap();
    assert_eq!(stored(&path).unwrap(), StoredProfile::Nothing);

    files::remove_file(sibling(&path, ".rootkey")).unwrap();

    assert_eq!(stored(&path).unwrap(), StoredProfile::Nothing);
}

#[test]
fn a_database_beside_its_key_file_is_a_profile_open_or_closed() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);

    assert_eq!(stored(&path).unwrap(), StoredProfile::Profile);

    let _open =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
            .unwrap();
    assert_eq!(
        Profile::stored_in(&path, &ProfileEnvironment::for_open()).unwrap(),
        StoredProfile::Profile
    );
}

/// The control is `Profile::exists_in`, which reads the locator too and fails.
#[test]
fn a_profile_without_its_locator_or_with_a_damaged_one_is_still_a_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::answering(Availability::Present));
    drop(with_key_store(&store, || {
        Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap()
    }));
    let locator = sibling(&path, ".locator-10");

    files::write(&locator, b"not a locator").unwrap();
    assert_eq!(stored(&path).unwrap(), StoredProfile::Profile);
    files::remove_file(&locator).unwrap();
    assert_eq!(stored(&path).unwrap(), StoredProfile::Profile);

    assert!(Profile::exists_in(&path, &ProfileEnvironment::for_open()).is_err());
}

/// Answered from the names alone: a key file that nothing could decode gives the same answer.
#[test]
fn a_key_file_without_a_database_is_told_apart_from_a_profile_even_when_it_is_damaged() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    files::remove_file(&path).unwrap();
    assert_eq!(
        stored(&path).unwrap(),
        StoredProfile::KeyFileWithoutDatabase
    );

    for damaged in [&b"x"[..], &[]] {
        files::write(sibling(&path, ".rootkey"), damaged).unwrap();
        assert_eq!(
            stored(&path).unwrap(),
            StoredProfile::KeyFileWithoutDatabase
        );
    }
}

/// The first byte of a key file is its format version.
#[test]
fn a_key_file_that_this_version_cannot_use_beside_a_database_is_the_fourth_answer() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let key_file = sibling(&path, ".rootkey");
    let good = files::read(&key_file).unwrap();
    let cut = good[..good.len() - 1].to_vec();
    let too_large = vec![good[0]; 1 << 20];
    let with_version = |version: u8| {
        let mut bytes = good.clone();
        bytes[0] = version;
        bytes
    };
    for (name, bytes) in [
        ("malformed", cut),
        ("too large", too_large),
        ("a version it does not know", with_version(u8::MAX)),
        ("a version it no longer accepts", with_version(0)),
    ] {
        files::write(&key_file, bytes).unwrap();
        assert_eq!(
            stored(&path).unwrap(),
            StoredProfile::UnusableKeyFile,
            "{name}"
        );
    }

    files::write(&key_file, good).unwrap();
    assert_eq!(stored(&path).unwrap(), StoredProfile::Profile, "control");
}

/// The real files, but for one name that the user has no right to read. Every write is a fault of
/// the read under test.
struct NoRightToRead(PathBuf);

impl NoRightToRead {
    fn ask(&self, path: &Path) -> io::Result<()> {
        if path.file_name() == self.0.file_name() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

impl FileSystem for NoRightToRead {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        self.ask(path).map_err(ReadError::Io)?;
        PlatformFiles.read_bounded(path, max_len)
    }

    fn is_regular_file(&self, path: &Path) -> io::Result<bool> {
        self.ask(path)?;
        PlatformFiles.is_regular_file(path)
    }

    fn write_atomically(&self, _: KeyFileTarget<'_>, _: &[u8]) -> io::Result<()> {
        unreachable!("the read writes nothing")
    }

    fn create_new_atomically(&self, _: KeyFileTarget<'_>, _: &[u8]) -> io::Result<()> {
        unreachable!("the read creates nothing")
    }

    fn remove(&self, _: KeyFileTarget<'_>) -> io::Result<()> {
        unreachable!("the read removes nothing")
    }

    fn promote_staging(&self, _: StagingPromotion<'_>) -> io::Result<()> {
        unreachable!("the read renames nothing")
    }

    fn record_attempt<'lock>(
        &self,
        _: KeyFileTarget<'lock>,
        _: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        unreachable!("the read lists nothing")
    }

    fn retire_attempts(&self, _: KeyFileTarget<'_>, _: &[KeyLocator]) -> io::Result<()> {
        unreachable!("the read lists nothing")
    }

    fn record_superseded_name(
        &self,
        _: KeyFileTarget<'_>,
        _: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        unreachable!("the read lists nothing")
    }

    fn is_owner_only(&self, _: &Path) -> io::Result<bool> {
        unreachable!("the read asks for no mode")
    }

    fn restrict_to_owner(&self, _: &Path) -> io::Result<()> {
        unreachable!("the read changes no mode")
    }
}

/// The name of the profile with `hidden` added cannot be read: an error. The control is the same
/// folder with every name readable, which answers `readable`.
fn assert_hidden_is_an_error(hidden: &str, prepare: impl FnOnce(&Path), readable: StoredProfile) {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    prepare(&path);
    let no_right = NoRightToRead(sibling(&path, hidden));

    let refused = Profile::stored_in_through(&path, &ProfileEnvironment::for_open(), &no_right);

    assert!(
        matches!(
            refused,
            Err(ProfileError::Store(StoreCause(StoreError::Io(
                io::ErrorKind::PermissionDenied
            ))))
        ),
        "{hidden}: {refused:?}"
    );
    assert_eq!(stored(&path).unwrap(), readable, "{hidden}: control");
}

/// Each name that a folder without the right to read hides.
#[test]
fn a_name_without_the_right_to_read_is_an_error_and_none_of_the_answers() {
    let as_it_is = |_: &Path| {};
    let no_database = |path: &Path| files::remove_file(path).unwrap();
    let staged = |path: &Path| files::rename(path, sibling(path, ".creating")).unwrap();

    assert_hidden_is_an_error("", as_it_is, StoredProfile::Profile);
    assert_hidden_is_an_error(".rootkey", as_it_is, StoredProfile::Profile);
    assert_hidden_is_an_error(
        ".rootkey",
        no_database,
        StoredProfile::KeyFileWithoutDatabase,
    );
    assert_hidden_is_an_error(".creating", staged, StoredProfile::Nothing);
}
