// SPDX-License-Identifier: AGPL-3.0-only
//! The device id a profile keeps (PS-685): a real `SQLCipher` profile with the
//! production Argon2id, a real seed and real accounts.

use crate::profile::environment::DraftEnvironment;
use crate::profile::environment::kdf_cost_of_this_build;
use crate::test_files;
use std::path::PathBuf;

use super::*;
use crate::profile::{create::create, devices::device_id::RECORD_NAME};
use pigeon_store::{
    contacts::SignedRecord,
    error::KeyFileError,
    own_records::{self, Observed, OwnRecords},
};

const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &[u8] = b"device id test password";

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn path(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().join("profile.db")
}

/// `<db>.creating`, the staging database of a creation: the file the platform's
/// `SiblingFile::Staging` names (card PS-865 criterion 7a).
fn staging_of(database: &std::path::Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".creating");
    name.into()
}

/// How many entries `directory` holds besides the lock sidecar `<db>.lock`
/// that every open leaves (card PS-730).
fn files_without_the_lock(directory: &tempfile::TempDir) -> usize {
    std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.rsplit('.').next() != Some("lock"))
        .count()
}

fn open_as(path: &std::path::Path, device_id: DeviceId) -> Result<Profile, ProfileError> {
    Profile::open_or_create_as_device_in(
        path,
        PASSWORD,
        SEED,
        device_id,
        &DraftEnvironment::for_open(),
    )
}

fn open(path: &std::path::Path) -> Profile {
    Profile::open_or_create(path, PASSWORD, SEED).unwrap()
}

#[test]
fn the_first_device_of_an_account_gets_id_one() {
    let directory = tempfile::tempdir().unwrap();

    let profile = open(&path(&directory));

    assert_eq!(profile.device_id(), id(1));
}

#[test]
fn a_profile_made_for_device_two_holds_id_two() {
    let directory = tempfile::tempdir().unwrap();

    let profile = open_as(&path(&directory), id(2)).unwrap();

    assert_eq!(profile.device_id(), id(2));
}

#[test]
fn a_device_two_profile_reopened_without_asking_keeps_id_two() {
    let directory = tempfile::tempdir().unwrap();
    open_as(&path(&directory), id(2)).unwrap();

    let reopened = open(&path(&directory));

    assert_eq!(reopened.device_id(), id(2));
}

#[test]
fn a_device_two_profile_reopened_asking_for_id_three_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    open_as(&path(&directory), id(2)).unwrap();

    let refused = open_as(&path(&directory), id(3)).err().unwrap();

    assert!(matches!(refused, ProfileError::DeviceIdMismatch));
}

#[test]
fn a_first_device_profile_asked_for_id_two_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    open(&path(&directory));

    let refused = open_as(&path(&directory), id(2)).err().unwrap();

    assert!(matches!(refused, ProfileError::DeviceIdMismatch));
}

#[test]
fn a_profile_without_its_device_id_record_is_refused_and_left_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let path = path(&directory);
    let profile = open(&path);
    profile.database.delete(RECORD_NAME).unwrap();
    drop(profile);
    let before = std::fs::read(&path).unwrap();

    let without_a_request = Profile::open_or_create(&path, PASSWORD, SEED)
        .err()
        .unwrap();
    let asking_for_one = open_as(&path, id(1)).err().unwrap();
    let asking_for_another = open_as(&path, id(2)).err().unwrap();

    for refused in [without_a_request, asking_for_one, asking_for_another] {
        assert!(
            matches!(refused, ProfileError::RecordMissing),
            "{refused:?}"
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn a_profile_with_its_device_id_record_opens_with_no_request_and_with_its_own_id() {
    let directory = tempfile::tempdir().unwrap();
    let path = path(&directory);
    drop(open_as(&path, id(2)).unwrap());

    let without_a_request = open(&path);
    let kept = without_a_request.device_id();
    drop(without_a_request);
    let asking_for_its_own = open_as(&path, id(2)).unwrap();

    assert_eq!(kept, id(2));
    assert_eq!(asking_for_its_own.device_id(), id(2));
}

#[test]
fn a_stored_record_that_is_not_one_valid_id_is_refused_and_left_alone() {
    let directory = tempfile::tempdir().unwrap();
    let profile = open(&path(&directory));
    for malformed in [&[0_u8][..], &[128], &[1, 2], &[]] {
        profile.database.put(RECORD_NAME, malformed).unwrap();

        let refused = Profile::sharing_the_file(|| {
            Profile::open_or_create(&path(&directory), PASSWORD, SEED)
        })
        .err()
        .unwrap();

        assert!(matches!(refused, ProfileError::DeviceIdMalformed));
        assert_eq!(
            &*profile.database.get(RECORD_NAME).unwrap().unwrap(),
            malformed
        );
    }
}

#[test]
fn the_account_of_a_profile_carries_the_profile_device_id_and_registration_id() {
    let directory = tempfile::tempdir().unwrap();
    let profile = open_as(&path(&directory), id(2)).unwrap();

    let account = profile.account(SEED).unwrap();

    assert_eq!(account.device_id(), id(2));
    assert_eq!(
        account.registration_id(),
        profile.device().registration_id()
    );
}

#[test]
fn the_account_of_a_profile_refuses_a_seed_that_is_not_canonical_without_echoing_it() {
    let directory = tempfile::tempdir().unwrap();
    let profile = open(&path(&directory));

    let error = profile.account(b"SECRETSEED").err().unwrap();

    assert!(!error.to_string().contains("SECRETSEED"));
}

// ---- the record is written by the creation itself ------------------------------

/// The new profile's database as the one product creation makes it
/// ([`create`]): the scene of the tests of the records and the rename. The
/// profile lock of `path` is taken here and held to the end of the call.
fn create_database(
    path: &std::path::Path,
    requested: Option<DeviceId>,
) -> Result<Database, ProfileError> {
    let crate::profile::held_lock::HeldLock::Held(mut lock) =
        crate::profile::error::take_the_lock(path)?
    else {
        return Err(ProfileError::AlreadyOpen);
    };
    let files = KeyFiles::with_kdf_cost(path, &PlatformFiles, kdf_cost_of_this_build())?;
    create_database_as(path, requested, (&files, &mut lock))
}

/// As [`create_database`] over the given key files and lock.
fn create_database_as(
    path: &std::path::Path,
    requested: Option<DeviceId>,
    (files, lock): (&KeyFiles<'_>, &mut ProfileLock),
) -> Result<Database, ProfileError> {
    let password = std::str::from_utf8(PASSWORD).unwrap();
    let (_root_key, database) = create(
        files,
        lock,
        password,
        &seed(),
        (requested, false),
        path,
        &Environment::for_open(),
    )?;
    Ok(database)
}

#[test]
fn a_database_made_for_a_new_profile_holds_the_device_id_record_when_creation_returns() {
    let directory = tempfile::tempdir().unwrap();
    let new_path = directory.path().join("second.db");

    let database = create_database(&new_path, Some(id(2))).unwrap();

    // Read straight from the creation, before any open step could add it.
    assert_eq!(&*database.get(RECORD_NAME).unwrap().unwrap(), &[2]);
}

#[test]
fn a_database_made_without_a_requested_id_holds_the_first_id() {
    let directory = tempfile::tempdir().unwrap();
    let new_path = directory.path().join("second.db");

    let database = create_database(&new_path, None).unwrap();

    assert_eq!(&*database.get(RECORD_NAME).unwrap().unwrap(), &[1]);
}

#[test]
fn creation_leaves_no_staging_file_behind() {
    let directory = tempfile::tempdir().unwrap();
    let new_path = directory.path().join("second.db");

    create_database(&new_path, Some(id(2))).unwrap();

    assert!(new_path.is_file());
    assert!(!staging_of(&new_path).exists());
}

#[test]
fn a_staging_file_left_by_a_crashed_creation_is_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let new_path = directory.path().join("second.db");
    test_files::write(staging_of(&new_path), b"left by a crash").unwrap();

    let database = create_database(&new_path, Some(id(3))).unwrap();

    assert_eq!(&*database.get(RECORD_NAME).unwrap().unwrap(), &[3]);
    assert!(!staging_of(&new_path).exists());
}

/// A directory at the database path is no database file the creation could
/// rename onto: the creation refuses it before it writes anything, so it leaves
/// no staging file, no key file and the directory as it was.
#[test]
fn a_creation_over_a_directory_at_the_database_path_is_refused_before_it_writes_anything() {
    let directory = tempfile::tempdir().unwrap();
    let new_path = directory.path().join("second.db");
    test_files::create_dir(&new_path).unwrap();

    let refused = create_database(&new_path, Some(id(2)));

    assert!(
        matches!(refused, Err(ProfileError::Store(StoreError::DatabaseFile))),
        "{:?}",
        refused.err()
    );
    assert!(new_path.is_dir());
    assert!(!staging_of(&new_path).exists());
    assert!(
        !std::path::PathBuf::from(format!("{}.rootkey", new_path.display())).exists(),
        "no key file is stranded beside a directory"
    );
}

fn seed() -> Seed {
    crate::test_seed::from_provisioning(SEED).unwrap()
}

#[test]
fn creating_a_profile_where_one_exists_is_refused_and_leaves_it_whole() {
    let directory = tempfile::tempdir().unwrap();
    let made = open_as(&path(&directory), id(2)).unwrap();
    drop(made);

    let refused = {
        Profile::create_with_seed_as_device(
            &path(&directory),
            PASSWORD,
            &seed(),
            id(2),
            &crate::profile::environment::DraftEnvironment::for_open(),
        )
        .err()
        .unwrap()
    };

    assert!(matches!(refused, ProfileError::AlreadyExists));
    assert_eq!(
        open_as(&path(&directory), id(2)).unwrap().device_id(),
        id(2)
    );
}

#[test]
fn creating_a_profile_where_none_exists_makes_one_with_the_given_id() {
    let directory = tempfile::tempdir().unwrap();

    let made = {
        Profile::create_with_seed_as_device(
            &path(&directory),
            PASSWORD,
            &seed(),
            id(3),
            &crate::profile::environment::DraftEnvironment::for_open(),
        )
        .unwrap()
    };

    assert_eq!(made.device_id(), id(3));
}

#[test]
fn opening_the_existing_profile_keeps_its_id_and_creates_nothing_new() {
    let directory = tempfile::tempdir().unwrap();
    drop(open_as(&path(&directory), id(2)).unwrap());

    let reopened = {
        Profile::open_existing_in(&path(&directory), PASSWORD, &DraftEnvironment::for_open())
            .unwrap()
    };

    assert_eq!(reopened.device_id(), id(2));
}

#[test]
fn opening_an_existing_profile_where_there_is_none_creates_no_file() {
    let directory = tempfile::tempdir().unwrap();

    let refused = {
        Profile::open_existing_in(&path(&directory), PASSWORD, &DraftEnvironment::for_open())
            .err()
            .unwrap()
    };

    assert!(matches!(
        refused,
        ProfileError::Store(StoreError::KeyFile(KeyFileError::NoProfile))
    ));
    assert_eq!(files_without_the_lock(&directory), 0);
}

/// A file system on which the key file of another caller appears between the
/// check for a profile and the create: the read finds none and the exclusive
/// create finds one.
struct LosesTheCreateRace;

impl FileSystem for LosesTheCreateRace {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> std::io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, _target: KeyFileTarget<'_>, _: &[u8]) -> std::io::Result<()> {
        Err(std::io::ErrorKind::AlreadyExists.into())
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> std::io::Result<()> {
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> std::io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> std::io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> std::io::Result<()> {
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

#[test]
fn a_creator_that_loses_the_race_for_the_key_file_is_told_the_profile_exists_and_makes_no_database()
{
    let directory = tempfile::tempdir().unwrap();

    let refused = {
        Profile::open_in_as(
            &path(&directory),
            PASSWORD,
            &seed(),
            (Some(id(2)), OpenMode::CreateNew),
            &LosesTheCreateRace,
            &Environment::for_open(),
        )
        .err()
        .unwrap()
    };

    assert!(matches!(refused, ProfileError::AlreadyExists));
    assert_eq!(files_without_the_lock(&directory), 0);
}

/// Card PS-866 (SL-HOLD865 E7): the creation of a profile removes and renames
/// its staging database only through the store, under the lock of that very
/// database; handed the lock of another database it touches no file, and a
/// staging file left by a crash stays for the holder of the right lock.
#[test]
fn a_creation_handed_the_lock_of_another_database_touches_no_staging_file() {
    let directory = tempfile::tempdir().unwrap();
    let new_path = directory.path().join("second.db");
    test_files::write(staging_of(&new_path), b"left by a crash").unwrap();
    let files =
        KeyFiles::with_kdf_cost(&new_path, &PlatformFiles, kdf_cost_of_this_build()).unwrap();
    let mut lock_of_another = ProfileLock::acquire(&directory.path().join("third.db")).unwrap();

    let refused = create_database_as(&new_path, Some(id(2)), (&files, &mut lock_of_another));

    assert!(
        matches!(
            refused,
            Err(ProfileError::Store(StoreError::KeyFile(
                KeyFileError::LockOfAnotherDatabase
            )))
        ),
        "{:?}",
        refused.err()
    );
    assert_eq!(
        std::fs::read(staging_of(&new_path)).unwrap(),
        b"left by a crash"
    );
    assert!(!new_path.exists());
}

// ---- PS-880 (SL-HOLD-PS880): the creation promotes through the port ----

/// What the promotion of the staging database does on [`RecordedCreation`].
#[derive(Clone, Copy)]
enum Promotion {
    /// The real promotion.
    Real,
    /// Fails with `PermissionDenied` before anything is renamed.
    FailsBefore,
    /// Renames through the real port, then fails as a failed sync of the
    /// directory would.
    FailsAfterTheRename,
}

/// A step of the creation that [`RecordedCreation`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recorded {
    /// The exclusive create of the key file.
    KeyFileCreated,
    /// The promotion of the staging database.
    Promoted,
}

/// The real file system, except the promotion (as `promote` says); the
/// create of the key file and every promotion are recorded in order.
struct RecordedCreation {
    promote: Promotion,
    recorded: std::cell::RefCell<Vec<Recorded>>,
}

impl RecordedCreation {
    fn promoting(promote: Promotion) -> Self {
        Self {
            promote,
            recorded: std::cell::RefCell::new(Vec::new()),
        }
    }
}

impl FileSystem for RecordedCreation {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> std::io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(
        &self,
        target: KeyFileTarget<'_>,
        bytes: &[u8],
    ) -> std::io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile) {
            self.recorded.borrow_mut().push(Recorded::KeyFileCreated);
        }
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> std::io::Result<()> {
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> std::io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> std::io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> std::io::Result<()> {
        self.recorded.borrow_mut().push(Recorded::Promoted);
        match self.promote {
            Promotion::Real => PlatformFiles.promote_staging(promotion),
            Promotion::FailsBefore => Err(std::io::ErrorKind::PermissionDenied.into()),
            Promotion::FailsAfterTheRename => {
                PlatformFiles.promote_staging(promotion)?;
                Err(std::io::ErrorKind::InvalidInput.into())
            }
        }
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

/// A new profile for device 2 at `path(directory)`, created over `files`.
fn create_over(
    directory: &tempfile::TempDir,
    files: &dyn FileSystem,
) -> Result<Profile, ProfileError> {
    Profile::open_in_as(
        &path(directory),
        PASSWORD,
        &seed(),
        (Some(id(2)), OpenMode::CreateNew),
        files,
        &Environment::for_open(),
    )
}

/// Case 20: the error of a promotion that fails before the rename is the
/// error of the creation, and the staging file goes with the key file written
/// beside it (the clearing of the creation's error arm).
#[test]
fn a_creation_whose_promotion_fails_is_the_error_of_the_promotion_and_removes_its_staging_file() {
    let directory = tempfile::tempdir().unwrap();
    let files = RecordedCreation::promoting(Promotion::FailsBefore);

    let refused = create_over(&directory, &files);

    assert!(
        matches!(
            refused,
            Err(ProfileError::Store(StoreError::Io(
                std::io::ErrorKind::PermissionDenied
            )))
        ),
        "{:?}",
        refused.err()
    );
    assert!(!staging_of(&path(&directory)).exists());
    assert!(!path(&directory).exists());
    let key_file = std::path::PathBuf::from(format!("{}.rootkey", path(&directory).display()));
    assert!(
        !key_file.exists(),
        "the key file of the failed creation is cleared"
    );
}

/// Case 21 (mutant M12: the result of the promotion dropped): a sync that
/// fails after the rename fails the creation, and the profile it wrote opens
/// with the password.
#[test]
fn a_creation_whose_directory_sync_fails_is_an_error_and_the_profile_opens_with_the_password() {
    let directory = tempfile::tempdir().unwrap();
    let files = RecordedCreation::promoting(Promotion::FailsAfterTheRename);

    let refused = create_over(&directory, &files);

    assert!(
        matches!(
            refused,
            Err(ProfileError::Store(StoreError::Io(
                std::io::ErrorKind::InvalidInput
            )))
        ),
        "{:?}",
        refused.err()
    );
    let reopened = {
        Profile::open_existing_in(&path(&directory), PASSWORD, &DraftEnvironment::for_open())
            .unwrap()
    };
    assert_eq!(reopened.device_id(), id(2));
}

/// Case 22: the key file is created before the staging database is promoted,
/// so a power loss between the two leaves no database without a key file.
#[test]
fn a_creation_creates_the_key_file_before_it_promotes_the_staging_database() {
    let directory = tempfile::tempdir().unwrap();
    let files = RecordedCreation::promoting(Promotion::Real);

    create_over(&directory, &files).unwrap();

    assert_eq!(
        *files.recorded.borrow(),
        [Recorded::KeyFileCreated, Recorded::Promoted]
    );
}

// ---- what each mode of an open may do ---------------------------------------------

/// The environment of an open with the production cost of this build.
fn open_environment() -> crate::profile::environment::DraftEnvironment {
    crate::profile::environment::DraftEnvironment::for_open()
}

/// A profile at `database_path` that carries the unconfirmed mark of a recovery,
/// closed again. The store keeps the two records as the bytes it is given and an
/// open reads only the mark, so one byte each stand for the records.
fn an_unconfirmed_profile_at(database_path: &Path) {
    let profile = Profile::open_or_create(database_path, PASSWORD, SEED).unwrap();
    let kept = |version| SignedRecord::new(version, vec![1]).unwrap();
    let records = OwnRecords::new(kept(1), kept(1)).with_unconfirmed_listing();
    own_records::replace(&profile.database, None, &records, Observed::NoBaseline).unwrap();
    assert!(profile.listing_unconfirmed().unwrap());
}

/// The mode of the recovery that finishes or gives up a profile never creates:
/// with the caller's seed in hand and no profile at the path it is refused, and
/// nothing is written. (The mode `OpenExisting` always has the stored seed, which
/// cannot create.)
#[test]
fn an_unconfirmed_open_with_a_seed_where_there_is_no_profile_creates_nothing() {
    let directory = tempfile::tempdir().unwrap();

    let refused = Profile::open_unconfirmed_with_seed(
        &path(&directory),
        PASSWORD,
        &seed(),
        &open_environment(),
    )
    .err();

    assert!(matches!(
        refused,
        Some(ProfileError::Store(StoreError::KeyFile(
            KeyFileError::NoProfile
        )))
    ));
    assert_eq!(files_without_the_lock(&directory), 0);
}

/// Only a creation by `OpenMode::CreateNew` (the recovery) writes the recovery
/// mark; the first open of a path writes none.
#[test]
fn only_a_creation_by_recovery_writes_the_recovery_mark() {
    let directory = tempfile::tempdir().unwrap();
    let by_recovery = Profile::create_with_seed_as_device(
        &directory.path().join("recovered.db"),
        PASSWORD,
        &seed(),
        id(1),
        &open_environment(),
    )
    .unwrap();
    let by_first_open =
        Profile::open_or_create(&directory.path().join("first.db"), PASSWORD, SEED).unwrap();

    assert!(by_recovery.made_by_recovery().unwrap());
    assert!(!by_first_open.made_by_recovery().unwrap());
}

/// A profile with the unconfirmed mark opens for the recovery that made it and
/// for nobody else: every other mode is refused before anything else is read.
#[test]
fn a_profile_with_the_unconfirmed_mark_is_refused_to_every_mode_but_the_recovery() {
    let directory = tempfile::tempdir().unwrap();
    let path = path(&directory);
    an_unconfirmed_profile_at(&path);

    let refused = [
        Profile::open_or_create(&path, PASSWORD, SEED).err(),
        Profile::open_or_create_as_device_in(
            &path,
            PASSWORD,
            SEED,
            id(1),
            &DraftEnvironment::for_open(),
        )
        .err(),
        Profile::open_existing_in(&path, PASSWORD, &DraftEnvironment::for_open()).err(),
    ];
    let recovery =
        Profile::open_unconfirmed_with_seed(&path, PASSWORD, &seed(), &open_environment());

    for error in refused {
        assert!(matches!(error, Some(ProfileError::ListingUnconfirmed)));
    }
    assert!(recovery.is_ok(), "{:?}", recovery.err());
}
