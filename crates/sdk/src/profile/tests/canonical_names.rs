// SPDX-License-Identifier: AGPL-3.0-only
//! The key files are named after the canonical path of the database, the base
//! of the profile lock (card PS-865, finding E11): every spelling of one
//! database through a symlinked file reads the same key file, at the open and
//! at the check of a new profile, and a dangling link is refused before
//! anything is written. A database named like a file beside another profile
//! (`foo-wal`, `<db>.rootkey`) is refused too (review SL-PS865 item 1).
//!
//! Real profiles, real Argon2id and real files in a temporary directory. Where
//! the system has no `ln` to make a symbolic link the tests
//! have nothing to check and return.

use super::*;
use crate::profile::environment::DraftEnvironment;

/// Whether the open refused the database name the way the store does for a name it
/// cannot make safe: an invalid input, before any file is written.
fn is_name_refusal(opened: &Result<Profile, ProfileError>) -> bool {
    matches!(
        opened,
        Err(ProfileError::Store(StoreError::Io(
            io::ErrorKind::InvalidInput
        )))
    )
}

/// Makes `link` a symbolic link to `target` with the system's `ln -s`, so this
/// crate carries no platform cfg (spec section 2.2). `false` where the system
/// has no `ln` (Windows): the caller then has nothing to check and returns.
fn symlink(target: &str, link: &Path) -> bool {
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

/// A profile created at `<directory>/profile.db`, closed, and the link
/// `<directory>/link.db` to its database file; `None` where the platform makes
/// no link.
fn profile_and_link(directory: &tempfile::TempDir) -> Option<(PathBuf, PathBuf)> {
    let path = database_path(directory);
    let link = directory.path().join("link.db");
    {
        drop(Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap());
    }
    symlink("profile.db", &link).then_some((path, link))
}

/// Before this card the open through the link looked for `link.db.rootkey`,
/// found none, and refused the database file as one without a key file.
#[test]
fn a_profile_opens_through_a_symlinked_database_file_with_the_key_file_of_its_target() {
    let directory = tempfile::tempdir().unwrap();
    let Some((path, link)) = profile_and_link(&directory) else {
        return;
    };
    let device_key = {
        public_key_of(
            &Profile::open_existing_in(&path, PASSWORD.as_bytes(), &DraftEnvironment::for_open())
                .unwrap(),
        )
    };

    let through_the_link = {
        Profile::open_existing_in(&link, PASSWORD.as_bytes(), &DraftEnvironment::for_open())
            .unwrap()
    };

    assert_eq!(public_key_of(&through_the_link), device_key);
    assert!(!directory.path().join("link.db.rootkey").exists());
}

/// The check of a new profile, which reads the key file without the lock,
/// sees the profile on either spelling (holder decision SL-HOLD865, C3).
#[test]
fn the_check_of_a_new_profile_sees_the_profile_on_either_spelling() {
    let directory = tempfile::tempdir().unwrap();
    let Some((path, link)) = profile_and_link(&directory) else {
        return;
    };

    for spelling in [&path, &link] {
        assert!(matches!(
            Profile::check_new_in(spelling, PASSWORD.as_bytes(), &DraftEnvironment::for_open()),
            Err(ProfileError::AlreadyExists)
        ));
    }
}

/// A dangling link is refused before any file is written: the key file would
/// be named after the link while the database landed on its target.
#[test]
fn a_profile_is_not_created_through_a_dangling_link() {
    let directory = tempfile::tempdir().unwrap();
    let link = directory.path().join("link.db");
    if !symlink("profile.db", &link) {
        return;
    }

    let refused = { Profile::open_or_create(&link, PASSWORD.as_bytes(), SEED) };

    assert!(is_name_refusal(&refused), "{:?}", refused.as_ref().err());
    assert_eq!(file_names(directory.path()), ["link.db"]);
}

/// Every entry of `directory`, sorted, lock sidecars included.
fn every_entry(directory: &Path) -> Vec<String> {
    let mut entries: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    entries
}

/// Card PS-868 (SL-HOLD-PS868 case 18): the creation builds its staging database
/// through the store, which names it after the canonical database. A creation
/// through a linked directory therefore ends with the profile in the real
/// directory and no staging file left in it.
#[test]
fn a_creation_through_a_linked_directory_ends_at_the_canonical_database() {
    let directory = tempfile::tempdir().unwrap();
    let real = directory.path().join("real");
    test_files::create_dir(&real).unwrap();
    let link = directory.path().join("link");
    if !symlink("real", &link) {
        return;
    }

    {
        drop(Profile::open_or_create(&link.join("profile.db"), PASSWORD.as_bytes(), SEED).unwrap());
    }

    assert_eq!(
        every_entry(&real),
        ["profile.db", "profile.db.lock", "profile.db.rootkey"]
    );
}

/// Review SL-PS865 item 1, exploit A at the level of the profile: beside the
/// profile `profile.db`, no profile can be opened or created at a name of one
/// of its files (`profile.db-wal`, `profile.db.rootkey`, `profile.db.lock`),
/// whose removal would remove that file of `profile.db` under a lock that is
/// not the lock of `profile.db`. Nothing is written.
#[test]
fn a_profile_is_not_created_at_the_name_of_a_file_beside_another_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    {
        drop(Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap());
    }
    let before = every_entry(directory.path());

    for suffix in ["-wal", ".rootkey", ".lock"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let refused = { Profile::open_or_create(Path::new(&name), PASSWORD.as_bytes(), SEED) };

        assert!(
            is_name_refusal(&refused),
            "{suffix}: {:?}",
            refused.as_ref().err()
        );
    }
    assert_eq!(every_entry(directory.path()), before);
}

/// Card PS-865 criterion 7d: a database name that a file system reads as
/// another name (an NTFS stream of `profile.db`, a dotless i that NTFS
/// upcases into `.creating`) is refused, and no file is made.
#[test]
fn a_profile_is_not_created_at_a_name_a_file_system_folds_into_another() {
    for name in ["profile.db:x", "foo.creat\u{131}ng"] {
        let directory = tempfile::tempdir().unwrap();

        let refused =
            { Profile::open_or_create(&directory.path().join(name), PASSWORD.as_bytes(), SEED) };

        assert!(
            is_name_refusal(&refused),
            "{name}: {:?}",
            refused.as_ref().err()
        );
        assert_eq!(
            every_entry(directory.path()),
            Vec::<String>::new(),
            "{name}"
        );
    }
}
