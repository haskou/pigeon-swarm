// SPDX-License-Identifier: AGPL-3.0-only
//! The user file through the barrier and its temporary names.

use std::fs;
use std::io;
use std::path::Path;

use super::write_user_file;

fn refused(result: io::Result<()>) -> bool {
    matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidInput)
}

/// Every tail of a file beside a profile, in the case it is written in and in
/// mixed case (the rule ignores ASCII case).
const TAILS: [&str; 9] = [
    ".lock",
    ".rootkey",
    ".locator-01",
    "-wal",
    "-shm",
    "-journal",
    ".creating",
    ".tmp",
    ".tmp-7",
];

fn mixed_case(tail: &str) -> String {
    tail.chars()
        .enumerate()
        .map(|(index, character)| {
            if index % 2 == 0 {
                character.to_ascii_uppercase()
            } else {
                character
            }
        })
        .collect()
}

#[test]
fn a_user_file_named_like_a_file_beside_a_profile_is_refused_and_the_file_stays() {
    let directory = tempfile::tempdir().unwrap();
    for tail in TAILS {
        for spelling in [tail.to_owned(), mixed_case(tail)] {
            let path = directory.path().join(format!("profile.db{spelling}"));
            pigeon_test_support::files::write(&path, b"a file of the profile").unwrap();

            assert!(refused(write_user_file(&path, b"a card")), "{spelling}");
            assert_eq!(fs::read(&path).unwrap(), b"a file of the profile");

            let absent = directory.path().join(format!("absent.db{spelling}"));
            assert!(refused(write_user_file(&absent, b"a card")), "{spelling}");
            assert!(!absent.exists(), "nothing is created at {spelling}");
        }
    }
}

#[test]
fn a_user_file_at_a_database_with_a_lock_sidecar_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    pigeon_test_support::files::write(&database, b"the database").unwrap();
    pigeon_test_support::files::write(directory.path().join("profile.db.lock"), b"").unwrap();

    assert!(refused(write_user_file(&database, b"a card")));

    assert_eq!(fs::read(&database).unwrap(), b"the database");
}

#[cfg(unix)]
#[test]
fn a_symlink_to_a_file_beside_a_profile_is_refused_and_its_target_stays() {
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("profile.db.rootkey");
    pigeon_test_support::files::write(&key_file, b"the key file").unwrap();
    let database = directory.path().join("profile.db");
    pigeon_test_support::files::write(&database, b"the database").unwrap();
    pigeon_test_support::files::write(directory.path().join("profile.db.lock"), b"").unwrap();
    for (name, target) in [
        ("to-key-file.out", &key_file),
        ("to-database.out", &database),
    ] {
        let link = directory.path().join(name);
        pigeon_fsio::test_files::symlink(target, &link).unwrap();

        assert!(refused(write_user_file(&link, b"a card")), "{name}");

        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    }
    assert_eq!(fs::read(&key_file).unwrap(), b"the key file");
    assert_eq!(fs::read(&database).unwrap(), b"the database");
}

#[cfg(unix)]
#[test]
fn a_dangling_symlink_is_refused_and_no_file_appears() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing.out");
    let link = directory.path().join("dangling.out");
    pigeon_fsio::test_files::symlink(&missing, &link).unwrap();

    assert!(refused(write_user_file(&link, b"a card")));

    assert!(!missing.exists(), "the target of the link was created");
}

#[test]
fn a_path_without_a_file_name_is_refused() {
    assert!(refused(write_user_file(Path::new("/"), b"a card")));
}

#[test]
fn an_ordinary_path_is_written_and_an_earlier_card_is_replaced() {
    let directory = tempfile::tempdir().unwrap();
    // Names that merely resemble a tail are ordinary names.
    for name in ["card.bin", "notes.rootkey.txt", "foo-wall"] {
        let path = directory.path().join(name);

        write_user_file(&path, b"the first card").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"the first card", "{name}");

        write_user_file(&path, b"the second card").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"the second card", "{name}");
    }
}

/// The user file goes through the
/// barrier, and its temporary is a name only this call creates. A file of the
/// user that is named like a temporary of the card (`<card>.tmp`,
/// `<card>.tmp-<n>`) is never removed or changed, and the write leaves no file
/// of its own beside the card.
#[test]
fn a_user_file_write_changes_no_file_beside_it() {
    use std::io::Write as _;

    let directory = tempfile::tempdir().unwrap();
    let card = directory.path().join("card.bin");
    let mut planted = vec!["card.bin.tmp".to_owned()];
    planted.extend((0..8).map(|number| format!("card.bin.tmp-{number}")));
    for name in &planted {
        let mut file = crate::key_files::create_new_private(&directory.path().join(name))
            .unwrap()
            .into_file();
        file.write_all(name.as_bytes()).unwrap();
    }

    write_user_file(&card, b"the card").unwrap();
    write_user_file(&card, b"the second card").unwrap();

    assert_eq!(fs::read(&card).unwrap(), b"the second card");
    for name in &planted {
        assert_eq!(
            fs::read(directory.path().join(name)).unwrap(),
            name.as_bytes(),
            "{name}"
        );
    }
    let mut left: Vec<String> = fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    let mut expected = planted.clone();
    expected.push("card.bin".to_owned());
    expected.sort();
    assert_eq!(left, expected);
}
