// SPDX-License-Identifier: AGPL-3.0-only
//! Cases 21 to 25 of the holder note SL-HOLD-PS868 (card PS-868).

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
            fs::write(&path, b"a file of the profile").unwrap();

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
    fs::write(&database, b"the database").unwrap();
    fs::write(directory.path().join("profile.db.lock"), b"").unwrap();

    assert!(refused(write_user_file(&database, b"a card")));

    assert_eq!(fs::read(&database).unwrap(), b"the database");
}

#[cfg(unix)]
#[test]
fn a_symlink_to_a_file_beside_a_profile_is_refused_and_its_target_stays() {
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("profile.db.rootkey");
    fs::write(&key_file, b"the key file").unwrap();
    let database = directory.path().join("profile.db");
    fs::write(&database, b"the database").unwrap();
    fs::write(directory.path().join("profile.db.lock"), b"").unwrap();
    for (name, target) in [
        ("to-key-file.out", &key_file),
        ("to-database.out", &database),
    ] {
        let link = directory.path().join(name);
        std::os::unix::fs::symlink(target, &link).unwrap();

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
    std::os::unix::fs::symlink(&missing, &link).unwrap();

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
