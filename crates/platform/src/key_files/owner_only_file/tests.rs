// SPDX-License-Identifier: AGPL-3.0-only
//! The owner-only file against a real file system: every refusal of the read,
//! the cap checked from the length before a byte is read, the secret that
//! reaches the wiped buffer unchanged, and the exclusive create at mode `0600`.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use pigeon_fsio::test_files;
use pigeon_test_support::files;

use super::{
    OwnerOnlyCreateError, OwnerOnlyReadError, create_owner_only_file, read_as,
    read_owner_only_bounded,
};
use crate::data_dir::set_permission_bits;
use crate::key_files::test_places::{
    PLANTED_KEY, Places, make_fifo, places, plant, returns_without_blocking,
};
use crate::place_check::effective_user;

const CAP: usize = 64;

fn user() -> u32 {
    effective_user()
}

fn planted(places: &Places) -> std::path::PathBuf {
    let path = places.keys_dir.join("invitation");
    plant(&path, PLANTED_KEY, 0o600);
    path
}

fn refusal(result: Result<impl Sized, OwnerOnlyReadError>) -> OwnerOnlyReadError {
    match result {
        Ok(_) => panic!("the file must be refused"),
        Err(error) => error,
    }
}

// ---- the read ----

#[test]
fn an_owner_only_file_reaches_the_buffer_unchanged() {
    let places = places();
    let path = planted(&places);

    let bytes = read_owner_only_bounded(&path, CAP).unwrap();

    assert_eq!(bytes.as_slice(), PLANTED_KEY);
}

#[test]
fn a_read_only_file_is_accepted() {
    let places = places();
    let path = planted(&places);
    assert!(set_permission_bits(&path, 0o400).unwrap());

    assert_eq!(
        read_owner_only_bounded(&path, CAP).unwrap().as_slice(),
        PLANTED_KEY
    );
}

#[test]
fn a_file_of_exactly_the_cap_is_read_and_one_byte_more_is_refused() {
    let places = places();
    let at_cap = places.keys_dir.join("at-cap");
    plant(&at_cap, &[7_u8; CAP], 0o600);
    let over_cap = places.keys_dir.join("over-cap");
    plant(&over_cap, &[7_u8; CAP + 1], 0o600);

    assert_eq!(read_owner_only_bounded(&at_cap, CAP).unwrap().len(), CAP);
    let error = refusal(read_owner_only_bounded(&over_cap, CAP));
    assert!(
        matches!(error, OwnerOnlyReadError::TooLarge { cap: CAP, .. }),
        "{error:?}"
    );
}

/// A sparse file far over the cap: refused as too large, whatever its holes hold.
/// Small enough (64 MiB) that a read of it that went wrong could never abort the
/// process and leave its temporary directory behind.
#[test]
fn a_sparse_file_far_over_the_cap_is_refused() {
    let places = places();
    let path = places.keys_dir.join("sparse");
    plant(&path, b"", 0o600);
    files::open_with(fs::OpenOptions::new().write(true), &path)
        .unwrap()
        .set_len(1 << 26)
        .unwrap();

    let error = refusal(read_owner_only_bounded(&path, CAP));

    assert!(
        matches!(error, OwnerOnlyReadError::TooLarge { cap: CAP, .. }),
        "{error:?}"
    );
}

#[test]
fn an_empty_file_reads_as_no_bytes() {
    let places = places();
    let path = places.keys_dir.join("empty");
    plant(&path, b"", 0o600);

    assert!(read_owner_only_bounded(&path, CAP).unwrap().is_empty());
}

#[test]
fn a_missing_file_is_missing() {
    let places = places();

    let error = refusal(read_owner_only_bounded(
        &places.keys_dir.join("nothing"),
        CAP,
    ));

    assert!(
        matches!(error, OwnerOnlyReadError::Missing { .. }),
        "{error:?}"
    );
}

#[test]
fn a_symbolic_link_is_refused_also_a_dangling_one() {
    let places = places();
    let real = planted(&places);
    let link = places.keys_dir.join("link");
    test_files::symlink(&real, &link).unwrap();
    let dangling = places.keys_dir.join("dangling");
    test_files::symlink(places.keys_dir.join("nothing"), &dangling).unwrap();

    for path in [link, dangling] {
        let error = refusal(read_owner_only_bounded(&path, CAP));
        assert!(
            matches!(error, OwnerOnlyReadError::Symlink { .. }),
            "{error:?}"
        );
    }
}

#[test]
fn a_pipe_is_refused_without_blocking() {
    let places = places();
    let pipe = places.keys_dir.join("pipe");
    make_fifo(&pipe);

    let result = returns_without_blocking(move || read_owner_only_bounded(&pipe, CAP));

    let error = refusal(result);
    assert!(
        matches!(error, OwnerOnlyReadError::NotRegular { .. }),
        "{error:?}"
    );
}

#[test]
fn a_directory_is_not_a_file_to_read() {
    let places = places();
    let folder = places.keys_dir.join("folder");
    files::create_dir(&folder).unwrap();

    let error = refusal(read_owner_only_bounded(&folder, CAP));

    assert!(
        matches!(error, OwnerOnlyReadError::NotRegular { .. }),
        "{error:?}"
    );
}

#[test]
fn a_group_bit_and_an_other_bit_are_each_refused() {
    for bit in [0o040, 0o004] {
        let places = places();
        let path = planted(&places);
        assert!(set_permission_bits(&path, 0o600 | bit).unwrap());

        let error = refusal(read_owner_only_bounded(&path, CAP));

        assert!(
            matches!(&error, OwnerOnlyReadError::OpenToOthers { mode, .. } if *mode == 0o600 | bit),
            "{bit:o}: {error:?}"
        );
    }
}

#[test]
fn a_file_of_another_user_is_refused() {
    let places = places();
    let path = planted(&places);

    let error = refusal(read_as(&path, CAP, user() + 1));

    assert!(
        matches!(&error, OwnerOnlyReadError::NotOwned { owner, user: found, .. } if *owner == user() && *found == user() + 1),
        "{error:?}"
    );
}

#[test]
fn a_second_name_for_the_file_is_refused() {
    let places = places();
    let path = planted(&places);
    files::hard_link(&path, places.keys_dir.join("second-name")).unwrap();

    let error = refusal(read_owner_only_bounded(&path, CAP));

    assert!(
        matches!(error, OwnerOnlyReadError::HardLinked { links: 2, .. }),
        "{error:?}"
    );
}

#[test]
fn the_messages_name_the_path_and_never_a_byte_of_the_file() {
    let places = places();
    let path = planted(&places);
    assert!(set_permission_bits(&path, 0o644).unwrap());

    let error = refusal(read_owner_only_bounded(&path, CAP));

    let text = error.to_string();
    assert!(text.contains(path.to_str().unwrap()), "{text}");
    assert!(
        !text.contains(&String::from_utf8_lossy(PLANTED_KEY).into_owned()),
        "{text}"
    );
}

// ---- the create ----

fn mode_of(path: &Path) -> u32 {
    match fs::metadata(path) {
        Ok(metadata) => metadata.permissions().mode() & 0o7777,
        Err(error) => panic!("no metadata of {}: {error}", path.display()),
    }
}

#[test]
fn a_new_file_holds_the_bytes_at_mode_0600() {
    let places = places();
    let path = places.keys_dir.join("made");

    create_owner_only_file(&path, PLANTED_KEY).unwrap();

    assert_eq!(fs::read(&path).unwrap(), PLANTED_KEY);
    assert_eq!(mode_of(&path), 0o600);
    assert_eq!(
        read_owner_only_bounded(&path, CAP).unwrap().as_slice(),
        PLANTED_KEY
    );
}

#[test]
fn an_existing_file_is_never_replaced() {
    let places = places();
    let path = planted(&places);

    let error = create_owner_only_file(&path, b"other").unwrap_err();

    assert!(
        matches!(error, OwnerOnlyCreateError::Exists { .. }),
        "{error:?}"
    );
    assert_eq!(fs::read(&path).unwrap(), PLANTED_KEY);
}

#[test]
fn a_link_is_never_followed_also_a_dangling_one() {
    let places = places();
    let target = places.keys_dir.join("target");
    let link = places.keys_dir.join("link");
    test_files::symlink(&target, &link).unwrap();

    let error = create_owner_only_file(&link, b"secret").unwrap_err();

    assert!(
        matches!(error, OwnerOnlyCreateError::Exists { .. }),
        "{error:?}"
    );
    assert!(!target.exists(), "nothing was created through the link");
}

#[test]
fn a_missing_directory_is_a_create_error_and_leaves_nothing() {
    let places = places();
    let path = places.keys_dir.join("missing-directory").join("file");

    let error = create_owner_only_file(&path, b"secret").unwrap_err();

    assert!(
        matches!(error, OwnerOnlyCreateError::Create { .. }),
        "{error:?}"
    );
    assert!(!path.exists());
}
