// SPDX-License-Identifier: AGPL-3.0-only
//! The operator key file against a real file system: every refusal of the
//! reader and of the host create, the rule that the file lies outside the data
//! directory, and the key that reaches the locked block unchanged.

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use pigeon_test_support::files;
use rustix::{fs::Mode, process::umask};

use super::{create_as, read_as, read_block};
use crate::data_dir::linux::effective_user;
use crate::data_dir::set_permission_bits;
use crate::key_files::operator_key::{
    OPERATOR_KEY_LEN, OperatorKeyFileError, create_operator_key_file, read_operator_key,
};
use crate::key_files::test_places::{
    PLANTED_KEY, Places, leaks_the_planted_key, make_fifo, names, places, plant,
    returns_without_blocking,
};
use crate::locked_memory::LockedBytes;
use pigeon_fsio::test_files;

fn user() -> u32 {
    effective_user()
}

/// The planted key written as a valid operator key file in `keys`.
fn key_file(places: &Places) -> PathBuf {
    let path = places.keys_dir.join("operator.key");
    plant(&path, PLANTED_KEY, 0o600);
    path
}

fn read(
    key: &Path,
    places: &Places,
) -> Result<LockedBytes<OPERATOR_KEY_LEN>, OperatorKeyFileError> {
    read_as(key, &places.data_dir, user())
}

fn refusal(
    result: Result<LockedBytes<OPERATOR_KEY_LEN>, OperatorKeyFileError>,
) -> OperatorKeyFileError {
    result
        .map(|_| ())
        .expect_err("the key file must be refused")
}

fn block_of(bytes: &[u8; 32]) -> LockedBytes<OPERATOR_KEY_LEN> {
    let mut block = LockedBytes::<OPERATOR_KEY_LEN>::zeroed();
    block.bytes_mut().copy_from_slice(bytes);
    block
}

// ---- the key that is read ----

#[test]
fn a_valid_key_file_reaches_the_locked_block_unchanged() {
    let places = places();
    let key = key_file(&places);

    let block = read(&key, &places).unwrap();

    assert_eq!(block.bytes(), PLANTED_KEY);
}

#[test]
fn a_read_only_key_file_is_accepted() {
    let places = places();
    let key = key_file(&places);
    assert!(set_permission_bits(&key, 0o400).unwrap());

    assert_eq!(read(&key, &places).unwrap().bytes(), PLANTED_KEY);
}

#[test]
fn the_public_reader_reads_as_the_node_user() {
    let places = places();
    let key = key_file(&places);

    let block = read_operator_key(&key, &places.data_dir).unwrap();

    assert_eq!(block.bytes(), PLANTED_KEY);
}

#[test]
fn an_all_zero_key_is_not_refused_here() {
    let places = places();
    let key = places.keys_dir.join("operator.key");
    plant(&key, &[0_u8; 32], 0o600);

    assert_eq!(read(&key, &places).unwrap().bytes(), &[0_u8; 32]);
}

#[test]
fn a_key_path_with_a_symlinked_directory_is_resolved_once_and_read() {
    let places = places();
    key_file(&places);
    let alias = places.root.join("alias");
    test_files::symlink(&places.keys_dir, &alias).unwrap();

    let block = read(&alias.join("operator.key"), &places).unwrap();

    assert_eq!(block.bytes(), PLANTED_KEY);
}

// ---- the descriptor ----

#[test]
fn a_symbolic_link_as_the_key_file_is_refused() {
    let places = places();
    let real = key_file(&places);
    let link = places.keys_dir.join("link.key");
    test_files::symlink(&real, &link).unwrap();

    let error = refusal(read(&link, &places));

    assert!(
        matches!(error, OperatorKeyFileError::Symlink { .. }),
        "{error:?}"
    );
}

#[test]
fn a_dangling_symbolic_link_is_a_link_and_not_a_missing_file() {
    let places = places();
    let link = places.keys_dir.join("link.key");
    test_files::symlink(places.keys_dir.join("nothing"), &link).unwrap();

    let error = refusal(read(&link, &places));

    assert!(
        matches!(error, OperatorKeyFileError::Symlink { .. }),
        "{error:?}"
    );
}

#[test]
fn a_pipe_is_refused_without_blocking() {
    let places = places();
    let pipe = places.keys_dir.join("operator.key");
    make_fifo(&pipe);
    let data_dir = places.data_dir.clone();

    let result = returns_without_blocking(move || read_as(&pipe, &data_dir, user()));

    let error = refusal(result);
    assert!(
        matches!(error, OperatorKeyFileError::NotRegular { .. }),
        "{error:?}"
    );
}

#[test]
fn a_directory_is_not_a_key_file() {
    let places = places();
    let folder = places.keys_dir.join("operator.key");
    files::create_dir(&folder).unwrap();

    let error = refusal(read(&folder, &places));

    assert!(
        matches!(error, OperatorKeyFileError::NotRegular { .. }),
        "{error:?}"
    );
}

#[test]
fn a_file_with_a_group_bit_or_an_other_bit_is_refused() {
    for bit in [0o040, 0o004] {
        let places = places();
        let key = key_file(&places);
        assert!(set_permission_bits(&key, 0o600 | bit).unwrap());

        let error = refusal(read(&key, &places));

        assert!(
            matches!(&error, OperatorKeyFileError::OpenToOthers { mode, .. } if *mode == 0o600 | bit),
            "{bit:o}: {error:?}"
        );
    }
}

#[test]
fn a_file_of_another_user_is_refused() {
    let places = places();
    let key = key_file(&places);

    let error = refusal(read_as(&key, &places.data_dir, user() + 1));

    assert!(
        matches!(&error, OperatorKeyFileError::NotOwned { owner, user: found, .. } if *owner == user() && *found == user() + 1),
        "{error:?}"
    );
}

#[test]
fn a_second_hard_link_is_refused() {
    let places = places();
    let key = key_file(&places);
    files::hard_link(&key, places.keys_dir.join("second.key")).unwrap();

    let error = refusal(read(&key, &places));

    assert!(
        matches!(error, OperatorKeyFileError::HardLinked { links: 2, .. }),
        "{error:?}"
    );
}

#[test]
fn every_length_but_32_is_refused_and_names_the_length_found() {
    for len in [0_usize, 1, 31, 33, 64, 4096] {
        let places = places();
        let key = places.keys_dir.join("operator.key");
        plant(&key, &vec![b'K'; len], 0o600);

        let error = refusal(read(&key, &places));

        assert!(
            matches!(&error, OperatorKeyFileError::WrongLength { len: found, .. } if *found == len as u64),
            "{len}: {error:?}"
        );
    }
}

#[test]
fn a_33rd_byte_that_appears_after_the_length_was_judged_is_refused() {
    let places = places();
    let key = places.keys_dir.join("operator.key");
    plant(&key, &[b'K'; 33], 0o600);
    let mut opened = pigeon_fsio::key_file::open_no_follow(&key).unwrap();

    let error = read_block(&key, &mut opened).map(|_| ()).unwrap_err();

    assert!(
        matches!(error, OperatorKeyFileError::WrongLength { len: 33, .. }),
        "{error:?}"
    );
}

#[test]
fn a_file_that_ends_before_32_bytes_after_the_length_was_judged_is_a_read_error() {
    let places = places();
    let key = places.keys_dir.join("operator.key");
    plant(&key, &[b'K'; 31], 0o600);
    let mut opened = pigeon_fsio::key_file::open_no_follow(&key).unwrap();

    let error = read_block(&key, &mut opened).map(|_| ()).unwrap_err();

    assert!(
        matches!(error, OperatorKeyFileError::Read { .. }),
        "{error:?}"
    );
}

#[test]
fn a_missing_file_says_so_and_names_the_setting() {
    let places = places();

    let error = refusal(read(&places.keys_dir.join("operator.key"), &places));

    assert!(
        matches!(error, OperatorKeyFileError::Missing { .. }),
        "{error:?}"
    );
    let message = error.to_string();
    assert!(message.contains("--operator-key-file"), "{message}");
    assert!(message.contains("operator-key create"), "{message}");
}

#[test]
fn a_file_nobody_may_read_is_an_error_and_not_a_missing_file() {
    let places = places();
    let key = key_file(&places);
    assert!(set_permission_bits(&key, 0o000).unwrap());

    let error = refusal(read(&key, &places));

    assert!(
        matches!(error, OperatorKeyFileError::Open { .. }),
        "{error:?}"
    );
}

#[test]
fn a_path_below_a_file_is_an_error_and_not_a_missing_file() {
    let places = places();
    let plain = key_file(&places);

    let error = refusal(read(&plain.join("below.key"), &places));

    assert!(
        matches!(error, OperatorKeyFileError::Open { .. }),
        "{error:?}"
    );
}

#[test]
fn a_missing_directory_and_a_path_without_a_name_are_errors() {
    let places = places();

    let missing = refusal(read(&places.root.join("none/operator.key"), &places));
    let nameless = refusal(read(&places.keys_dir.join(".."), &places));
    let root = refusal(read(Path::new("/"), &places));

    assert!(
        matches!(missing, OperatorKeyFileError::ParentUnresolved { .. }),
        "{missing:?}"
    );
    assert!(
        matches!(nameless, OperatorKeyFileError::NoName { .. }),
        "{nameless:?}"
    );
    assert!(
        matches!(root, OperatorKeyFileError::NoName { .. }),
        "{root:?}"
    );
}

// ---- the parent chain ----

#[test]
fn a_writable_directory_without_the_sticky_bit_is_refused_and_a_sticky_one_is_accepted() {
    let places = places();
    let key = key_file(&places);
    assert!(set_permission_bits(&places.keys_dir, 0o770).unwrap());

    let refused = refusal(read(&key, &places));
    assert!(set_permission_bits(&places.keys_dir, 0o1770).unwrap());
    let accepted = read(&key, &places);

    assert!(
        matches!(&refused, OperatorKeyFileError::UnsafeAncestor { ancestor, .. } if ancestor == &places.keys_dir),
        "{refused:?}"
    );
    assert_eq!(accepted.unwrap().bytes(), PLANTED_KEY);
}

#[test]
fn an_ancestor_that_the_node_user_does_not_own_is_refused_unless_root_owns_it() {
    let places = places();
    let key = key_file(&places);

    let error = refusal(read_as(&key, &places.data_dir, user() + 1));

    // The file is judged first: the file of the real user is another user's.
    assert!(
        matches!(error, OperatorKeyFileError::NotOwned { .. }),
        "{error:?}"
    );
    let ancestors = crate::data_dir::linux::check_ancestors(&key, user() + 1);
    assert!(ancestors.is_err());
    assert!(crate::data_dir::linux::check_ancestors(&key, user()).is_ok());
}

// ---- rule 2: outside the data directory ----

#[test]
fn a_key_file_inside_the_data_directory_is_refused() {
    let places = places();
    let inside = places.data_dir.join("operator.key");
    plant(&inside, PLANTED_KEY, 0o600);

    let error = refusal(read(&inside, &places));

    assert!(
        matches!(error, OperatorKeyFileError::InsideDataDir { .. }),
        "{error:?}"
    );
}

#[test]
fn a_key_file_in_a_subdirectory_of_the_data_directory_is_refused() {
    let places = places();
    let nested = places.data_dir.join("a/b");
    files::create_dir_all(&nested).unwrap();
    let inside = nested.join("operator.key");
    plant(&inside, PLANTED_KEY, 0o600);

    let error = refusal(read(&inside, &places));

    assert!(
        matches!(error, OperatorKeyFileError::InsideDataDir { .. }),
        "{error:?}"
    );
}

#[test]
fn a_key_file_reached_through_a_symlinked_directory_into_the_data_directory_is_refused() {
    let places = places();
    plant(&places.data_dir.join("operator.key"), PLANTED_KEY, 0o600);
    let alias = places.root.join("alias");
    test_files::symlink(&places.data_dir, &alias).unwrap();

    let error = refusal(read(&alias.join("operator.key"), &places));

    assert!(
        matches!(error, OperatorKeyFileError::InsideDataDir { .. }),
        "{error:?}"
    );
}

#[test]
fn a_key_file_inside_a_data_directory_that_is_itself_a_symlink_is_refused() {
    let places = places();
    let inside = places.data_dir.join("operator.key");
    plant(&inside, PLANTED_KEY, 0o600);
    let alias = places.root.join("data-alias");
    test_files::symlink(&places.data_dir, &alias).unwrap();

    let error = refusal(read_as(&inside, &alias, user()));

    assert!(
        matches!(error, OperatorKeyFileError::InsideDataDir { .. }),
        "{error:?}"
    );
}

#[test]
fn a_sibling_whose_name_starts_with_the_data_directory_name_is_outside() {
    let places = places();
    let sibling = places.root.join("data2");
    files::create_dir(&sibling).unwrap();
    assert!(set_permission_bits(&sibling, 0o700).unwrap());
    let key = sibling.join("operator.key");
    plant(&key, PLANTED_KEY, 0o600);

    assert_eq!(read(&key, &places).unwrap().bytes(), PLANTED_KEY);
}

#[test]
fn a_data_directory_that_is_not_there_holds_nothing() {
    let places = places();
    let key = key_file(&places);

    let block = read_as(&key, &places.root.join("not-yet-made"), user()).unwrap();

    assert_eq!(block.bytes(), PLANTED_KEY);
}

#[test]
fn a_data_directory_that_cannot_be_resolved_for_another_reason_refuses_the_key() {
    let places = places();
    let key = key_file(&places);
    let below_a_file = key.join("data");

    let error = refusal(read_as(&key, &below_a_file, user()));

    assert!(
        matches!(error, OperatorKeyFileError::DataDirUnresolved { .. }),
        "{error:?}"
    );
}

// ---- the host create ----

#[test]
fn the_host_create_writes_the_key_with_mode_0600_and_it_reads_back() {
    let places = places();
    let path = places.keys_dir.join("operator.key");

    create_operator_key_file(&path, &places.data_dir, &block_of(PLANTED_KEY)).unwrap();

    assert_eq!(fs::read(&path).unwrap(), PLANTED_KEY);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(names(&places.keys_dir), ["operator.key"]);
    assert_eq!(read(&path, &places).unwrap().bytes(), PLANTED_KEY);
}

#[test]
fn the_host_create_makes_mode_0600_under_any_umask() {
    for mask in [0o000, 0o077, 0o277] {
        let places = places();
        let path = places.keys_dir.join("operator.key");
        // The umask is process-wide. Safe here because nextest runs every test
        // in its own process; it is restored before any assert.
        let previous = umask(Mode::from_raw_mode(mask));
        let created = create_operator_key_file(&path, &places.data_dir, &block_of(PLANTED_KEY));
        umask(previous);

        created.unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().mode() & 0o7777,
            0o600,
            "umask {mask:o}"
        );
    }
}

#[test]
fn the_host_create_refuses_an_existing_file_and_leaves_it_unchanged() {
    let places = places();
    let path = places.keys_dir.join("operator.key");
    plant(&path, b"someone else's key, 32 bytes long!", 0o600);

    let error = create_as(&path, &places.data_dir, &block_of(PLANTED_KEY), user()).unwrap_err();

    assert!(
        matches!(error, OperatorKeyFileError::Exists { .. }),
        "{error:?}"
    );
    assert_eq!(
        fs::read(&path).unwrap(),
        b"someone else's key, 32 bytes long!"
    );
    assert_eq!(names(&places.keys_dir), ["operator.key"]);
}

#[test]
fn the_host_create_over_a_dangling_link_creates_nothing_through_it() {
    let places = places();
    let target = places.keys_dir.join("target.key");
    let link = places.keys_dir.join("operator.key");
    test_files::symlink(&target, &link).unwrap();

    let error = create_as(&link, &places.data_dir, &block_of(PLANTED_KEY), user()).unwrap_err();

    assert!(
        matches!(error, OperatorKeyFileError::Exists { .. }),
        "{error:?}"
    );
    assert!(!target.exists());
    assert_eq!(names(&places.keys_dir), ["operator.key"]);
}

#[test]
fn the_host_create_over_a_link_to_a_file_leaves_that_file_unchanged() {
    let places = places();
    let real = places.keys_dir.join("real.key");
    plant(&real, b"left as it is", 0o600);
    let link = places.keys_dir.join("operator.key");
    test_files::symlink(&real, &link).unwrap();

    let error = create_as(&link, &places.data_dir, &block_of(PLANTED_KEY), user()).unwrap_err();

    assert!(
        matches!(error, OperatorKeyFileError::Exists { .. }),
        "{error:?}"
    );
    assert_eq!(fs::read(&real).unwrap(), b"left as it is");
}

#[test]
fn the_host_create_inside_the_data_directory_is_refused_and_creates_nothing() {
    let places = places();
    let path = places.data_dir.join("operator.key");

    let error = create_as(&path, &places.data_dir, &block_of(PLANTED_KEY), user()).unwrap_err();

    assert!(
        matches!(error, OperatorKeyFileError::InsideDataDir { .. }),
        "{error:?}"
    );
    assert_eq!(names(&places.data_dir), Vec::<String>::new());
}

#[test]
fn the_host_create_in_a_writable_directory_without_the_sticky_bit_is_refused() {
    let places = places();
    assert!(set_permission_bits(&places.keys_dir, 0o770).unwrap());
    let path = places.keys_dir.join("operator.key");

    let error = create_as(&path, &places.data_dir, &block_of(PLANTED_KEY), user()).unwrap_err();

    assert!(
        matches!(error, OperatorKeyFileError::UnsafeAncestor { .. }),
        "{error:?}"
    );
    assert_eq!(names(&places.keys_dir), Vec::<String>::new());
}

#[test]
fn the_host_create_that_cannot_sync_its_directory_leaves_no_file() {
    let places = places();
    let path = places.keys_dir.join("operator.key");
    // Write and search, no read: the create works, the sync cannot open the
    // directory, and the new file must not stay.
    assert!(set_permission_bits(&places.keys_dir, 0o300).unwrap());

    let created = create_as(&path, &places.data_dir, &block_of(PLANTED_KEY), user());
    assert!(set_permission_bits(&places.keys_dir, 0o700).unwrap());

    assert!(
        matches!(created, Err(OperatorKeyFileError::Create { .. })),
        "{created:?}"
    );
    assert_eq!(names(&places.keys_dir), Vec::<String>::new());
}

#[test]
fn the_host_create_takes_no_lock_of_the_data_directory() {
    let places = places();
    let (_directory, _lock) = crate::data_dir::prepare_locked(&places.data_dir).unwrap();
    let path = places.keys_dir.join("operator.key");

    create_operator_key_file(&path, &places.data_dir, &block_of(PLANTED_KEY)).unwrap();

    assert!(path.exists());
}

// ---- errors name the path and the fix and carry no key bytes ----

#[test]
fn a_refused_file_that_holds_the_key_names_the_path_and_leaks_no_byte_of_it() {
    let places = places();
    let key = key_file(&places);
    let mut refusals = Vec::new();
    assert!(set_permission_bits(&key, 0o644).unwrap());
    refusals.push(refusal(read(&key, &places)));
    assert!(set_permission_bits(&key, 0o600).unwrap());
    files::hard_link(&key, places.keys_dir.join("second.key")).unwrap();
    refusals.push(refusal(read(&key, &places)));
    let inside = places.data_dir.join("operator.key");
    plant(&inside, PLANTED_KEY, 0o600);
    refusals.push(refusal(read(&inside, &places)));
    let long = places.keys_dir.join("long.key");
    plant(&long, &[PLANTED_KEY.as_slice(), b"!"].concat(), 0o600);
    refusals.push(refusal(read(&long, &places)));

    for error in &refusals {
        for text in [
            error.to_string(),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            assert!(!leaks_the_planted_key(&text), "{text}");
        }
        assert!(
            error
                .to_string()
                .contains(&places.root.display().to_string()),
            "{error}"
        );
    }
}
