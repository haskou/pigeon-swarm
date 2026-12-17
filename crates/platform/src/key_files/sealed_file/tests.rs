// SPDX-License-Identifier: AGPL-3.0-only
//! The reader of a sealed node key file against a real file system: each
//! refusal of the descriptor, "absent" for `ENOENT` only, the read cap, and the
//! create that tells a lost race from an absent file.
#![cfg(target_os = "linux")]

use std::io;
use std::path::Path;

use pigeon_test_support::files;

use super::{
    CreateNodeKeyError, CreatedOrRead, SEALED_FILE_READ_CAP, SealedFileError, after_create,
    create_node_key_or_read, read_node_proof, read_sealed_as, read_sealed_node_file,
};
use crate::data_dir::{DataDirLock, prepare_locked};
use crate::key_files::node_key::{NewNodeKey, NodeInstanceName, NodeKeyFile};
use crate::key_files::test_places::{make_fifo, names, places, plant, returns_without_blocking};
use crate::place_check::effective_user;
use pigeon_fsio::test_files;

const NAME: &str = "node-secret.public.v1";

fn locked() -> (crate::key_files::test_places::Places, DataDirLock) {
    let places = places();
    let (_directory, lock) = prepare_locked(&places.data_dir).unwrap();
    (places, lock)
}

fn file() -> NodeKeyFile {
    NodeKeyFile::NodeSecret(NodeInstanceName::public())
}

fn read(lock: &DataDirLock) -> Result<Option<Vec<u8>>, SealedFileError> {
    read_sealed_node_file(lock, &file())
}

fn error_of(result: Result<Option<Vec<u8>>, SealedFileError>) -> SealedFileError {
    result.expect_err("the sealed file must be refused")
}

// ---- the bytes ----

#[test]
fn a_sealed_file_is_read_whole() {
    let (places, lock) = locked();
    plant(&places.data_dir.join(NAME), &[7_u8; 63], 0o600);

    assert_eq!(read(&lock).unwrap(), Some(vec![7_u8; 63]));
}

#[test]
fn a_file_that_is_not_there_is_absent() {
    let (_places, lock) = locked();

    assert_eq!(read(&lock).unwrap(), None);
}

#[test]
fn the_longest_valid_file_is_read_whole_and_a_longer_one_is_cut_at_the_cap() {
    let (places, lock) = locked();
    let path = places.data_dir.join(NAME);
    plant(&path, &[1_u8; 318], 0o600);
    let longest = read(&lock).unwrap().unwrap();
    plant(&path, &[2_u8; 319], 0o600);
    let at_cap = read(&lock).unwrap().unwrap();
    plant(&path, &[3_u8; 320], 0o600);
    let over_cap = read(&lock).unwrap().unwrap();
    plant(&path, &vec![4_u8; 100_000], 0o600);
    let huge = read(&lock).unwrap().unwrap();

    assert_eq!(longest, vec![1_u8; 318]);
    assert_eq!(at_cap, vec![2_u8; 319]);
    assert_eq!(over_cap, vec![3_u8; SEALED_FILE_READ_CAP]);
    assert_eq!(huge.len(), SEALED_FILE_READ_CAP);
}

#[test]
fn each_kind_and_instance_reads_its_own_file_name() {
    let (places, lock) = locked();
    let hex = "0f".repeat(32);
    for (file, name) in [
        (file(), "node-secret.public.v1".to_owned()),
        (
            NodeKeyFile::Identity(NodeInstanceName::public()),
            "identity.public.v1".to_owned(),
        ),
        (
            NodeKeyFile::Pnet(NodeInstanceName::new(&hex).unwrap()),
            format!("pnet.{hex}.v1"),
        ),
    ] {
        plant(&places.data_dir.join(&name), name.as_bytes(), 0o600);

        let bytes = read_sealed_node_file(&lock, &file).unwrap();

        assert_eq!(bytes, Some(name.into_bytes()));
    }
}

// ---- the descriptor ----

#[test]
fn a_link_is_an_error_also_when_it_dangles() {
    let (places, lock) = locked();
    let link = places.data_dir.join(NAME);
    test_files::symlink(places.root.join("nothing"), &link).unwrap();
    let dangling = error_of(read(&lock));
    files::remove_file(&link).unwrap();
    plant(&places.root.join("real"), &[1_u8; 63], 0o600);
    test_files::symlink(places.root.join("real"), &link).unwrap();
    let live = error_of(read(&lock));

    assert!(
        matches!(dangling, SealedFileError::Symlink { .. }),
        "{dangling:?}"
    );
    assert!(matches!(live, SealedFileError::Symlink { .. }), "{live:?}");
}

#[test]
fn a_pipe_and_a_directory_are_not_regular_files_and_a_pipe_does_not_block() {
    let places = places();
    make_fifo(&places.keys_dir.join("pipe"));
    files::create_dir(places.keys_dir.join("folder")).unwrap();
    let pipe = places.keys_dir.join("pipe");
    let folder = places.keys_dir.join("folder");

    let pipe = returns_without_blocking(move || read_sealed_as(&pipe, effective_user()));
    let folder = read_sealed_as(&folder, effective_user());

    for result in [pipe, folder] {
        let error = error_of(result);
        assert!(
            matches!(error, SealedFileError::NotRegular { .. }),
            "{error:?}"
        );
    }
}

#[test]
fn a_group_bit_or_an_other_bit_is_refused() {
    let (places, lock) = locked();
    let path = places.data_dir.join(NAME);
    for bit in [0o040, 0o004] {
        plant(&path, &[1_u8; 63], 0o600 | bit);

        let error = error_of(read(&lock));

        assert!(
            matches!(&error, SealedFileError::OpenToOthers { mode, .. } if *mode == 0o600 | bit),
            "{bit:o}: {error:?}"
        );
    }
}

#[test]
fn a_file_of_another_user_is_refused() {
    let places = places();
    let path = places.keys_dir.join(NAME);
    plant(&path, &[1_u8; 63], 0o600);

    let error = error_of(read_sealed_as(&path, effective_user() + 1));

    assert!(
        matches!(&error, SealedFileError::NotOwned { owner, user, .. } if *owner == effective_user() && *user == effective_user() + 1),
        "{error:?}"
    );
}

#[test]
fn a_second_hard_link_is_refused() {
    let (places, lock) = locked();
    let path = places.data_dir.join(NAME);
    plant(&path, &[1_u8; 63], 0o600);
    files::hard_link(&path, places.root.join("second")).unwrap();

    let error = error_of(read(&lock));

    assert!(
        matches!(error, SealedFileError::HardLinked { links: 2, .. }),
        "{error:?}"
    );
}

#[test]
fn a_file_nobody_may_read_is_an_error_and_not_absent() {
    let (places, lock) = locked();
    plant(&places.data_dir.join(NAME), &[1_u8; 63], 0o000);

    let error = error_of(read(&lock));

    assert!(matches!(error, SealedFileError::Open { .. }), "{error:?}");
}

#[test]
fn a_path_below_a_file_is_an_error_and_not_absent() {
    let places = places();
    let plain = places.keys_dir.join("plain");
    plant(&plain, b"x", 0o600);

    let error = error_of(read_sealed_as(&plain.join(NAME), effective_user()));

    assert!(matches!(error, SealedFileError::Open { .. }), "{error:?}");
}

#[test]
fn the_reader_changes_nothing_in_the_directory() {
    let (places, lock) = locked();
    plant(&places.data_dir.join(NAME), &[1_u8; 63], 0o600);
    let before = names(&places.data_dir);

    drop(read(&lock).unwrap());

    assert_eq!(names(&places.data_dir), before);
}

// ---- the proof file: the same checks, its own cap ----

const PROOF_NAME: &str = "node-proof.public.v1";

#[test]
fn a_proof_file_is_read_whole_and_a_missing_one_is_absent() {
    let (places, lock) = locked();
    assert_eq!(read_node_proof(&lock).unwrap(), None);

    plant(&places.data_dir.join(PROOF_NAME), &[9_u8; 9], 0o600);

    assert_eq!(read_node_proof(&lock).unwrap(), Some(vec![9_u8; 9]));
}

#[test]
fn a_proof_file_longer_than_nine_bytes_is_cut_at_ten() {
    let (places, lock) = locked();
    let path = places.data_dir.join(PROOF_NAME);
    plant(&path, &[1_u8; 10], 0o600);
    let ten = read_node_proof(&lock).unwrap().unwrap();
    plant(&path, &[2_u8; 11], 0o600);
    let eleven = read_node_proof(&lock).unwrap().unwrap();
    plant(&path, &vec![3_u8; 100_000], 0o600);
    let huge = read_node_proof(&lock).unwrap().unwrap();

    assert_eq!(ten, vec![1_u8; 10]);
    assert_eq!(eleven, vec![2_u8; 10]);
    assert_eq!(huge, vec![3_u8; 10]);
}

#[test]
fn a_proof_file_open_to_others_or_with_a_second_name_is_refused() {
    let (places, lock) = locked();
    let path = places.data_dir.join(PROOF_NAME);
    plant(&path, &[9_u8; 9], 0o644);
    let open = error_of(read_node_proof(&lock));
    assert!(
        matches!(open, SealedFileError::OpenToOthers { .. }),
        "{open:?}"
    );

    plant(&path, &[9_u8; 9], 0o600);
    files::hard_link(&path, places.data_dir.join("second-name")).unwrap();
    let linked = error_of(read_node_proof(&lock));
    assert!(
        matches!(linked, SealedFileError::HardLinked { .. }),
        "{linked:?}"
    );
}

// ---- the create that reads again once ----

fn new_key() -> NewNodeKey {
    NewNodeKey::Identity(NodeInstanceName::public())
}

#[test]
fn a_create_over_nothing_creates_and_reads_nothing() {
    let (places, mut lock) = locked();

    let outcome = create_node_key_or_read(&mut lock, &new_key(), &[5_u8; 63]).unwrap();

    assert_eq!(outcome, CreatedOrRead::Created);
    assert_eq!(
        std::fs::read(places.data_dir.join("identity.public.v1")).unwrap(),
        [5_u8; 63]
    );
}

#[test]
fn a_lost_race_reads_what_is_there_and_leaves_it() {
    let (places, mut lock) = locked();
    plant(
        &places.data_dir.join("identity.public.v1"),
        &[6_u8; 63],
        0o600,
    );

    let outcome = create_node_key_or_read(&mut lock, &new_key(), &[5_u8; 63]).unwrap();

    assert_eq!(outcome, CreatedOrRead::Existing(vec![6_u8; 63]));
    assert_eq!(
        std::fs::read(places.data_dir.join("identity.public.v1")).unwrap(),
        [6_u8; 63]
    );
}

#[test]
fn an_existing_file_that_cannot_be_read_is_the_read_error() {
    let (places, mut lock) = locked();
    plant(
        &places.data_dir.join("identity.public.v1"),
        &[6_u8; 63],
        0o644,
    );

    let error = create_node_key_or_read(&mut lock, &new_key(), &[5_u8; 63]).unwrap_err();

    assert!(
        matches!(
            error,
            CreateNodeKeyError::Read(SealedFileError::OpenToOthers { .. })
        ),
        "{error:?}"
    );
}

#[test]
fn a_dangling_link_at_the_name_is_an_error_and_creates_nothing_through_it() {
    let (places, mut lock) = locked();
    let target = places.root.join("target");
    test_files::symlink(&target, places.data_dir.join("identity.public.v1")).unwrap();

    let error = create_node_key_or_read(&mut lock, &new_key(), &[5_u8; 63]).unwrap_err();

    assert!(
        matches!(
            error,
            CreateNodeKeyError::Read(SealedFileError::Symlink { .. })
        ),
        "{error:?}"
    );
    assert!(!target.exists());
}

#[test]
fn a_file_that_existed_and_is_absent_at_the_second_read_is_one_error_and_no_loop() {
    let reads = std::cell::Cell::new(0_u32);
    let exists = Err(io::Error::from(io::ErrorKind::AlreadyExists));

    let outcome = after_create(Path::new("/data/identity.public.v1"), exists, || {
        reads.set(reads.get() + 1);
        Ok(None)
    });

    assert!(
        matches!(&outcome, Err(CreateNodeKeyError::Vanished { path }) if path == Path::new("/data/identity.public.v1")),
        "{outcome:?}"
    );
    assert_eq!(reads.get(), 1);
}

#[test]
fn a_create_that_fails_for_another_reason_is_not_read_again() {
    let denied = Err(io::Error::from(io::ErrorKind::PermissionDenied));

    let outcome = after_create(Path::new("/data/identity.public.v1"), denied, || {
        panic!("the file must not be read after another failure")
    });

    assert!(
        matches!(outcome, Err(CreateNodeKeyError::Create { .. })),
        "{outcome:?}"
    );
}

#[test]
fn a_created_file_is_not_read_again() {
    let outcome = after_create(Path::new("/data/identity.public.v1"), Ok(()), || {
        panic!("a created file is not read")
    });

    assert!(matches!(outcome, Ok(CreatedOrRead::Created)), "{outcome:?}");
}
