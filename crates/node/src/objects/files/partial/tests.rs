// SPDX-License-Identifier: AGPL-3.0-only
//! The files of a pull: their length, who may read them, and what is refused in their place.

use std::{fs, num::NonZeroU64, os::unix::fs::symlink};

use pigeon_platform::{data_dir::private_tempdir, key_files::permission_bits};
use pigeon_proto::object_manifest::{BlockSize, TreeRoot};

use super::*;
use crate::objects::{OBJECTS_FOLDER, files::prepare_folder, test_support::object_file};

const ROOT: ObjectRoot = ObjectRoot::new([0x5a; 32]);
/// Three blocks, so a slot has two hashes.
const LENGTHS: [(&str, u64); 2] = [("blocks", 2 * 65_536 + 1), ("proofs", 3 * 64)];

fn manifest() -> ObjectManifest {
    let len = NonZeroU64::new(LENGTHS[0].1).unwrap();
    ObjectManifest::new(BlockSize::MIN, len, TreeRoot::new([7; 32]))
}

fn place() -> tempfile::TempDir {
    let place = private_tempdir().unwrap();
    prepare_folder(place.path()).unwrap();
    place
}

fn open(place: &tempfile::TempDir) -> Result<PartialFiles, ObjectStoreError> {
    PartialFiles::open(
        place.path(),
        &NodeInstanceName::public(),
        &ROOT,
        &manifest(),
    )
}

fn file(place: &tempfile::TempDir, kind: &str) -> PathBuf {
    object_file(place.path(), &NodeInstanceName::public(), &ROOT, kind)
}

#[test]
fn both_files_get_their_whole_length_for_the_owner_alone_and_keep_what_they_have() {
    let place = place();
    open(&place).unwrap();
    for (kind, len) in LENGTHS {
        let path = file(&place, kind);
        assert!(fs::read(&path).unwrap().iter().all(|byte| *byte == 0));
        assert_eq!(fs::metadata(&path).unwrap().len(), len, "{kind}");
        assert_eq!(permission_bits(&path).unwrap(), 0o600, "{kind}");
    }

    fs::write(file(&place, "blocks"), b"kept").unwrap();
    fs::write(file(&place, "proofs"), [9; 1_000]).unwrap();
    open(&place).unwrap();
    let blocks = fs::read(file(&place, "blocks")).unwrap();
    assert_eq!(
        (&blocks[..5], blocks.len() as u64),
        (&b"kept\0"[..], LENGTHS[0].1)
    );
    assert_eq!(fs::read(file(&place, "proofs")).unwrap(), [9; 192]);
}

#[test]
fn a_link_or_a_folder_in_the_place_of_a_file_is_refused_without_the_root_in_the_text() {
    for (kind, _) in LENGTHS {
        for is_link in [false, true] {
            let place = place();
            open(&place).unwrap();
            let path = file(&place, kind);
            fs::remove_file(&path).unwrap();
            let elsewhere = place.path().join("elsewhere");
            fs::write(&elsewhere, b"bytes").unwrap();
            if is_link {
                symlink(&elsewhere, &path).unwrap();
            } else {
                fs::create_dir(&path).unwrap();
            }

            let refused = open(&place).unwrap_err();

            let printed = pigeon_platform::error_chain::chain_text(&refused);
            assert!(!printed.contains("5a5a"), "{printed}");
            assert_eq!(fs::read(&elsewhere).unwrap(), b"bytes");
        }
    }
}

#[test]
fn names_that_cannot_be_kept_are_an_error() {
    let place = place();
    let files = open(&place).unwrap();
    files.sync_names().unwrap();
    fs::remove_dir_all(place.path().join(OBJECTS_FOLDER)).unwrap();
    assert!(files.sync_names().is_err());
}
