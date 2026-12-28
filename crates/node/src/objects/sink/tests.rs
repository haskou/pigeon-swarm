// SPDX-License-Identifier: AGPL-3.0-only
//! The disk of the node.

use std::fs;

use pigeon_platform::data_dir::private_tempdir;

use super::*;

#[test]
fn the_bytes_of_a_write_stand_at_their_place() {
    let place = private_tempdir().unwrap();
    let path = place.path().join("file");
    fs::write(&path, [1; 6]).unwrap();
    let file = File::options().write(true).open(&path).unwrap();
    let disk: &dyn PullDisk = &NodeDisk;
    disk.write(ObjectPart::Blocks, &file, &[7, 8], 3).unwrap();
    disk.sync(ObjectPart::Blocks, &file).unwrap();
    assert_eq!(fs::read(&path).unwrap(), [1, 1, 1, 7, 8, 1]);

    let read_only = File::open(&path).unwrap();
    assert!(disk.write(ObjectPart::Proofs, &read_only, &[7], 0).is_err());
}
