// SPDX-License-Identifier: AGPL-3.0-only
//! The read of a file before its integrity check. That the check still refuses
//! a damaged file is a test of the start of a node
//! (`a_file_that_is_not_whole_closes_its_network_only_and_is_never_made_new`).

use std::{fs, io};

use super::read_through;

#[test]
fn the_file_is_read_to_its_last_byte() {
    let data = tempfile::tempdir().unwrap();
    let file = data.path().join("file");
    // Not a multiple of a page or of a buffer.
    let bytes = vec![0xa5; 3 * 65_536 + 7];
    fs::write(&file, &bytes).unwrap();

    let read = read_through(&file).unwrap();

    assert_eq!(read, u64::try_from(bytes.len()).unwrap());
}

#[test]
fn a_file_that_is_not_there_is_an_error_of_the_read() {
    let data = tempfile::tempdir().unwrap();
    let read = read_through(&data.path().join("absent"));
    assert_eq!(read.unwrap_err().kind(), io::ErrorKind::NotFound);
}
