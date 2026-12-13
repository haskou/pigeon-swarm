// SPDX-License-Identifier: AGPL-3.0-only
//! The open of a key file takes a path and nothing else: no caller passes a
//! flag, so no caller can drop `O_NOFOLLOW` or `O_NONBLOCK`.
use pigeon_fsio::key_file::open_no_follow;
use std::path::Path;

fn main() {
    let _ = open_no_follow(Path::new("operator.key"), 0);
}
