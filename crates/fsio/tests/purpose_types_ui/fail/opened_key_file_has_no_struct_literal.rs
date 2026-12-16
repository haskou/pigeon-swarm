// SPDX-License-Identifier: AGPL-3.0-only
//! An opened key file (made only by `key_file::open_no_follow`) is never built by hand: it cannot wrap a descriptor that was opened some other way.
use pigeon_fsio::key_file::OpenedKeyFile;

fn main() {
    let _forged = OpenedKeyFile {};
}
