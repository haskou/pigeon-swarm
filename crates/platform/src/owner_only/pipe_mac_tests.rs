// SPDX-License-Identifier: AGPL-3.0-only
//! A password file given as a pipe (`--password-file /dev/fd/3`) on macOS: a pipe carries no
//! extended ACL, so the ACL arm of the owner-only judge never refuses one and only its mode
//! decides (macOS only, ignored: it runs on the Mac with `--run-ignored only`).
#![cfg(target_os = "macos")]

use std::fs::File;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;

use pigeon_macos::acl::{AclVerdict, extended_acl_of_descriptor};

use crate::key_files::owner_only_refusal;

#[test]
#[ignore = "reads the extended ACL of a real pipe; run on the Mac only"]
fn a_pipe_has_no_extended_acl_so_only_its_mode_decides() {
    let (reader, _writer) = std::io::pipe().expect("a pipe");
    let reader = File::from(OwnedFd::from(reader));
    assert_eq!(
        extended_acl_of_descriptor(reader.as_fd()),
        Ok(AclVerdict::NoExtendedAcl)
    );
    let mode = reader
        .metadata()
        .expect("the mode reads")
        .permissions()
        .mode();
    assert_eq!(
        owner_only_refusal(&reader)
            .expect("the mode reads")
            .is_none(),
        // No group or other bit: the low six bits of the mode are clear.
        mode.trailing_zeros() >= 6,
        "mode {mode:o}"
    );
}
