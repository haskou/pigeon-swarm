// SPDX-License-Identifier: AGPL-3.0-only
//! The macOS half of the judge: the reads of the leaf `pigeon-macos` mapped to
//! [`ExtendedAcl`] and judged, the judge of the folder of a new owner-only file and the
//! reset of the extended ACL of a file (ADR 0008 section 2.10). A new file inherits the
//! entries of its folder before its first byte, so the folder is judged before the create.

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::Path;

use pigeon_macos::acl::{
    AclError, AclVerdict, clear_extended_acl_of_descriptor, extended_acl_of_descriptor,
    extended_acl_of_path_no_follow,
};

use super::{AclRefusal, ExtendedAcl, NewFileFolderRefused, judge_extended_acl};

/// Why a file was not made owner-only again, because of its extended ACL.
#[derive(Debug, thiserror::Error)]
enum AclResetError {
    /// The answer of the leaf was not an `errno`, so no `io::Error` names it.
    #[error("the extended ACL of the file cannot be read")]
    Unreadable,
    /// After the reset nothing shows that the file is closed to other users.
    #[error(
        "the file may still be open to other users after its mode and its extended ACL were reset"
    )]
    StillOpen,
}

/// The answer of the leaf as the judge takes it: every error is [`ExtendedAcl::Unreadable`].
#[deny(clippy::wildcard_enum_match_arm)]
fn extended_acl_of(answer: Result<AclVerdict, AclError>) -> ExtendedAcl {
    match answer {
        Ok(AclVerdict::NoExtendedAcl) => ExtendedAcl::Absent,
        Ok(AclVerdict::DenyOnly) => ExtendedAcl::DenyOnly,
        Ok(AclVerdict::GrantsAccess) => ExtendedAcl::GrantsAccess,
        Err(
            AclError::Os(_)
            | AclError::UnknownTag(_)
            | AclError::TooManyEntries
            | AclError::PathHasNul,
        ) => ExtendedAcl::Unreadable,
    }
}

/// Judges the extended ACL of the file or folder open on `descriptor`.
pub(crate) fn judge_descriptor(descriptor: BorrowedFd<'_>) -> Result<(), AclRefusal> {
    judge_extended_acl(extended_acl_of(extended_acl_of_descriptor(descriptor)))
}

/// Judges the extended ACL of the object `path` names, a link itself when it is one.
pub(crate) fn judge_path_no_follow(path: &Path) -> Result<(), AclRefusal> {
    judge_extended_acl(extended_acl_of(extended_acl_of_path_no_follow(path)))
}

/// Refuses to make an owner-only file at `new_file` when its folder (resolved, as the create
/// resolves it) has an extended ACL that grants access or cannot be read.
///
/// # Errors
///
/// The folder cannot be resolved, or [`io::ErrorKind::PermissionDenied`] for its ACL.
pub(crate) fn require_no_grant_on_folder_of(new_file: &Path) -> io::Result<()> {
    let folder = new_file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let resolved = fs::canonicalize(folder)?;
    judge_path_no_follow(&resolved).map_err(|reason| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            NewFileFolderRefused {
                folder: resolved,
                reason,
            },
        )
    })
}

/// Removes every extended ACL entry of the file at `path`, whose mode the caller has just set
/// to `0600`, and checks the result on the same descriptor: mode and ACL are judged on the
/// file that was reset, never on whatever the path names a moment later.
///
/// # Errors
///
/// The open, the reset or the check failed, or nothing shows that the file is closed to
/// other users.
pub(crate) fn reset_extended_acl(path: &Path) -> io::Result<()> {
    let file = File::open(path)?;
    clear_extended_acl_of_descriptor(file.as_fd()).map_err(io_error_of)?;
    if crate::key_files::owner_only_refusal(&file)?.is_none() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            AclResetError::StillOpen,
        ))
    }
}

/// The `io::Error` of a failed ACL call: its `errno` when it has one.
#[deny(clippy::wildcard_enum_match_arm)]
fn io_error_of(error: AclError) -> io::Error {
    match error {
        AclError::Os(errno) => io::Error::from_raw_os_error(errno),
        AclError::UnknownTag(_) | AclError::TooManyEntries | AclError::PathHasNul => {
            io::Error::other(AclResetError::Unreadable)
        }
    }
}
