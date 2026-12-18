// SPDX-License-Identifier: AGPL-3.0-only
//! The one judge of the extended ACL for every owner-only check on macOS: the key files, the
//! descriptor of an opened file and the data directory with its ancestors and entries (ADR
//! 0008 section 2.10, threat model section 2.2). macOS checks an allow entry before the mode
//! bits, so a file of mode 0600 with one is not owner-only; deny entries take nothing away
//! from the owner and pass, as the `everyone deny delete` of a home folder must. An ACL that
//! cannot be read is refused. Linux keeps the mode bits: a POSIX ACL caps every named entry by
//! its mask, which `st_mode` reports as the group bits. The macOS reads, the clear and the
//! judge of the folder of a new file live in `macos`; the sites call them after their mode
//! checks.

/// What the extended ACL of one file or folder holds, as the leaf `pigeon-macos` read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtendedAcl {
    /// No extended ACL, or one without entries.
    Absent,
    /// Deny entries only.
    DenyOnly,
    /// At least one allow entry, for any principal, explicit or inherited.
    GrantsAccess,
    /// The ACL could not be read, or held an entry of an unknown kind or too many entries.
    Unreadable,
}

/// Why [`judge_extended_acl`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AclRefusal {
    /// An allow entry grants some principal access whatever the mode bits say.
    GrantsAccess,
    /// The ACL could not be read, so nothing proves the object owner-only.
    Unreadable,
}

/// Whether an extended ACL leaves a file or folder owner-only: no ACL and deny entries only
/// pass, an allow entry and an unreadable ACL are refused.
#[deny(clippy::wildcard_enum_match_arm)]
pub(crate) fn judge_extended_acl(acl: ExtendedAcl) -> Result<(), AclRefusal> {
    match acl {
        ExtendedAcl::Absent | ExtendedAcl::DenyOnly => Ok(()),
        ExtendedAcl::GrantsAccess => Err(AclRefusal::GrantsAccess),
        ExtendedAcl::Unreadable => Err(AclRefusal::Unreadable),
    }
}

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub(crate) use macos::{
    judge_descriptor, judge_path_no_follow, require_no_grant_on_folder_of, reset_extended_acl,
};

#[cfg(test)]
mod mac_tests;
#[cfg(test)]
mod pipe_mac_tests;
#[cfg(test)]
mod tests;
