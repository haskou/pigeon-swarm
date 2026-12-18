// SPDX-License-Identifier: AGPL-3.0-only
//! The judge of the extended ACL over each kind the leaf can report, on every target.

use super::{AclRefusal, ExtendedAcl, judge_extended_acl};

#[test]
fn a_file_without_an_extended_acl_passes() {
    assert_eq!(judge_extended_acl(ExtendedAcl::Absent), Ok(()));
}

#[test]
fn deny_entries_alone_pass_like_the_deny_delete_of_a_home_folder() {
    assert_eq!(judge_extended_acl(ExtendedAcl::DenyOnly), Ok(()));
}

#[test]
fn an_allow_entry_is_refused_whatever_the_mode_bits_say() {
    assert_eq!(
        judge_extended_acl(ExtendedAcl::GrantsAccess),
        Err(AclRefusal::GrantsAccess)
    );
}

#[test]
fn an_extended_acl_that_cannot_be_read_is_refused() {
    assert_eq!(
        judge_extended_acl(ExtendedAcl::Unreadable),
        Err(AclRefusal::Unreadable)
    );
}
