// SPDX-License-Identifier: AGPL-3.0-only
//! The judge of the extended ACL over each kind the leaf can report, and the text of a refused
//! folder, on every target.

use std::path::PathBuf;

use super::{AclRefusal, ExtendedAcl, NewFileFolderRefused, judge_extended_acl};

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

/// The text for a new file whose folder was refused for `reason`.
fn new_file_text(reason: AclRefusal) -> String {
    NewFileFolderRefused {
        folder: PathBuf::from("/srv/shared"),
        reason,
    }
    .to_string()
}

#[test]
fn a_new_file_in_a_folder_whose_access_list_grants_access_is_refused_with_that_reason() {
    assert_eq!(
        new_file_text(AclRefusal::GrantsAccess),
        "no private file can be made here: the folder /srv/shared has an access list (extended \
         ACL) that may give access to others, whatever its mode says; use a private folder of your \
         own, or ask the administrator of this computer"
    );
}

#[test]
fn a_new_file_in_a_folder_whose_access_list_cannot_be_read_is_refused_with_that_reason() {
    assert_eq!(
        new_file_text(AclRefusal::Unreadable),
        "no private file can be made here: the access list (extended ACL) of the folder \
         /srv/shared could not be read, so nothing shows that others have no access; use a \
         private folder of your own, or ask the administrator of this computer"
    );
}
