// SPDX-License-Identifier: AGPL-3.0-only
//! The fold of the entry tags and the reading of a failed read, on every target. The tag and
//! `errno` values are literals of the macOS headers (`sys/acl.h`, `sys/errno.h`), so a wrong
//! constant in the crate is seen here.

use std::cell::Cell;

use super::*;

/// `ACL_EXTENDED_ALLOW`.
const ALLOW: i32 = 1;
/// `ACL_EXTENDED_DENY`.
const DENY: i32 = 2;
/// `ACL_UNDEFINED_TAG`.
const UNDEFINED: i32 = 0;

fn tags(values: &[i32]) -> Vec<Result<i32, AclError>> {
    values.iter().copied().map(Ok).collect()
}

#[test]
fn an_acl_without_entries_reads_no_extended_acl() {
    assert_eq!(verdict_of_tags(tags(&[])), Ok(AclVerdict::NoExtendedAcl));
}

#[test]
fn deny_entries_alone_read_deny_only() {
    assert_eq!(verdict_of_tags(tags(&[DENY])), Ok(AclVerdict::DenyOnly));
    assert_eq!(
        verdict_of_tags(tags(&[DENY, DENY, DENY])),
        Ok(AclVerdict::DenyOnly)
    );
}

#[test]
fn one_allow_entry_reads_grants_access() {
    assert_eq!(
        verdict_of_tags(tags(&[ALLOW])),
        Ok(AclVerdict::GrantsAccess)
    );
}

#[test]
fn an_allow_entry_after_deny_entries_reads_grants_access() {
    assert_eq!(
        verdict_of_tags(tags(&[DENY, DENY, ALLOW])),
        Ok(AclVerdict::GrantsAccess)
    );
    assert_eq!(
        verdict_of_tags(tags(&[ALLOW, DENY])),
        Ok(AclVerdict::GrantsAccess)
    );
}

#[test]
fn an_entry_of_an_undefined_or_unknown_tag_is_refused() {
    for unknown in [UNDEFINED, 3, -1, i32::MAX] {
        assert_eq!(
            verdict_of_tags(tags(&[unknown])),
            Err(AclError::UnknownTag(unknown)),
            "tag {unknown}"
        );
        assert_eq!(
            verdict_of_tags(tags(&[DENY, unknown])),
            Err(AclError::UnknownTag(unknown)),
            "tag {unknown} after a deny entry"
        );
    }
}

#[test]
fn a_failed_entry_read_after_deny_entries_is_its_error_not_deny_only() {
    let entries = vec![Ok(DENY), Err(AclError::Os(5))];
    assert_eq!(verdict_of_tags(entries), Err(AclError::Os(5)));
    let first = vec![Err(AclError::Os(12)), Ok(DENY)];
    assert_eq!(verdict_of_tags(first), Err(AclError::Os(12)));
}

#[test]
fn up_to_the_header_maximum_of_128_deny_entries_read_deny_only() {
    assert_eq!(
        verdict_of_tags(tags(&[DENY; 127])),
        Ok(AclVerdict::DenyOnly)
    );
    assert_eq!(
        verdict_of_tags(tags(&[DENY; 128])),
        Ok(AclVerdict::DenyOnly)
    );
}

#[test]
fn one_entry_above_the_header_maximum_is_refused() {
    assert_eq!(
        verdict_of_tags(tags(&[DENY; 129])),
        Err(AclError::TooManyEntries)
    );
}

#[test]
fn an_allow_entry_at_the_last_place_within_the_bound_reads_grants_access() {
    let mut values = vec![DENY; 127];
    values.push(ALLOW);
    assert_eq!(verdict_of_tags(tags(&values)), Ok(AclVerdict::GrantsAccess));
}

#[test]
fn an_endless_entry_list_is_refused_after_one_item_past_the_bound() {
    let pulled = Cell::new(0_usize);
    let endless = std::iter::repeat_with(|| {
        pulled.set(pulled.get() + 1);
        Ok(DENY)
    });
    assert_eq!(verdict_of_tags(endless), Err(AclError::TooManyEntries));
    assert_eq!(pulled.get(), 129, "items pulled before the refusal");
}

#[test]
fn enoent_from_a_descriptor_read_means_no_extended_acl() {
    assert_eq!(verdict_of_failed_read(2), Ok(AclVerdict::NoExtendedAcl));
}

#[test]
fn every_other_errno_from_a_descriptor_read_is_an_error() {
    // EPERM, EIO, EACCES, EINVAL, ENOTSUP on macOS.
    for errno in [1, 5, 13, 22, 45, 0, -1] {
        assert_eq!(
            verdict_of_failed_read(errno),
            Err(AclError::Os(errno)),
            "errno {errno}"
        );
    }
}
