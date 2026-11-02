// SPDX-License-Identifier: AGPL-3.0-only
//! The judgement of owner-only access, on planted access-control lists.

use super::{
    AccessEntry, Dacl, MalformedSid, ObjectKind, ObjectSecurity, Refusal, Sid, Verdict, judge,
    owner_only_sddl,
};

/// A well-formed SID `S-1-5-21-<subauthority>`: revision 1, authority 5, two
/// sub-authorities (21 and `subauthority`).
fn user(subauthority: u32) -> Sid {
    let mut bytes = vec![1, 2, 0, 0, 0, 0, 0, 5];
    bytes.extend_from_slice(&21_u32.to_le_bytes());
    bytes.extend_from_slice(&subauthority.to_le_bytes());
    Sid::from_bytes(&bytes).unwrap()
}

/// `S-1-1-0`, "Everyone".
fn everyone() -> Sid {
    let mut bytes = vec![1, 1, 0, 0, 0, 0, 0, 1];
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    Sid::from_bytes(&bytes).unwrap()
}

fn allow(trustee: Sid) -> AccessEntry {
    AccessEntry::Allow { trustee }
}

fn deny(trustee: Sid) -> AccessEntry {
    AccessEntry::Deny { trustee }
}

fn security(owner: Sid, protected: bool, entries: Vec<AccessEntry>) -> ObjectSecurity {
    ObjectSecurity {
        owner,
        dacl: Some(Dacl { protected, entries }),
    }
}

fn verdict(object: &ObjectSecurity) -> Verdict {
    judge(object, &user(1001))
}

#[test]
fn a_protected_list_that_grants_only_the_owner_is_owner_only() {
    let object = security(user(1001), true, vec![allow(user(1001))]);
    assert_eq!(verdict(&object), Verdict::OwnerOnly);
    assert!(verdict(&object).is_owner_only());
}

#[test]
fn an_extra_allow_entry_for_everyone_is_refused() {
    let object = security(user(1001), true, vec![allow(user(1001)), allow(everyone())]);
    assert_eq!(
        verdict(&object),
        Verdict::Refused(Refusal::GrantsAnotherTrustee)
    );
}

#[test]
fn an_allow_entry_for_a_second_user_is_refused_wherever_it_sits_in_the_list() {
    for entries in [
        vec![allow(user(1002)), allow(user(1001))],
        vec![allow(user(1001)), allow(user(1002))],
        vec![allow(user(1002))],
    ] {
        let object = security(user(1001), true, entries);
        assert!(!verdict(&object).is_owner_only(), "{object:?}");
    }
}

#[test]
fn a_null_dacl_is_refused() {
    let object = ObjectSecurity {
        owner: user(1001),
        dacl: None,
    };
    assert_eq!(verdict(&object), Verdict::Refused(Refusal::NullDacl));
}

#[test]
fn an_unprotected_list_is_refused_even_when_it_grants_only_the_owner() {
    let object = security(user(1001), false, vec![allow(user(1001))]);
    assert_eq!(
        verdict(&object),
        Verdict::Refused(Refusal::InheritanceNotBlocked)
    );
}

#[test]
fn an_object_owned_by_another_account_is_refused() {
    let object = security(user(1002), true, vec![allow(user(1001))]);
    assert_eq!(
        verdict(&object),
        Verdict::Refused(Refusal::NotOwnedByCurrentUser)
    );
}

#[test]
fn an_entry_of_a_type_that_is_not_read_is_refused() {
    let object = security(
        user(1001),
        true,
        vec![allow(user(1001)), AccessEntry::Unsupported],
    );
    assert_eq!(
        verdict(&object),
        Verdict::Refused(Refusal::UnsupportedEntry)
    );
}

#[test]
fn an_empty_protected_list_is_refused_because_nobody_could_open_the_object() {
    let object = security(user(1001), true, Vec::new());
    assert_eq!(verdict(&object), Verdict::Refused(Refusal::OwnerNotGranted));
}

#[test]
fn a_deny_entry_does_not_widen_access_and_is_not_judged() {
    let object = security(user(1001), true, vec![deny(everyone()), allow(user(1001))]);
    assert_eq!(verdict(&object), Verdict::OwnerOnly);
}

#[test]
fn a_deny_entry_alone_grants_nobody() {
    let object = security(user(1001), true, vec![deny(everyone())]);
    assert_eq!(verdict(&object), Verdict::Refused(Refusal::OwnerNotGranted));
}

#[test]
fn a_sid_needs_revision_one_and_an_exact_length() {
    let good = user(7);
    assert_eq!(Sid::from_bytes(good.as_bytes()).unwrap(), good);
    let mut truncated = good.as_bytes().to_vec();
    truncated.pop();
    let mut padded = good.as_bytes().to_vec();
    padded.push(0);
    let mut wrong_revision = good.as_bytes().to_vec();
    wrong_revision[0] = 2;
    let mut too_many = vec![1, 16, 0, 0, 0, 0, 0, 5];
    too_many.extend(std::iter::repeat_n(0, 16 * 4));
    for bytes in [
        Vec::new(),
        vec![1],
        truncated,
        padded,
        wrong_revision,
        too_many,
    ] {
        assert_eq!(Sid::from_bytes(&bytes), Err(MalformedSid), "{bytes:?}");
    }
}

#[test]
fn a_sid_with_no_sub_authority_is_well_formed() {
    let bytes = [1, 0, 0, 0, 0, 0, 0, 5];
    assert!(Sid::from_bytes(&bytes).is_ok());
}

#[test]
fn a_sid_prints_in_the_usual_text_form() {
    assert_eq!(user(1001).to_string(), "S-1-5-21-1001");
    assert_eq!(everyone().to_string(), "S-1-1-0");
    assert_eq!(format!("{:?}", everyone()), "Sid(S-1-1-0)");
}

#[test]
fn a_sid_with_a_wide_authority_prints_the_whole_number() {
    let mut bytes = vec![1, 1, 0, 0, 1, 0, 0, 0];
    bytes.extend_from_slice(&7_u32.to_le_bytes());
    assert_eq!(
        Sid::from_bytes(&bytes).unwrap().to_string(),
        "S-1-16777216-7"
    );
}

#[test]
fn the_owner_only_descriptor_of_a_file_names_the_user_as_owner_and_sole_grantee_in_a_protected_list()
 {
    assert_eq!(
        owner_only_sddl(&user(1001), ObjectKind::File),
        "O:S-1-5-21-1001D:P(A;;FA;;;S-1-5-21-1001)"
    );
}

#[test]
fn the_owner_only_descriptor_of_a_directory_is_inherited_by_what_is_created_inside() {
    assert_eq!(
        owner_only_sddl(&user(1001), ObjectKind::Directory),
        "O:S-1-5-21-1001D:P(A;OICI;FA;;;S-1-5-21-1001)"
    );
}
