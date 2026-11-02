// SPDX-License-Identifier: AGPL-3.0-only
//! The owner-only functions against real files and folders of the machine they run on.

use std::fs::{self, File};
use std::io::{ErrorKind, Read as _, Write as _};
use std::mem::offset_of;
use std::process::Command;

use windows_sys::Win32::Security::ACCESS_ALLOWED_ACE;

use super::verdict::security_of_path;
use super::{
    CreateMode, SID_OFFSET_IN_ENTRY, copy_sid, create_owner_only_directory, create_owner_only_file,
    current_user, restrict_to_owner, verdict_of_file, verdict_of_path,
};
use crate::owner::{AccessEntry, ObjectKind, Refusal, Sid, Verdict};

#[test]
fn an_access_entry_keeps_its_sid_where_the_parser_reads_it() {
    assert_eq!(
        offset_of!(ACCESS_ALLOWED_ACE, SidStart),
        SID_OFFSET_IN_ENTRY
    );
}

#[test]
fn the_current_user_is_a_well_formed_sid() {
    let user = current_user().unwrap();
    assert!(user.to_string().starts_with("S-1-"), "{user}");
}

#[test]
fn a_sid_count_above_fifteen_or_beyond_its_container_is_refused() {
    let mut sid = vec![1_u8, 16, 0, 0, 0, 0, 0, 5];
    sid.extend(std::iter::repeat_n(0_u8, 64));
    assert!(copy_sid(sid.as_ptr(), 72).is_err());
    let valid = [1_u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    assert!(copy_sid(valid.as_ptr(), 12).is_ok());
    assert!(
        copy_sid(valid.as_ptr(), 11).is_err(),
        "the container is shorter than the SID"
    );
    assert!(copy_sid(std::ptr::null(), 12).is_err());
}

#[test]
fn a_container_shorter_than_a_sid_header_is_refused_before_any_byte_is_read() {
    let valid = [1_u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    for limit in [0, 1, 7] {
        assert!(
            copy_sid(valid.as_ptr(), limit).is_err(),
            "limit {limit} holds no SID header"
        );
    }
}

/// The trustees that the DACL of `path` grants access to, in order.
fn granted_trustees(path: &std::path::Path) -> Vec<Sid> {
    let security = security_of_path(path).unwrap();
    let dacl = security.dacl.expect("the object has a DACL");
    dacl.entries
        .into_iter()
        .filter_map(|entry| match entry {
            AccessEntry::Allow { trustee } => Some(trustee),
            AccessEntry::Deny { .. } | AccessEntry::Unsupported => None,
        })
        .collect()
}

#[test]
fn a_file_created_owner_only_is_judged_owner_only_by_path_and_by_handle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret");
    let file = create_owner_only_file(&path, CreateMode::CreateNew).unwrap();
    assert_eq!(verdict_of_path(&path).unwrap(), Verdict::OwnerOnly);
    assert_eq!(verdict_of_file(&file).unwrap(), Verdict::OwnerOnly);
}

#[test]
fn a_created_file_is_readable_and_writable_by_its_creator() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret");
    let mut file = create_owner_only_file(&path, CreateMode::CreateNew).unwrap();
    file.write_all(b"data").unwrap();
    drop(file);
    let mut text = String::new();
    File::open(&path)
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "data");
}

#[test]
fn creating_a_file_that_exists_fails_with_already_exists() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret");
    drop(create_owner_only_file(&path, CreateMode::CreateNew).unwrap());
    let error = create_owner_only_file(&path, CreateMode::CreateNew).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);
}

#[test]
fn opening_an_existing_file_keeps_its_content_and_its_list() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lock");
    fs::write(&path, "kept").unwrap();
    let before = verdict_of_path(&path).unwrap();
    drop(create_owner_only_file(&path, CreateMode::OpenOrCreate).unwrap());
    assert_eq!(fs::read_to_string(&path).unwrap(), "kept");
    assert_eq!(verdict_of_path(&path).unwrap(), before);
    assert!(
        !before.is_owner_only(),
        "a file made by std keeps the inherited list"
    );
}

#[test]
fn a_file_made_by_the_standard_library_is_refused_and_restricting_it_fixes_that() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain");
    fs::write(&path, "x").unwrap();
    assert!(matches!(
        verdict_of_path(&path).unwrap(),
        Verdict::Refused(_)
    ));
    restrict_to_owner(&path, ObjectKind::File).unwrap();
    assert_eq!(verdict_of_path(&path).unwrap(), Verdict::OwnerOnly);
}

#[test]
fn a_planted_extra_grant_to_everyone_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret");
    drop(create_owner_only_file(&path, CreateMode::CreateNew).unwrap());
    let status = Command::new("icacls")
        .arg(&path)
        .args(["/grant", "*S-1-1-0:(R)"])
        .output()
        .unwrap()
        .status;
    assert!(status.success(), "icacls must run on a Windows machine");
    assert_eq!(
        verdict_of_path(&path).unwrap(),
        Verdict::Refused(Refusal::GrantsAnotherTrustee)
    );
    restrict_to_owner(&path, ObjectKind::File).unwrap();
    assert_eq!(verdict_of_path(&path).unwrap(), Verdict::OwnerOnly);
}

#[test]
fn a_directory_created_owner_only_is_judged_owner_only_and_a_second_create_fails() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile");
    create_owner_only_directory(&path).unwrap();
    assert_eq!(verdict_of_path(&path).unwrap(), Verdict::OwnerOnly);
    let error = create_owner_only_directory(&path).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);
}

#[test]
fn a_path_that_does_not_exist_is_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("absent");
    assert_eq!(
        verdict_of_path(&path).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        restrict_to_owner(&path, ObjectKind::File)
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
}

#[test]
fn a_file_made_by_the_standard_library_in_an_owner_only_directory_grants_only_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile");
    create_owner_only_directory(&profile).unwrap();
    let child = profile.join("journal");
    fs::write(&child, "x").unwrap();
    let nested = profile.join("nested");
    fs::create_dir(&nested).unwrap();
    let grandchild = nested.join("staging");
    fs::write(&grandchild, "y").unwrap();
    let owner = current_user().unwrap();
    for path in [&child, &nested, &grandchild] {
        assert_eq!(
            granted_trustees(path),
            std::slice::from_ref(&owner),
            "{} must inherit the owner-only list, not the default list of the token",
            path.display()
        );
    }
}

#[test]
fn restricting_a_directory_that_has_children_keeps_them_readable_by_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile");
    fs::create_dir(&profile).unwrap();
    let child = profile.join("journal");
    fs::write(&child, "kept").unwrap();
    restrict_to_owner(&profile, ObjectKind::Directory).unwrap();
    assert_eq!(verdict_of_path(&profile).unwrap(), Verdict::OwnerOnly);
    assert_eq!(fs::read_to_string(&child).unwrap(), "kept");
    assert_eq!(granted_trustees(&child), [current_user().unwrap()]);
}
