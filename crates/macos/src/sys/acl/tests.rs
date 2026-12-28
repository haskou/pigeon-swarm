// SPDX-License-Identifier: AGPL-3.0-only
//! The extended ACL reads and the clear against real files (macOS only, ignored: they run on
//! the Mac with `--run-ignored only`). Entries are added with `/bin/chmod +a`, the tool a user
//! would run; every test works below its own folder in the temporary directory and removes it.

use std::fs::{self, File};
use std::os::fd::AsFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::*;

/// A folder of one test below the temporary directory; its ACLs are cleared before it is
/// removed, since a deny delete entry would keep a file in place.
struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let path = std::env::temp_dir().join(format!("pigeon-acl-{}-{test}", std::process::id()));
        fs::create_dir(&path).expect("the scratch folder is created");
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, b"x").expect("the test file is written");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _cleared = Command::new("/bin/chmod")
            .arg("-R")
            .arg("-N")
            .arg(&self.0)
            .status();
        let _removed = fs::remove_dir_all(&self.0);
    }
}

/// Adds `entry` to the ACL of `path` with `/bin/chmod +a`.
fn add_entry(path: &Path, entry: &str) {
    let status = Command::new("/bin/chmod")
        .arg("+a")
        .arg(entry)
        .arg(path)
        .status()
        .expect("chmod runs");
    assert!(status.success(), "chmod +a {entry:?} {}", path.display());
}

fn of_file(path: &Path) -> Result<AclVerdict, AclError> {
    let file = File::open(path).expect("the test file opens");
    extended_acl_of_descriptor(file.as_fd())
}

#[test]
#[ignore = "reads the extended ACL of real files; run on the Mac only"]
fn a_file_without_an_extended_acl_reads_no_extended_acl() {
    let scratch = Scratch::new("none");
    let file = scratch.file("plain");
    assert_eq!(of_file(&file), Ok(AclVerdict::NoExtendedAcl));
    assert_eq!(
        extended_acl_of_path_no_follow(&file),
        Ok(AclVerdict::NoExtendedAcl)
    );
}

#[test]
#[ignore = "reads the extended ACL of real files; run on the Mac only"]
fn an_everyone_allow_read_entry_reads_grants_access() {
    let scratch = Scratch::new("allow");
    let file = scratch.file("shared");
    add_entry(&file, "everyone allow read");
    assert_eq!(of_file(&file), Ok(AclVerdict::GrantsAccess));
    assert_eq!(
        extended_acl_of_path_no_follow(&file),
        Ok(AclVerdict::GrantsAccess)
    );
}

#[test]
#[ignore = "reads the extended ACL of real files; run on the Mac only"]
fn an_everyone_deny_delete_entry_reads_deny_only() {
    let scratch = Scratch::new("deny");
    let file = scratch.file("kept");
    add_entry(&file, "everyone deny delete");
    assert_eq!(of_file(&file), Ok(AclVerdict::DenyOnly));
    assert_eq!(
        extended_acl_of_path_no_follow(&file),
        Ok(AclVerdict::DenyOnly)
    );
}

#[test]
#[ignore = "reads the extended ACL of real files; run on the Mac only"]
fn an_allow_entry_after_a_deny_entry_reads_grants_access() {
    let scratch = Scratch::new("deny-then-allow");
    let file = scratch.file("both");
    add_entry(&file, "everyone deny delete");
    add_entry(&file, "everyone allow read");
    assert_eq!(of_file(&file), Ok(AclVerdict::GrantsAccess));
}

#[test]
#[ignore = "reads the extended ACL of real files; run on the Mac only"]
fn an_allow_entry_inherited_from_the_folder_reads_grants_access() {
    let scratch = Scratch::new("inherited");
    let folder = scratch.0.join("shared");
    fs::create_dir(&folder).expect("the folder is created");
    add_entry(
        &folder,
        "everyone allow read,file_inherit,directory_inherit",
    );
    let file = folder.join("child");
    fs::write(&file, b"x").expect("the child is written");
    let inner = folder.join("inner");
    fs::create_dir(&inner).expect("the inner folder is created");
    assert_eq!(
        extended_acl_of_path_no_follow(&folder),
        Ok(AclVerdict::GrantsAccess)
    );
    assert_eq!(of_file(&file), Ok(AclVerdict::GrantsAccess));
    let inner_descriptor = File::open(&inner).expect("the inner folder opens");
    assert_eq!(
        extended_acl_of_descriptor(inner_descriptor.as_fd()),
        Ok(AclVerdict::GrantsAccess)
    );
}

#[test]
#[ignore = "reads the extended ACL of real files; run on the Mac only"]
fn an_inherit_only_allow_entry_on_a_folder_reads_grants_access() {
    let scratch = Scratch::new("inherit-only");
    let folder = scratch.0.join("drop");
    fs::create_dir(&folder).expect("the folder is created");
    add_entry(&folder, "everyone allow read,file_inherit,only_inherit");
    assert_eq!(
        extended_acl_of_path_no_follow(&folder),
        Ok(AclVerdict::GrantsAccess)
    );
}

#[test]
#[ignore = "reads the extended ACL of real files; run on the Mac only"]
fn the_path_read_does_not_follow_a_link() {
    let scratch = Scratch::new("link");
    let target = scratch.file("target");
    add_entry(&target, "everyone allow read");
    let link = scratch.0.join("link");
    symlink(&target, &link).expect("the link is made");
    assert_eq!(
        extended_acl_of_path_no_follow(&link),
        Ok(AclVerdict::NoExtendedAcl)
    );
}

#[test]
#[ignore = "reads the extended ACL of real files; run on the Mac only"]
fn the_path_read_of_a_missing_name_is_an_error_not_no_extended_acl() {
    let scratch = Scratch::new("missing");
    assert_eq!(
        extended_acl_of_path_no_follow(&scratch.0.join("absent")),
        Err(AclError::Os(2))
    );
}

#[test]
#[ignore = "reads the extended ACL of real files; run on the Mac only"]
fn a_path_with_a_nul_byte_is_refused() {
    let path = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/a\0b"));
    assert_eq!(
        extended_acl_of_path_no_follow(path),
        Err(AclError::PathHasNul)
    );
}

#[test]
#[ignore = "changes the extended ACL of real files; run on the Mac only"]
fn clearing_removes_allow_and_deny_entries() {
    let scratch = Scratch::new("clear");
    let file = scratch.file("cleared");
    add_entry(&file, "everyone deny delete");
    add_entry(&file, "everyone allow read,write");
    let opened = File::open(&file).expect("the file opens");
    assert_eq!(clear_extended_acl_of_descriptor(opened.as_fd()), Ok(()));
    assert_eq!(of_file(&file), Ok(AclVerdict::NoExtendedAcl));
    assert_eq!(
        extended_acl_of_path_no_follow(&file),
        Ok(AclVerdict::NoExtendedAcl)
    );
}

#[test]
#[ignore = "changes the extended ACL of real files; run on the Mac only"]
fn clearing_a_file_without_an_extended_acl_succeeds_and_leaves_none() {
    let scratch = Scratch::new("clear-none");
    let file = scratch.file("plain");
    let opened = File::open(&file).expect("the file opens");
    assert_eq!(clear_extended_acl_of_descriptor(opened.as_fd()), Ok(()));
    assert_eq!(of_file(&file), Ok(AclVerdict::NoExtendedAcl));
}
