// SPDX-License-Identifier: AGPL-3.0-only
//! One negative per owner-only judge against real ACLs (macOS only, ignored: they run on the
//! Mac with `--run-ignored only`). Each test first shows the object passing, with a deny entry
//! where one fits, then adds an allow entry with `/bin/chmod +a` and shows the refusal, so only
//! the extended ACL arm can turn it red. The creates in a folder with an inheritable allow
//! entry are refused, or the new file carries no extended ACL.
#![cfg(target_os = "macos")]

use std::fs::{File, Permissions};
use std::os::fd::AsFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use pigeon_fsio::test_files;
use pigeon_macos::acl::{AclVerdict, extended_acl_of_descriptor, extended_acl_of_path_no_follow};
use pigeon_test_support::files;
use tempfile::TempDir;

use super::{
    AclRefusal, NewFileFolderRefused, judge_path_no_follow, require_no_grant_on_folder_of,
};
use crate::data_dir::{DataDirError, check, prepare, private_tempdir};
use crate::key_files::{
    NotOwnerOnly, SettingsFileError, SiblingFile, create_new_private, is_owner_only,
    owner_only_refusal, read_settings_file, restrict_to_owner, update_settings_file,
    write_atomically, write_user_file,
};
use crate::profile_lock::{ProfileLock, lock_path};

/// Any user may read the object.
const ALLOW_READ: &str = "everyone allow read";
/// The entry macOS puts on a home folder: nobody may delete it.
const DENY_DELETE: &str = "everyone deny delete";
/// An allow entry that every new file and folder inside inherits.
const INHERITED_ALLOW: &str = "everyone allow read,file_inherit,directory_inherit";
/// An allow entry that grants nothing on the folder itself, only on what is made inside.
const INHERIT_ONLY_ALLOW: &str = "everyone allow read,file_inherit,only_inherit";

/// A private temporary folder (mode 0700) whose ACLs are cleared before it is removed, since a
/// deny delete entry would keep a file in place.
struct Scratch(TempDir);

impl Scratch {
    fn new() -> Self {
        Self(private_tempdir().expect("a private temporary folder"))
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    /// A file of mode 0600 named `name` in the folder.
    fn owner_only_file(&self, name: &str) -> PathBuf {
        let path = self.path().join(name);
        files::write(&path, b"x").expect("the test file is written");
        files::set_permissions(&path, Permissions::from_mode(0o600)).expect("mode 0600");
        path
    }

    /// A folder of mode 0700 named `name` in the folder.
    fn owner_only_folder(&self, name: &str) -> PathBuf {
        let path = self.path().join(name);
        files::create_dir(&path).expect("the test folder is created");
        files::set_permissions(&path, Permissions::from_mode(0o700)).expect("mode 0700");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _cleared = files::command("/bin/chmod")
            .arg("-R")
            .arg("-N")
            .arg(self.path())
            .status();
    }
}

/// Adds `entry` to the ACL of `path` with `/bin/chmod +a`.
fn add_entry(path: &Path, entry: &str) {
    let status = files::command("/bin/chmod")
        .arg("+a")
        .arg(entry)
        .arg(path)
        .status()
        .expect("chmod runs");
    assert!(status.success(), "chmod +a {entry:?} {}", path.display());
}

/// Asserts that `refused` is the refusal of an allow entry on `object`.
fn assert_grants_access(refused: &DataDirError, object: &Path) {
    let DataDirError::ExtendedAcl {
        object: named,
        reason: AclRefusal::GrantsAccess,
        ..
    } = refused
    else {
        panic!("not a refusal of an allow entry: {refused:?}");
    };
    let real = |path: &Path| std::fs::canonicalize(path).expect("the object is there");
    assert_eq!(real(named), real(object));
}

fn acl_of_path(path: &Path) -> AclVerdict {
    extended_acl_of_path_no_follow(path).expect("the ACL of the test file reads")
}

#[test]
#[ignore = "reads real ACLs; run on the Mac only"]
fn is_owner_only_answers_false_for_a_0600_file_with_an_allow_entry() {
    let scratch = Scratch::new();
    let file = scratch.owner_only_file("key");
    add_entry(&file, DENY_DELETE);
    assert!(is_owner_only(&file).expect("the mode reads"), "deny only");
    add_entry(&file, ALLOW_READ);
    assert!(!is_owner_only(&file).expect("the mode reads"));
}

#[test]
#[ignore = "reads real ACLs; run on the Mac only"]
fn is_owner_only_never_answers_true_for_a_link_to_a_file_with_an_allow_entry() {
    let scratch = Scratch::new();
    let target = scratch.owner_only_file("target");
    add_entry(&target, ALLOW_READ);
    let link = scratch.path().join("link");
    test_files::symlink(&target, &link).expect("the link is made");
    assert!(!matches!(is_owner_only(&link), Ok(true)));
}

#[test]
#[ignore = "reads real ACLs; run on the Mac only"]
fn an_open_file_with_an_allow_entry_is_refused_with_that_reason() {
    let scratch = Scratch::new();
    let path = scratch.owner_only_file("password");
    let file = File::open(&path).expect("the file opens");
    assert_eq!(owner_only_refusal(&file).expect("the mode reads"), None);
    add_entry(&path, ALLOW_READ);
    assert_eq!(
        owner_only_refusal(&file).expect("the mode reads"),
        Some(NotOwnerOnly::ExtendedAcl(AclRefusal::GrantsAccess))
    );
}

#[test]
#[ignore = "changes real ACLs; run on the Mac only"]
fn restrict_to_owner_removes_every_extended_acl_entry() {
    let scratch = Scratch::new();
    let file = scratch.owner_only_file("wide");
    files::set_permissions(&file, Permissions::from_mode(0o644)).expect("mode 0644");
    add_entry(&file, DENY_DELETE);
    add_entry(&file, "everyone allow read,write");
    restrict_to_owner(&file).expect("the file is restricted");
    assert_eq!(acl_of_path(&file), AclVerdict::NoExtendedAcl);
    assert!(is_owner_only(&file).expect("the mode reads"));
}

#[test]
#[ignore = "reads real ACLs; run on the Mac only"]
fn the_settings_read_refuses_a_settings_file_with_an_allow_entry() {
    let scratch = Scratch::new();
    let settings = scratch.owner_only_file("settings.toml");
    assert!(
        read_settings_file(scratch.path()).is_ok_and(|bytes| bytes.is_some()),
        "the settings read before the entry"
    );
    add_entry(&settings, ALLOW_READ);
    // The folder check, which comes first, meets the file as an entry of the folder.
    let refused = read_settings_file(scratch.path()).expect_err("refused");
    let SettingsFileError::Folder(refused) = refused else {
        panic!("not a refusal of the folder check: {refused:?}");
    };
    assert_grants_access(&refused, &settings);
}

#[test]
#[ignore = "reads real ACLs; run on the Mac only"]
fn the_data_dir_check_refuses_a_folder_with_an_allow_entry() {
    let scratch = Scratch::new();
    add_entry(scratch.path(), DENY_DELETE);
    assert!(check(scratch.path()).is_ok(), "deny only");
    add_entry(scratch.path(), ALLOW_READ);
    assert_grants_access(&check(scratch.path()).expect_err("refused"), scratch.path());
}

#[test]
#[ignore = "reads real ACLs; run on the Mac only"]
fn the_data_dir_check_refuses_a_folder_with_an_inherit_only_allow_entry() {
    let scratch = Scratch::new();
    assert!(check(scratch.path()).is_ok(), "no ACL");
    add_entry(scratch.path(), INHERIT_ONLY_ALLOW);
    assert_grants_access(&check(scratch.path()).expect_err("refused"), scratch.path());
}

#[test]
#[ignore = "reads real ACLs; run on the Mac only"]
fn the_data_dir_check_refuses_an_ancestor_with_an_allow_entry() {
    let scratch = Scratch::new();
    let profile = scratch.owner_only_folder("profile");
    add_entry(scratch.path(), DENY_DELETE);
    assert!(check(&profile).is_ok(), "deny only on the ancestor");
    add_entry(scratch.path(), ALLOW_READ);
    assert_grants_access(&check(&profile).expect_err("refused"), scratch.path());
}

#[test]
#[ignore = "reads real ACLs; run on the Mac only"]
fn the_data_dir_check_refuses_an_entry_with_an_allow_entry() {
    let scratch = Scratch::new();
    let entry = scratch.owner_only_file("node.addr");
    add_entry(&entry, DENY_DELETE);
    assert!(check(scratch.path()).is_ok(), "deny only on the entry");
    add_entry(&entry, ALLOW_READ);
    assert_grants_access(&check(scratch.path()).expect_err("refused"), &entry);
}

#[test]
#[ignore = "reads real ACLs; run on the Mac only"]
fn the_folder_of_a_new_file_with_an_allow_entry_is_refused_with_that_reason() {
    let scratch = Scratch::new();
    let new_file = scratch.path().join("export.txt");
    require_no_grant_on_folder_of(&new_file).expect("no ACL");
    add_entry(scratch.path(), ALLOW_READ);
    let refused = require_no_grant_on_folder_of(&new_file).expect_err("refused");
    let refused = refused
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<NewFileFolderRefused>())
        .expect("the typed refusal");
    assert_eq!(refused.reason, AclRefusal::GrantsAccess);
    assert_eq!(
        refused.folder,
        std::fs::canonicalize(scratch.path()).expect("the folder is there")
    );
}

#[test]
#[ignore = "reads real ACLs; run on the Mac only"]
fn an_object_whose_access_list_does_not_answer_is_refused_as_unreadable() {
    let scratch = Scratch::new();
    assert_eq!(
        judge_path_no_follow(&scratch.path().join("absent")),
        Err(AclRefusal::Unreadable)
    );
}

#[test]
#[ignore = "creates a folder in the Library of the user; run on the Mac only"]
fn a_new_profile_folder_in_the_default_place_and_its_ancestors_pass() {
    let home = pigeon_macos::user::home_of_effective_user().expect("the home folder");
    let folder = home
        .join("Library/Application Support")
        .join(format!("pigeon-swarm-acl-probe-{}", std::process::id()));
    let prepared = prepare(&folder).map(|_| ());
    let checked = check(&folder).map(|_| ());
    let _removed = files::remove_dir(&folder);
    assert!(prepared.is_ok(), "prepare: {prepared:?}");
    assert!(checked.is_ok(), "check: {checked:?}");
}

#[test]
#[ignore = "creates files under real ACLs; run on the Mac only"]
fn a_private_file_made_in_a_folder_with_an_inheritable_allow_entry_is_refused_or_has_no_acl() {
    let scratch = Scratch::new();
    let folder = scratch.owner_only_folder("shared");
    add_entry(&folder, INHERITED_ALLOW);
    let Ok(created) = create_new_private(&folder.join("profile.db")) else {
        return;
    };
    let file = created.into_file();
    assert_eq!(
        extended_acl_of_descriptor(file.as_fd()),
        Ok(AclVerdict::NoExtendedAcl),
        "before the first byte"
    );
}

#[test]
#[ignore = "creates files under real ACLs; run on the Mac only"]
fn the_lock_sidecar_made_in_a_folder_with_an_inheritable_allow_entry_is_refused_or_has_no_acl() {
    let scratch = Scratch::new();
    let clean = scratch.owner_only_folder("clean");
    let control = ProfileLock::acquire(&clean.join("profile.db"));
    assert!(control.is_ok(), "the lock in a folder without an ACL");
    let folder = scratch.owner_only_folder("shared");
    add_entry(&folder, INHERITED_ALLOW);
    let database = folder.join("profile.db");
    let Ok(_lock) = ProfileLock::acquire(&database) else {
        return;
    };
    assert_eq!(
        acl_of_path(&lock_path(&database)),
        AclVerdict::NoExtendedAcl
    );
}

#[test]
#[ignore = "creates files under real ACLs; run on the Mac only"]
fn a_key_file_written_in_a_folder_with_an_inheritable_allow_entry_is_refused_or_has_no_acl() {
    let scratch = Scratch::new();
    let folder = scratch.owner_only_folder("shared");
    add_entry(&folder, INHERITED_ALLOW);
    let database = folder.join("profile.db");
    let Ok(mut lock) = ProfileLock::acquire(&database) else {
        return;
    };
    let written = write_atomically(lock.sibling_target(SiblingFile::KeyFile), &[7; 32]);
    if written.is_ok() {
        let mut key_file = database.into_os_string();
        key_file.push(SiblingFile::KeyFile.suffix());
        assert_eq!(acl_of_path(Path::new(&key_file)), AclVerdict::NoExtendedAcl);
    }
}

#[test]
#[ignore = "creates files under real ACLs; run on the Mac only"]
fn the_settings_update_in_a_folder_with_an_inheritable_allow_entry_writes_nothing() {
    let scratch = Scratch::new();
    let compose = |_: Option<&[u8]>| Ok::<Vec<u8>, ()>(b"theme = \"dark\"\n".to_vec());
    assert!(
        update_settings_file(scratch.path(), compose).is_ok(),
        "the update without an ACL"
    );
    let profile = scratch.owner_only_folder("profile");
    add_entry(&profile, INHERITED_ALLOW);
    assert!(update_settings_file(&profile, compose).is_err());
    let left: Vec<_> = files::read_dir(&profile)
        .expect("the folder lists")
        .collect();
    assert!(left.is_empty(), "nothing written: {left:?}");
}

#[test]
#[ignore = "creates files under real ACLs; run on the Mac only"]
fn a_key_file_rewrite_after_an_inheritable_allow_entry_came_on_its_folder_is_refused() {
    let scratch = Scratch::new();
    let folder = scratch.owner_only_folder("profile");
    let database = folder.join("profile.db");
    let mut lock = ProfileLock::acquire(&database).expect("the lock in a folder without an ACL");
    write_atomically(lock.sibling_target(SiblingFile::KeyFile), &[7; 32])
        .expect("the write before the entry");
    add_entry(&folder, INHERITED_ALLOW);
    assert!(write_atomically(lock.sibling_target(SiblingFile::KeyFile), &[8; 32]).is_err());
    let mut key_file = database.into_os_string();
    key_file.push(SiblingFile::KeyFile.suffix());
    assert_eq!(
        files::read(Path::new(&key_file)).expect("the key file reads"),
        [7; 32],
        "the key file is unchanged"
    );
}

#[test]
#[ignore = "creates files under real ACLs; run on the Mac only"]
fn a_user_file_written_in_a_folder_with_an_inheritable_allow_entry_is_refused_and_writes_nothing() {
    let scratch = Scratch::new();
    let clean = scratch.owner_only_folder("clean");
    write_user_file(&clean.join("export.txt"), b"x").expect("the write without an ACL");
    let folder = scratch.owner_only_folder("shared");
    add_entry(&folder, INHERITED_ALLOW);
    assert!(write_user_file(&folder.join("export.txt"), b"x").is_err());
    let left: Vec<_> = files::read_dir(&folder)
        .expect("the folder lists")
        .collect();
    assert!(left.is_empty(), "nothing written: {left:?}");
}
