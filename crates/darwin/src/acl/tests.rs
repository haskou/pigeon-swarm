// SPDX-License-Identifier: AGPL-3.0-only
//! The judgement of a list, portable (every target), and the real reads and clears of
//! macOS: each planted entry is planted with `/bin/chmod +a` and checked by `/bin/ls -le`
//! first, so a read that always answers "none" cannot pass.

use super::*;

#[test]
fn no_entry_grants_nothing() {
    assert!(!ExtendedAcl::default().grants_access());
}

#[test]
fn a_deny_only_list_grants_nothing() {
    let list = ExtendedAcl::new(vec![EntryTag::Deny, EntryTag::Deny]).expect("list");
    assert!(!list.grants_access());
}

#[test]
fn an_allow_entry_grants_wherever_it_stands() {
    for entries in [
        vec![EntryTag::Allow],
        vec![EntryTag::Deny, EntryTag::Allow],
        vec![EntryTag::Allow, EntryTag::Deny],
    ] {
        let list = ExtendedAcl::new(entries.clone()).expect("list");
        assert!(list.grants_access(), "{entries:?}");
    }
}

/// The entries come back as given, in their order.
#[test]
fn a_list_keeps_its_entries_in_order() {
    let entries = vec![EntryTag::Deny, EntryTag::Allow, EntryTag::Unknown(7)];
    let list = ExtendedAcl::new(entries.clone()).expect("list");
    assert_eq!(list.entries(), entries.as_slice());
}

#[test]
fn an_entry_of_an_unknown_kind_grants() {
    for raw in [0, 3, u32::MAX] {
        let list = ExtendedAcl::new(vec![EntryTag::Deny, EntryTag::Unknown(raw)]).expect("list");
        assert!(list.grants_access(), "{raw}");
    }
}

#[test]
fn the_raw_tags_map_to_their_kinds() {
    assert_eq!(tag_of(0), EntryTag::Unknown(0));
    assert_eq!(tag_of(1), EntryTag::Allow);
    assert_eq!(tag_of(2), EntryTag::Deny);
    assert_eq!(tag_of(3), EntryTag::Unknown(3));
}

#[test]
fn only_a_missing_list_reads_as_no_entry() {
    let none = read_failure(io::Error::from_raw_os_error(ENOENT)).expect("no list");
    assert_eq!(none.entries(), []);
    // EBADF, EPERM, EIO, ENOTSUP of the Darwin `errno.h`.
    for errno in [9, 1, 5, 45] {
        let error = read_failure(io::Error::from_raw_os_error(errno)).expect_err("an error");
        assert_eq!(error.raw_os_error(), Some(errno));
    }
}

#[test]
fn only_einval_ends_the_walk_of_the_entries() {
    end_of_entries(io::Error::from_raw_os_error(EINVAL)).expect("the end");
    for errno in [ENOENT, 9, 12, 5] {
        let error = end_of_entries(io::Error::from_raw_os_error(errno)).expect_err("an error");
        assert_eq!(error.raw_os_error(), Some(errno));
    }
}

#[test]
fn a_list_is_bounded_by_the_system_maximum() {
    let mut entries = Vec::new();
    for _ in 0..MAX_ENTRIES {
        push_bounded(&mut entries, EntryTag::Deny).expect("within the bound");
    }
    assert_eq!(entries.len(), 128);
    let error = push_bounded(&mut entries, EntryTag::Deny).expect_err("one too many");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(entries.len(), 128);

    ExtendedAcl::new(vec![EntryTag::Deny; 128]).expect("128 entries");
    let error = ExtendedAcl::new(vec![EntryTag::Deny; 129]).expect_err("129 entries");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[cfg(target_os = "macos")]
mod on_macos {
    use super::super::{EntryTag, clear, read};
    use std::fs::File;
    use std::os::fd::AsFd as _;
    use std::path::Path;
    use std::process::Command;

    /// The entries of a file without a list.
    const NONE: [EntryTag; 0] = [];

    /// Adds `entry` to the list of `path` with `/bin/chmod +a` and proves it is there with
    /// `/bin/ls -led`.
    pub(crate) fn plant(path: &Path, entry: &str) {
        let status = Command::new("/bin/chmod")
            .arg("+a")
            .arg(entry)
            .arg(path)
            .status()
            .expect("run chmod");
        assert!(status.success(), "chmod +a {entry}");
        let listing = Command::new("/bin/ls")
            .arg("-led")
            .arg(path)
            .output()
            .expect("run ls");
        let text = String::from_utf8_lossy(&listing.stdout);
        let kind = if entry.contains(" allow ") {
            "allow"
        } else {
            "deny"
        };
        assert!(text.contains(kind), "control: the entry is planted: {text}");
    }

    fn file_in(directory: &Path) -> std::path::PathBuf {
        let path = directory.join("file");
        std::fs::write(&path, b"x").expect("write");
        path
    }

    fn read_path(path: &Path) -> Vec<EntryTag> {
        let file = File::open(path).expect("open");
        read(file.as_fd()).expect("read").entries().to_vec()
    }

    /// The lists taken and freed on this thread so far.
    fn taken_and_freed() -> (usize, usize) {
        crate::sys::acl::TAKEN_AND_FREED.with(std::cell::Cell::get)
    }

    /// Every list the system hands over is freed once its read or its clearing ends: a read of
    /// a file with an entry takes one list and frees it, a clearing takes the empty list it
    /// sets and frees it, and a read of a file without a list takes none (the control).
    #[test]
    fn every_list_the_system_hands_over_is_freed() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = file_in(directory.path());
        let file = File::open(&path).expect("open");
        let start = taken_and_freed();

        read(file.as_fd()).expect("read without a list");
        assert_eq!(taken_and_freed(), start, "control: no list, nothing taken");

        plant(&path, "everyone allow read");
        read(file.as_fd()).expect("read with a list");
        assert_eq!(taken_and_freed(), (start.0 + 1, start.1 + 1), "the read");

        clear(file.as_fd()).expect("clear");
        assert_eq!(
            taken_and_freed(),
            (start.0 + 2, start.1 + 2),
            "the clearing"
        );
    }

    #[test]
    fn a_plain_file_has_no_entry() {
        let directory = tempfile::tempdir().expect("tempdir");
        assert_eq!(read_path(&file_in(directory.path())), NONE);
    }

    #[test]
    fn an_allow_entry_reads_as_allow() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = file_in(directory.path());
        plant(&path, "everyone allow read");
        assert_eq!(read_path(&path), [EntryTag::Allow]);
    }

    #[test]
    fn a_deny_entry_reads_as_deny() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = file_in(directory.path());
        plant(&path, "everyone deny delete");
        assert_eq!(read_path(&path), [EntryTag::Deny]);
    }

    /// Both entries are read, whatever their order: the walk does not stop at the first.
    #[test]
    fn every_entry_is_read() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = file_in(directory.path());
        plant(&path, "everyone deny delete");
        plant(&path, "everyone allow read");
        let mut tags = read_path(&path);
        tags.sort_by_key(|tag| matches!(tag, EntryTag::Allow));
        assert_eq!(tags, [EntryTag::Deny, EntryTag::Allow]);
    }

    #[test]
    fn a_directory_is_read_through_its_descriptor() {
        let directory = tempfile::tempdir().expect("tempdir");
        assert_eq!(read_path(directory.path()), NONE);
        plant(directory.path(), "everyone allow read,file_inherit");
        assert_eq!(read_path(directory.path()), [EntryTag::Allow]);
    }

    /// The entry a new file inherits from its directory is removed, through a descriptor that
    /// is open read-only.
    #[test]
    fn clear_removes_an_inherited_allow_entry() {
        let directory = tempfile::tempdir().expect("tempdir");
        plant(directory.path(), "everyone allow read,file_inherit");
        let path = file_in(directory.path());
        assert_eq!(read_path(&path), [EntryTag::Allow], "control: inherited");

        let file = File::open(&path).expect("open read-only");
        clear(file.as_fd()).expect("clear");

        assert_eq!(read_path(&path), NONE);
    }

    #[test]
    fn clear_removes_a_deny_entry() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = file_in(directory.path());
        plant(&path, "everyone deny delete");
        let file = File::open(&path).expect("open");
        clear(file.as_fd()).expect("clear");
        assert_eq!(read_path(&path), NONE);
    }

    /// The result of the system call is checked: the list of a file of another owner cannot be
    /// set, and that is an error, not a silent success.
    #[test]
    fn clearing_the_list_of_a_file_of_another_owner_is_refused() {
        let file = File::open("/etc/hosts").expect("open /etc/hosts");
        let error = clear(file.as_fd()).expect_err("root owns it");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }
}
