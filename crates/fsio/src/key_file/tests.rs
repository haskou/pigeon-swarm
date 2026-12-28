// SPDX-License-Identifier: AGPL-3.0-only
//! The open of a key file against a real file system: never through a link,
//! never blocking on a pipe, facts read from the descriptor, and reads that
//! stop where the caller says.
#![cfg(unix)]

use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use super::{KeyFileFacts, open_no_follow};
use pigeon_test_support::files;
use rustix::io::Errno;

/// A file of `bytes` with mode `mode` at `directory/name`.
fn planted(directory: &Path, name: &str, bytes: &[u8], mode: u32) -> std::path::PathBuf {
    let path = directory.join(name);
    files::write(&path, bytes).expect("plant");
    files::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("mode");
    path
}

/// Makes `link` a symbolic link to `original` (the `ln` tool: no member of this
/// crate may call the `symlink` function).
fn symlink(original: &Path, link: &Path) {
    let status = files::command("ln")
        .arg("-s")
        .arg(original)
        .arg(link)
        .status()
        .expect("ln");
    assert!(status.success());
}

fn errno_of<T>(result: io::Result<T>) -> Option<i32> {
    result.err().and_then(|error| error.raw_os_error())
}

/// `ELOOP`: the error number of a final link under `O_NOFOLLOW` (40 on Linux,
/// 62 on macOS, so it is read from the target).
const ELOOP: i32 = Errno::LOOP.raw_os_error();
/// `ENOENT`.
const ENOENT: i32 = Errno::NOENT.raw_os_error();
/// `ENOTDIR`.
const ENOTDIR: i32 = Errno::NOTDIR.raw_os_error();
/// `EISDIR`: every read of a directory fails with it.
const EISDIR: i32 = Errno::ISDIR.raw_os_error();

#[test]
fn a_final_link_is_refused_and_its_target_is_not_opened() {
    let directory = tempfile::tempdir().expect("tempdir");
    let target = planted(directory.path(), "real", b"key", 0o600);
    let link = directory.path().join("link");
    symlink(&target, &link);

    assert_eq!(errno_of(open_no_follow(&link)), Some(ELOOP));
}

#[test]
fn a_dangling_link_is_refused_as_a_link_and_not_as_a_missing_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let link = directory.path().join("link");
    symlink(&directory.path().join("nothing"), &link);

    assert_eq!(errno_of(open_no_follow(&link)), Some(ELOOP));
}

#[test]
fn a_missing_file_and_a_path_under_a_file_keep_their_own_error_numbers() {
    let directory = tempfile::tempdir().expect("tempdir");
    let plain = planted(directory.path(), "plain", b"x", 0o600);

    assert_eq!(
        errno_of(open_no_follow(&directory.path().join("missing"))),
        Some(ENOENT)
    );
    assert_eq!(
        errno_of(open_no_follow(&plain.join("below"))),
        Some(ENOTDIR)
    );
}

#[test]
fn a_file_nobody_may_read_is_an_open_error() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = planted(directory.path(), "closed", b"x", 0o000);

    let refused = open_no_follow(&path).expect_err("mode 000");

    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn a_fifo_opens_at_once_and_is_no_regular_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("pipe");
    assert!(
        files::command("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo")
            .success()
    );
    let (sender, receiver) = mpsc::channel();
    let probe = path.clone();
    std::thread::spawn(move || {
        let facts = open_no_follow(&probe).and_then(|opened| opened.facts());
        let _ = sender.send(facts);
    });

    let facts = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("the open of a pipe must not block")
        .expect("facts");

    assert!(!facts.is_regular);
}

#[test]
fn the_facts_are_those_of_the_file_the_descriptor_holds_not_of_the_path() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = planted(directory.path(), "key", &[7_u8; 32], 0o600);
    let opened = open_no_follow(&path).expect("open");
    // Another, larger, wider file takes the name after the open.
    let moved = directory.path().join("moved");
    files::rename(&path, &moved).expect("move away");
    planted(directory.path(), "key", &[9_u8; 99], 0o644);

    let facts = opened.facts().expect("facts");

    assert_eq!(facts.len, 32);
    assert_eq!(facts.mode, 0o600);
}

#[test]
fn the_facts_report_type_owner_mode_links_and_length() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = planted(directory.path(), "key", &[1_u8; 5], 0o640);
    let user = fs::metadata(&path).expect("metadata").uid();

    let first = open_no_follow(&path).expect("open").facts().expect("facts");
    files::hard_link(&path, directory.path().join("second name")).expect("link");
    let second = open_no_follow(&path).expect("open").facts().expect("facts");

    assert_eq!(
        first,
        KeyFileFacts {
            is_regular: true,
            owner: user,
            mode: 0o640,
            links: 1,
            len: 5,
        }
    );
    assert_eq!(second.links, 2);
    let folder = open_no_follow(directory.path()).expect("a directory opens read-only");
    assert!(!folder.facts().expect("facts").is_regular);
}

#[test]
fn the_facts_leave_out_the_file_type_bits_of_the_mode() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = planted(directory.path(), "key", b"x", 0o4600);

    let facts = open_no_follow(&path).expect("open").facts().expect("facts");

    assert_eq!(facts.mode, 0o4600);
}

#[test]
fn an_exact_read_fills_the_buffer_and_a_short_file_is_an_unexpected_end() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = planted(directory.path(), "key", b"abcdef", 0o600);
    let mut opened = open_no_follow(&path).expect("open");
    let mut buffer = [0_u8; 4];

    opened.read_exact_into(&mut buffer).expect("four bytes");
    let mut more = [0_u8; 4];
    let refused = opened.read_exact_into(&mut more).expect_err("two are left");

    assert_eq!(&buffer, b"abcd");
    assert_eq!(refused.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn one_more_byte_is_seen_only_when_the_file_holds_one() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = planted(directory.path(), "key", b"abc", 0o600);
    let mut opened = open_no_follow(&path).expect("open");
    let mut buffer = [0_u8; 2];
    opened.read_exact_into(&mut buffer).expect("two bytes");

    assert!(opened.read_one_more().expect("a third byte"));
    assert!(!opened.read_one_more().expect("the end"));
}

#[test]
fn a_read_failure_of_the_probe_is_an_error_and_not_the_end_of_the_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    // A directory opens read-only and every read of it fails with `EISDIR`.
    let mut opened = open_no_follow(directory.path()).expect("open");

    let refused = opened
        .read_one_more()
        .expect_err("a directory cannot be read");

    assert_eq!(refused.raw_os_error(), Some(EISDIR));
}

#[test]
fn a_capped_read_stops_at_the_cap_and_takes_a_shorter_file_whole() {
    let directory = tempfile::tempdir().expect("tempdir");
    let long = planted(directory.path(), "long", &[3_u8; 320], 0o600);
    let short = planted(directory.path(), "short", &[4_u8; 100], 0o600);

    let capped = open_no_follow(&long)
        .expect("open")
        .read_at_most(319)
        .expect("read");
    let whole = open_no_follow(&short)
        .expect("open")
        .read_at_most(319)
        .expect("read");

    assert_eq!(capped, vec![3_u8; 319]);
    assert_eq!(whole, vec![4_u8; 100]);
}

#[test]
fn an_opened_key_file_shows_no_path() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = planted(directory.path(), "secret-name", b"x", 0o600);

    let opened = open_no_follow(&path).expect("open");

    assert_eq!(format!("{opened:?}"), "OpenedKeyFile { .. }");
}
