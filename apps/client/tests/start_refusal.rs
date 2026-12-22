// SPDX-License-Identifier: AGPL-3.0-only
//! The binary on a profile folder it must not open: the line on standard error
//! of each refusal, and that the start stops before a backend.
//!
//! These refusals open a window after their line, so no test waits for the end
//! of the process: it reads the first line and ends the process it started.
//! The process gets no display, and a home that is not there. No test here
//! starts the binary on a good folder.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead as _, BufReader, PipeReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

// Loads the crates of the client: `clippy.toml` names items of them, and clippy
// reports a name as unknown when a test program loads only a part of them.
use pigeon_client as _;
use pigeon_platform::data_dir::{private_tempdir, set_permission_bits};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_test_support::files;

const IN_USE: &str = "pigeon-client: the profile folder is in use: another start of the client \
                      holds its client.lock\n";
const LOCK_BROKEN: &str = "pigeon-client: the lock of the profile folder is broken: ";
const SETTINGS: &str = "pigeon-client: cannot use the settings file of the profile: ";

/// A process of the client, ended and collected when the test lets go of it.
struct Started(Child);

impl Drop for Started {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts the binary on `folder`, with `stderr` as its standard error.
fn start(folder: &Path, stderr: Stdio) -> Started {
    let child = files::command(env!("CARGO_BIN_EXE_pigeon-client"))
        .arg("--profile-dir")
        .arg(folder)
        .env_remove("SSLKEYLOGFILE")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env("HOME", "/nonexistent/pigeon-client-start-refusal")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .expect("pigeon-client starts");
    Started(child)
}

/// The first line on standard error of a start on `folder`.
fn first_line(folder: &Path) -> String {
    let mut started = start(folder, Stdio::piped());
    let stderr = started.0.stderr.take().expect("the piped standard error");
    let mut line = String::new();
    BufReader::new(stderr)
        .read_line(&mut line)
        .expect("a line of text");
    line
}

/// A private profile folder under a private parent, resolved.
fn profile() -> (tempfile::TempDir, PathBuf) {
    let guard = private_tempdir().unwrap();
    let folder = std::fs::canonicalize(guard.path()).unwrap().join("profile");
    files::create_dir(&folder).unwrap();
    set_permission_bits(&folder, 0o700).unwrap();
    (guard, folder)
}

/// Puts a settings file in `folder` that the start refuses: the backends read
/// it first, so its line shows a start that got as far as them.
fn plant_refused_settings(folder: &Path) {
    let file = folder.join("settings.toml");
    files::write(&file, b"planted_key = 1\n").unwrap();
    set_permission_bits(&file, 0o600).unwrap();
}

/// The names in `folder`, sorted.
fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = files::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn a_link_in_place_of_the_folder_ends_the_start_and_the_link_target_is_not_touched() {
    let (_guard, real) = profile();
    let alias = real.with_file_name("alias");
    let made = files::command("ln")
        .arg("-s")
        .arg(&real)
        .arg(&alias)
        .status()
        .unwrap();
    assert!(made.success());

    let line = first_line(&alias);

    assert!(
        line.starts_with("pigeon-client: the profile folder was refused: data directory "),
        "{line}"
    );
    assert!(line.contains("is a symbolic link"), "{line}");
    assert_eq!(names(&real), Vec::<String>::new());
}

#[test]
fn a_folder_whose_client_lock_is_held_is_in_use_and_no_backend_starts() {
    let (_guard, folder) = profile();
    plant_refused_settings(&folder);
    let held = ProfileLock::acquire(&folder.join("client")).expect("the lock is free");

    assert_eq!(first_line(&folder), IN_USE);
    assert_eq!(names(&folder), ["client.lock", "settings.toml"]);

    // The control: with the lock free, the same start gets to the backends.
    drop(held);
    let line = first_line(&folder);
    assert!(line.starts_with(SETTINGS), "{line}");
}

#[test]
fn a_folder_in_the_place_of_the_client_lock_is_a_broken_lock() {
    let (_guard, folder) = profile();
    plant_refused_settings(&folder);
    files::create_dir(folder.join("client.lock")).unwrap();

    let line = first_line(&folder);

    assert!(line.starts_with(LOCK_BROKEN), "{line}");
}

/// A pipe with no room left: whoever writes to it next waits. The reader keeps
/// it open.
fn full_pipe() -> (PipeReader, Stdio) {
    let (reader, writer) = std::io::pipe().unwrap();
    let mut filler = writer.try_clone().unwrap();
    let (wrote, progress) = mpsc::channel();
    // Ends when the reader is dropped: the write then fails.
    std::thread::spawn(move || {
        while filler.write_all(&[b'.'; 512]).is_ok() {
            let _ = wrote.send(());
        }
    });
    while progress.recv_timeout(Duration::from_millis(500)).is_ok() {}
    (reader, writer.into())
}

#[test]
fn a_start_holds_its_folder_for_as_long_as_it_runs() {
    let (_guard, folder) = profile();
    plant_refused_settings(&folder);
    // The first start has its folder and stops at the line of its settings
    // file, which it cannot write: it neither ends nor opens a window.
    let (reader, stderr) = full_pipe();
    let first = start(&folder, stderr);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !folder.join("client.lock").exists() {
        assert!(Instant::now() < deadline, "the first start took no lock");
        std::thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(first_line(&folder), IN_USE);

    // The system frees the lock with the process, however it ended.
    drop(first);
    drop(reader);
    let line = first_line(&folder);
    assert!(line.starts_with(SETTINGS), "{line}");
}
