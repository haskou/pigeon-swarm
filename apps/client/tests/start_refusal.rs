// SPDX-License-Identifier: AGPL-3.0-only
//! A start on a profile folder it must not open: the line of each refusal, and
//! that no backend starts. These tests take the path of `main`, the choice of
//! the folder, its judgement and lock, and the backends, with no program: where
//! the sandbox of the webview cannot run, as in the container of the tests, the
//! program ends before it chooses a folder. The last test starts it there.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Stdio;

use pigeon_client::backend;
use pigeon_client::start_folder::{self, StartFolder};
use pigeon_client::start_refusal::StartRefusal;
use pigeon_platform::data_dir::{private_tempdir, set_permission_bits};
use pigeon_platform::error_chain::chain_text;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_test_support::files;

const IN_USE: &str = "pigeon-client: the profile folder is in use: another start of the client \
                      holds its client.lock\n";
const LOCK_BROKEN: &str = "pigeon-client: the lock of the profile folder is broken: ";
const SETTINGS: &str = "pigeon-client: cannot use the settings file of the profile: ";

const NO_SANDBOX: &str = "pigeon-client: the sandbox of the webview cannot run on this system: \
                          bubblewrap (bwrap) could not make a user namespace, or bwrap or \
                          xdg-dbus-proxy is missing; refusing to start without it\n";

/// The line that `main` prints for `refusal`.
fn line_of(refusal: &StartRefusal) -> String {
    format!("pigeon-client: {}\n", chain_text(refusal.error()))
}

/// The folder of a start that names `folder`, held.
fn held(folder: &Path) -> Result<StartFolder, StartRefusal> {
    start_folder::choose(Some(folder.to_owned()), || {
        panic!("the default folder was asked for")
    })
    .and_then(|folder| start_folder::open(&folder))
}

/// The line of a start on `folder` that is refused, by the folder or by the
/// backends.
fn refused_line(folder: &Path) -> String {
    let folder = match held(folder) {
        Ok(folder) => folder,
        Err(refusal) => return line_of(&refusal),
    };
    match backend::start(&folder) {
        Ok(_) => panic!("the backends started"),
        Err(cause) => line_of(&StartRefusal::Backend {
            folder: folder.path().to_owned(),
            cause,
        }),
    }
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

    let line = refused_line(&alias);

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

    assert_eq!(refused_line(&folder), IN_USE);
    assert_eq!(names(&folder), ["client.lock", "settings.toml"]);

    // The control: with the lock free, the same start gets to the backends.
    drop(held);
    let line = refused_line(&folder);
    assert!(line.starts_with(SETTINGS), "{line}");
}

#[test]
fn a_folder_in_the_place_of_the_client_lock_is_a_broken_lock() {
    let (_guard, folder) = profile();
    plant_refused_settings(&folder);
    files::create_dir(folder.join("client.lock")).unwrap();

    let line = refused_line(&folder);

    assert!(line.starts_with(LOCK_BROKEN), "{line}");
}

#[test]
fn a_start_holds_its_folder_for_as_long_as_it_runs() {
    let (_guard, folder) = profile();
    plant_refused_settings(&folder);
    let first = held(&folder).expect("a folder to use");

    assert_eq!(refused_line(&folder), IN_USE);

    drop(first);
    let line = refused_line(&folder);
    assert!(line.starts_with(SETTINGS), "{line}");
}

/// The container of the tests has no `bwrap`. The folder is named, so no
/// mistake of this test or of the program reaches the profile of a person. The
/// runtime folder is there as in a login session: with none, `GLib` makes an
/// empty `.cache` in the home when GTK looks for a display.
#[test]
fn the_program_ends_where_the_sandbox_cannot_run_and_makes_no_folder() {
    if std::env::consts::OS != "linux" {
        eprintln!("note: the sandbox of the webview is checked on Linux; run this through ./dev");
        return;
    }
    let guard = private_tempdir().unwrap();
    let runtime = private_tempdir().unwrap();
    let home = std::fs::canonicalize(guard.path()).unwrap();

    let output = files::command(env!("CARGO_BIN_EXE_pigeon-client"))
        .arg("--profile-dir")
        .arg(home.join("profile"))
        .env_remove("SSLKEYLOGFILE")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &home)
        .env("XDG_RUNTIME_DIR", runtime.path())
        .stdin(Stdio::null())
        .output()
        .expect("pigeon-client starts");

    assert_eq!(String::from_utf8_lossy(&output.stderr), NO_SANDBOX);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(names(&home), Vec::<String>::new());
}
