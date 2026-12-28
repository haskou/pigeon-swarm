// SPDX-License-Identifier: AGPL-3.0-only
//! The panic hook of the client: a panic of any thread prints one fixed line,
//! and nothing of its message or of the place it came from.
//!
//! A hook belongs to the whole process, so the panic is made in a child: this
//! test binary, started again with a mark in its environment.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

use pigeon_client::startup::{PANIC_LINE, install_panic_hook};

/// The mark of the child process.
const CHILD: &str = "PIGEON_CLIENT_PANIC_HOOK_CHILD";

/// The text the panic of a spawned thread carries, as a secret it holds would.
const PLANTED_IN_A_THREAD: &str = "planted-text-of-the-worker-4c1e";

/// The text the panic of the calling thread carries.
const PLANTED_HERE: &str = "planted-text-of-the-caller-9b27";

/// The name of the one test, as the child is told to run it.
const TEST: &str = "a_panic_of_any_thread_prints_one_fixed_line_and_nothing_of_its_message";

/// What the child does: the hook, a panic of a spawned thread, then one of
/// its own thread.
fn panic_twice() -> ! {
    install_panic_hook();
    let worker = std::thread::spawn(|| panic!("{PLANTED_IN_A_THREAD}"));
    assert!(worker.join().is_err(), "the thread must have panicked");
    panic!("{PLANTED_HERE}");
}

#[test]
fn a_panic_of_any_thread_prints_one_fixed_line_and_nothing_of_its_message() {
    if std::env::var_os(CHILD).is_some() {
        panic_twice();
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(!output.status.success(), "the child must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    // One line for each of the two panics.
    assert_eq!(
        stderr.lines().filter(|line| *line == PANIC_LINE).count(),
        2,
        "{stderr}"
    );
    for (name, text) in [("stderr", &stderr), ("stdout", &stdout)] {
        for planted in [PLANTED_IN_A_THREAD, PLANTED_HERE] {
            assert!(!text.contains(planted), "{name} holds a message: {text}");
        }
        // No place either: no file of the source and no word of the default
        // report.
        for place in ["panic_hook.rs", ".rs:", "panicked at"] {
            assert!(!text.contains(place), "{name} holds {place}: {text}");
        }
    }
}

#[test]
fn the_fixed_line_names_the_client_and_nothing_else() {
    assert_eq!(PANIC_LINE, "pigeon-client: internal error");
}
