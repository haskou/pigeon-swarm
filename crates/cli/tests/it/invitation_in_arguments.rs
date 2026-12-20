// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: an invitation text in any element of the command line is refused before
//! the line is parsed, so the refusal of the parser, which repeats the value it refuses, never
//! shows it. The text is a canary: a bearer token in another form.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Stdio};

const CANARY: &str = "PIGEON://INVITE/CANARY0123456789";

fn run(args: &[&str]) -> (bool, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("cannot start pigeon-cli");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn an_invitation_as_a_second_positional_is_refused_without_repeating_it() {
    let (ok, stdout, stderr) = run(&[
        "accept-invitation",
        "--profile",
        "p",
        "--network",
        "70",
        "-",
        CANARY,
    ]);

    assert!(!ok);
    assert!(stderr.contains("not given as an argument"), "{stderr}");
    assert!(!stderr.contains("CANARY") && !stdout.contains("CANARY"));
}

#[test]
fn an_invitation_as_the_value_of_a_flag_is_refused_without_repeating_it() {
    for flag in ["--network", "--profile", "--password-file"] {
        let (ok, stdout, stderr) = run(&["accept-invitation", flag, CANARY, "-"]);

        assert!(!ok, "{flag}");
        assert!(stderr.contains("not given as an argument"), "{stderr}");
        assert!(
            !stderr.contains("CANARY") && !stdout.contains("CANARY"),
            "{flag}"
        );
    }
}

#[test]
fn an_invitation_in_the_line_of_another_command_is_refused_too() {
    let (ok, _, stderr) = run(&["send", &CANARY.to_ascii_lowercase()]);

    assert!(!ok);
    assert!(stderr.contains("not given as an argument"), "{stderr}");
    assert!(!stderr.to_ascii_lowercase().contains("canary"));
}
