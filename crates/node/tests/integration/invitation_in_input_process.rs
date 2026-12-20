// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: an invitation given as the value of a flag, or as the
//! value of a `PIGEON_` variable, stops the start with a non-zero exit, and no
//! byte of the value reaches the standard output or the standard error. The
//! argument parser alone would echo a value it cannot read.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Output;

use crate::node_identity::fixture::{Place, bare};

/// Stands for the token of an invitation; it must never be printed.
const CANARY: &str = "CANARYCANARYCANARY0123456789";

fn invitation() -> String {
    format!("PIGEON://INVITE/{CANARY}")
}

fn assert_refused_without_the_value(output: &Output) {
    assert!(!output.status.success(), "{output:?}");
    for (name, bytes) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
        let text = String::from_utf8_lossy(bytes).to_ascii_uppercase();
        assert!(!text.contains("CANARY"), "{name} holds the value: {text}");
        assert!(
            !text.contains("PIGEON://"),
            "{name} holds the prefix: {text}"
        );
    }
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("holds an invitation"),
        "{output:?}"
    );
}

#[test]
fn an_invitation_in_a_flag_value_stops_the_node_and_is_not_echoed() {
    let place = Place::new();

    let output = bare(&place, "info")
        .arg("--listen")
        .arg(invitation())
        .output()
        .expect("cannot run pigeon-node");

    assert_refused_without_the_value(&output);
}

#[test]
fn an_invitation_in_a_flag_of_the_equals_form_stops_the_node_and_is_not_echoed() {
    let place = Place::new();

    let output = bare(&place, "info")
        .arg(format!("--peer={}", invitation().to_ascii_lowercase()))
        .output()
        .expect("cannot run pigeon-node");

    assert_refused_without_the_value(&output);
}

#[test]
fn an_invitation_in_a_pigeon_variable_stops_the_node_and_is_not_echoed() {
    let place = Place::new();

    let output = bare(&place, "info")
        .env("PIGEON_LISTEN", invitation())
        .output()
        .expect("cannot run pigeon-node");

    assert_refused_without_the_value(&output);
}
