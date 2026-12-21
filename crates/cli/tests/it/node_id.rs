// SPDX-License-Identifier: AGPL-3.0-only
//! `node-id` with the real binary: the grammar and the refusals of the typed node address on the
//! command line, and the answer against a running `pigeon-node` (the full address with the ID of
//! the authenticated handshake, its short form, and the note to compare). The case table of the
//! grammar is in `pigeon-sdk` (`node_address::tests`); each refused form is run here once to show
//! that the binary refuses it with exit code 2, prints nothing on standard output and touches no
//! network or file.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    net::TcpListener,
    path::Path,
    process::{Command, Output, Stdio},
};

// The node helper of `pigeon-libp2p-client`, shared with these tests (ADR 0028 section 2.4).
#[path = "../../../libp2p-client/tests/support/node_process.rs"]
mod node_process;

use node_process::NodeProcess;

/// `node-id` takes its one address on the command line, so the test types it there: nothing is
/// recorded.
fn type_node(_address: &str) {}

use super::forget_key_store_attempts::files_in;

/// `node-id` with `address`, run in `directory` with `directory` as home, so a file written
/// anywhere it may write would show.
fn run_in(directory: &Path, address: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env_remove("RUST_LOG")
        .env("NO_COLOR", "1")
        .env("HOME", directory)
        .current_dir(directory)
        .arg("node-id")
        .arg(address)
        .stdin(Stdio::null())
        .output()
        .expect("cannot start pigeon-cli")
}

/// What the command wrote on standard output.
fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Runs `address` and asserts the refusal of the grammar: exit code 2, nothing on standard
/// output, `reason` on standard error and no file written.
fn assert_refused(address: &str, reason: &str) {
    let directory = tempfile::tempdir().unwrap();
    let output = run_in(directory.path(), address);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{address}: {stderr}");
    assert_eq!(stdout_text(&output), "", "{address}");
    assert!(stderr.contains(reason), "{address}: {stderr}");
    assert!(files_in(directory.path()).is_empty(), "{address}");
}

#[test]
fn a_name_without_a_port_is_refused() {
    assert_refused("node.example.org", "the node address has no port");
}

#[test]
fn a_name_with_an_empty_port_is_refused() {
    assert_refused("node.example.org:", "the node address has no port");
}

#[test]
fn a_port_that_is_not_a_number_is_refused() {
    assert_refused("node.example.org:http", "the port is not a number");
    assert_refused("node.example.org:+80", "the port is not a number");
}

#[test]
fn a_port_outside_one_to_65535_is_refused() {
    for port in ["0", "65536", "123456"] {
        assert_refused(
            &format!("node.example.org:{port}"),
            "the port is not between 1 and 65535",
        );
    }
}

#[test]
fn an_empty_name_is_refused() {
    assert_refused(":2049", "the node name is empty");
}

#[test]
fn a_name_longer_than_253_characters_is_refused() {
    let name = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    );
    assert_eq!(name.len(), 254);
    assert_refused(
        &format!("{name}:1"),
        "the node name is longer than 253 characters",
    );
}

#[test]
fn a_name_with_a_character_outside_letters_digits_hyphens_and_dots_is_refused() {
    for name in [
        "n\u{f6}de.example.org",
        "node_one.example.org",
        "user@node.example.org",
        "node.example.org/path",
    ] {
        assert_refused(
            &format!("{name}:1"),
            "the node name holds a character other than letters, digits, hyphens and dots",
        );
    }
}

#[test]
fn a_full_node_address_is_not_a_typed_node() {
    assert_refused(
        "/dns/node.example.org/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA",
        "the node address has no port",
    );
}

#[test]
fn a_name_with_an_empty_part_is_refused() {
    for name in [
        "node..example.org",
        ".node.example.org",
        "node.example.org.",
    ] {
        assert_refused(&format!("{name}:1"), "the node name has an empty part");
    }
}

#[test]
fn a_name_that_is_an_address_no_node_can_be_at_is_refused_before_a_connection() {
    for address in ["0.0.0.0:2049", "255.255.255.255:2049", "224.0.0.1:2049"] {
        let directory = tempfile::tempdir().unwrap();
        let output = run_in(directory.path(), address);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{address}: {stderr}");
        assert_eq!(stdout_text(&output), "", "{address}");
        assert!(
            stderr.contains("pigeon-cli: cannot reach the node")
                && stderr.contains("the name resolves to an address no node can be at"),
            "{address}: {stderr}"
        );
    }
}

#[test]
fn a_port_with_no_node_exits_1_with_the_cause_and_prints_nothing_on_standard_output() {
    // A port that was free a moment ago and has no listener now.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let directory = tempfile::tempdir().unwrap();
    let output = run_in(directory.path(), &format!("127.0.0.1:{port}"));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout_text(&output), "");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("pigeon-cli: cannot reach the node"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        files_in(directory.path()).is_empty(),
        "the command wrote a file"
    );
}

/// The port and the ID of the address that a node reports on its `LISTEN` line.
fn port_and_id(listen: &str) -> (u16, String) {
    let (rest, id) = listen.rsplit_once("/p2p/").unwrap();
    let port = rest.rsplit_once("/tcp/").unwrap().1.parse().unwrap();
    (port, id.to_owned())
}

/// The lines of standard output of a successful run.
fn answer(directory: &Path, address: &str) -> Vec<String> {
    let output = run_in(directory, address);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{address}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_id_of_a_node_typed_as_an_address_and_port_is_printed_with_its_short_form_and_the_note() {
    let node = NodeProcess::spawn();
    let (port, id) = port_and_id(&node.address());
    let directory = tempfile::tempdir().unwrap();

    let lines = answer(directory.path(), &format!("127.0.0.1:{port}"));

    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(
        lines[0],
        format!("address /ip4/127.0.0.1/tcp/{port}/p2p/{id}")
    );
    assert_eq!(lines[1], format!("short-id {}", &id[id.len() - 16..]));
    assert!(
        lines[2].starts_with("Compare the short ID with the owner of the node")
            && lines[2].contains("--peer of pigeon-node")
            && lines[2].ends_with("Nothing was saved and no peer was added."),
        "{}",
        lines[2]
    );
    // Nothing was written where the command ran, and the node was not told of a peer.
    assert!(
        files_in(directory.path()).is_empty(),
        "the command wrote a file"
    );
}

#[test]
fn the_id_of_a_node_typed_as_a_name_and_port_is_printed_with_the_ip_address_that_connected() {
    let node = NodeProcess::spawn();
    let (port, id) = port_and_id(&node.address());
    let directory = tempfile::tempdir().unwrap();

    let lines = answer(directory.path(), &format!("localhost:{port}"));

    // The typed name is replaced by the IP address that connected: `pigeon-node` dials no name.
    assert!(
        lines[0].starts_with("address /ip4/") || lines[0].starts_with("address /ip6/"),
        "{lines:?}"
    );
    assert!(
        lines[0].ends_with(&format!("/tcp/{port}/p2p/{id}")),
        "{lines:?}"
    );
    assert!(!lines[0].contains("/dns"), "{lines:?}");
    assert_eq!(lines[1], format!("short-id {}", &id[id.len() - 16..]));
}

#[test]
fn two_nodes_print_two_different_ids_and_a_second_run_prints_the_same_one() {
    let first = NodeProcess::spawn();
    let second = NodeProcess::spawn();
    let (first_port, first_id) = port_and_id(&first.address());
    let (second_port, second_id) = port_and_id(&second.address());
    let directory = tempfile::tempdir().unwrap();

    let at_first = answer(directory.path(), &format!("127.0.0.1:{first_port}"));
    let at_second = answer(directory.path(), &format!("127.0.0.1:{second_port}"));
    let again = answer(directory.path(), &format!("127.0.0.1:{first_port}"));

    assert_ne!(first_id, second_id);
    assert!(at_first[0].ends_with(&first_id), "{at_first:?}");
    assert!(at_second[0].ends_with(&second_id), "{at_second:?}");
    assert_eq!(at_first, again);
}
