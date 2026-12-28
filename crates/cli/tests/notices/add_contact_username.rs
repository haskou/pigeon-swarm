// SPDX-License-Identifier: AGPL-3.0-only
//! `add-contact --username` with the real binary: each way it ends has a text of its own, and the
//! exit codes are the ones of every command: 0, 1 for a failure and 2 for wrong arguments.

use std::path::Path;

use super::{
    NETWORK_HEX, PASSWORD, exclusive_memory_lock,
    notice_support::{account_with_one_device, damage_the_directory, publish_username},
    run, stderr_of, stdout_of,
};

/// What a run ended with: the exit code, standard output and standard error.
type Ended = (Option<i32>, String, String);

fn add(profile: &Path, username: &str, node: &str) -> Ended {
    let line = [
        "add-contact",
        "--username",
        username,
        "--node",
        node,
        "--network",
        NETWORK_HEX,
    ];
    let output = run(&line, profile, &format!("{PASSWORD}\n"));
    (output.status.code(), stdout_of(&output), stderr_of(&output))
}

#[track_caller]
fn assert_failed((code, stdout, stderr): &Ended, reason: &str) {
    assert_eq!(*code, Some(1), "{stderr}");
    assert_eq!(stdout, "");
    assert!(
        stderr.contains(&format!("pigeon-cli: {reason}")),
        "{stderr}"
    );
}

#[test]
fn each_way_a_lookup_ends_has_its_own_text() {
    let _lock = exclusive_memory_lock();
    let (adder, mut alice) = (account_with_one_device(), account_with_one_device());
    let username = publish_username(&alice.address, &alice.first_profile, "alice").to_string();
    let nobody = username.replace("alice", "alicia");
    let add = |username: &str, node: &str| add(&adder.first_profile, username, node);
    damage_the_directory(&adder.node);

    let not_found = add(&nobody, &alice.address);
    let refused = add(&username, &adder.address);
    let (code, stdout, stderr) = add(&username, &alice.address);
    alice.node.stop();
    let not_reached = add(&username, &alice.address);

    assert_failed(&not_found, "no account holds this username at the node");
    assert_failed(&refused, "the node refused the lookup of the username");
    assert_failed(
        &not_reached,
        "cannot reach the node to look up the username",
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.starts_with("contact added: unverified\nsafety number: "),
        "{stdout}"
    );
}

#[test]
fn text_that_is_no_full_username_is_a_wrong_argument() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("never-made.db");

    let (code, stdout, stderr) = add(&profile, "alice", "a node");

    assert_eq!(code, Some(2), "{stderr}");
    assert_eq!(stdout, "");
    assert!(stderr.contains("the full handle has no suffix"), "{stderr}");
}
