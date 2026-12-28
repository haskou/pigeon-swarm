// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: the owner adds, lists and removes the accounts of a private
//! network and issues tokens for it, on the stores that a node made (ADR 0038 sections
//! 2.2 and 2.4).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};

use crate::{
    common::records::{Account, Device},
    node_identity::fixture::{OPERATOR_KEY, Place, bare, node, serve},
    private_network_process::seal_key_file,
};

/// The network of these tests, and its flags.
const NETWORK: u8 = 0x0a;
const NETWORK_FLAGS: [&str; 4] = ["--private-network", "0a", "--private-max-mailboxes", "0a=2"];

fn place_with_key_file() -> Place {
    let place = Place::new();
    seal_key_file(&place.data_dir, &OPERATOR_KEY, NETWORK, NETWORK);
    place
}

fn serving(place: &Place) -> Command {
    let mut command = node(place, Some(&place.key_file), "trace");
    command.args(NETWORK_FLAGS);
    command
}

fn command(place: &Place, arguments: &[&str]) -> Output {
    bare(place, "trace")
        .arg("--operator-key-file")
        .arg(&place.key_file)
        .args(NETWORK_FLAGS)
        .args(arguments)
        .output()
        .expect("cannot run pigeon-node")
}

fn printed(output: &Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// The reason of a command that did nothing and printed nothing.
fn refused(output: &Output) -> String {
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
fn an_account_is_added_listed_and_removed_beside_a_serving_node() {
    let place = place_with_key_file();
    let mut serving = serve(serving(&place));
    let (account, device) = (Account::alice(), Device::new(1));
    let mut bytes = Vec::new();
    for record in [account.doc(1, &["public", "\n"]), account.list(1, &device)] {
        bytes.extend(u32::try_from(record.len()).unwrap().to_be_bytes());
        bytes.extend(record);
    }
    let file = place.root.join("member");
    std::fs::write(&file, bytes).unwrap();
    let add = [
        "network-member",
        "add",
        "--network",
        "0a",
        file.to_str().unwrap(),
    ];
    let list = ["network-member", "list", "--network", "0a"];

    let added = printed(&command(&place, &add));
    let id = added
        .strip_prefix("added ")
        .and_then(|rest| rest.strip_suffix("\ndevice-list-version 1\nactive-devices 1\n"))
        .unwrap();
    assert_eq!(
        printed(&command(&place, &list)),
        format!("{id} lists_network yes active_devices 1\n")
    );
    let remove = ["network-member", "remove", "--network", "0a", id];
    assert_eq!(
        printed(&command(&place, &remove)),
        format!("removed {id}\n")
    );
    assert_eq!(printed(&command(&place, &list)), "");
    let again = refused(&command(&place, &remove));
    assert!(again.contains("does not have this account"), "{again}");

    let log = serving.stop();
    assert!(!log.contains(id), "the log names an account:\n{log}");
}

/// A token is issued while no node serves, and the lock is held for that alone.
#[test]
fn a_token_is_issued_for_the_network_alone_and_never_beside_a_serving_node() {
    let place = place_with_key_file();
    let issue = ["admission-token", "issue", "--network", "0a"];
    let list = ["admission-token", "list", "--network", "0a"];
    let no_stores = refused(&command(&place, &issue));
    assert!(
        no_stores.contains("start the node with it once"),
        "{no_stores}"
    );
    let mut first = serve(serving(&place));
    assert!(refused(&command(&place, &issue)).contains("in use"));
    first.stop();

    let issued = printed(&command(&place, &issue));
    let id = issued
        .lines()
        .find_map(|line| line.strip_prefix("id "))
        .unwrap();

    let listed = printed(&command(&place, &list));
    assert!(
        listed.starts_with(&format!("{id} expires_at_ms ")),
        "{listed}"
    );
    assert_eq!(printed(&command(&place, &["admission-token", "list"])), "");
    // The second one is the last: the network takes two mailboxes.
    printed(&command(&place, &issue));
    let full = refused(&command(&place, &issue));
    assert!(full.contains("as many unspent"), "{full}");

    let other = ["admission-token", "list", "--network", "0b"];
    let unknown = refused(&command(&place, &other));
    assert!(unknown.contains("--network"), "{unknown}");
}
