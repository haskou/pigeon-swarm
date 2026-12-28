// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of `publish-device-list` that need no node (spec section 3.2,
//! "A revocation that no node confirmed"): the standing of this device is read
//! from the rows of the SDK before any password is read, so a removed or a
//! standby device is refused with no key derivation (the runs through the real
//! binary are `tests/notices/device_commands/kept.rs`), and the result lines
//! say whether this run published a list. The keys are real device keys.

use clap::Parser as _;
use pigeon_sdk::error::SdkError;

use super::device_commands::{keys, listed, rows_of};
use crate::args::{Cli, Command};
use crate::commands::{
    CommandError,
    publish_device_list::{ListStanding, Publication, refuse_unless_active, report},
};
use crate::notice_support::lower_key;

/// An active device is not refused, whoever else is revoked. Kills: a refusal
/// of the states that may publish.
#[test]
fn an_active_device_may_publish_whatever_state_the_other_rows_have() {
    let [first, second, third] = keys();
    let mut held = listed(&[(1, first), (2, second), (3, third)]);
    held.revoke(&lower_key(&third)).unwrap();

    let refused = refuse_unless_active(&rows_of(&held, &first));

    assert!(refused.is_ok(), "{refused:?}");
}

/// A removed device publishes nothing for any key (ADR 0027 section 2.4). Kills:
/// the removed refusal dropped, or given the standby text.
#[test]
fn a_removed_device_is_refused_with_the_typed_error_of_the_sdk() {
    let [first, second] = keys();
    let mut held = listed(&[(1, first), (2, second)]);
    held.revoke(&lower_key(&second)).unwrap();

    let refused = refuse_unless_active(&rows_of(&held, &second));

    assert!(
        matches!(refused, Err(CommandError::Sdk(SdkError::OwnDeviceRemoved))),
        "{refused:?}"
    );
}

/// A standby device signs nothing for the account. Kills: the standby refusal
/// dropped, or given the removed text.
#[test]
fn a_standby_device_is_refused_with_the_typed_error_of_the_sdk() {
    let [small, large, other] = keys();
    let held = listed(&[(1, other), (2, small)])
        .merge(&listed(&[(2, large)]))
        .unwrap();

    let refused = refuse_unless_active(&rows_of(&held, &small));

    assert!(
        matches!(refused, Err(CommandError::Sdk(SdkError::OwnKeyStandby))),
        "{refused:?}"
    );
}

/// A device whose key no list names yet has no row of its own and is left to
/// the SDK, which refuses what it must. Kills: a refusal for the missing row.
#[test]
fn a_device_with_no_row_of_its_own_is_left_to_the_sdk() {
    let [first, unlisted] = keys();

    let refused = refuse_unless_active(&rows_of(&listed(&[(1, first)]), &unlisted));

    assert!(refused.is_ok(), "{refused:?}");
}

/// The result line says what this run did. Kills: the two lines swapped, a
/// version that is not the one the node serves.
#[test]
fn the_result_line_says_published_or_that_the_node_already_serves_the_list() {
    let mut published = Vec::new();
    let mut settled = Vec::new();

    report(
        ListStanding {
            version: 4,
            publication: Publication::Published,
        },
        &mut published,
    )
    .unwrap();
    report(
        ListStanding {
            version: 3,
            publication: Publication::AlreadyInPlace,
        },
        &mut settled,
    )
    .unwrap();

    assert_eq!(
        String::from_utf8(published).unwrap(),
        "device list published: list version 4\n"
    );
    assert_eq!(
        String::from_utf8(settled).unwrap(),
        "the node already serves the device list kept here: list version 3; nothing was signed\n"
    );
}

/// The command line of `publish-device-list` reaches its own arguments: the
/// profile, the node, the network and the password file, and nothing else. Kills: the match
/// arm of the command deleted, a flag read into the wrong field.
#[test]
fn the_command_line_names_the_profile_the_node_the_network_and_the_password_file() {
    let node = "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
    let line = [
        "pigeon-cli",
        "publish-device-list",
        "--profile",
        "alice.db",
        "--node",
        node,
        "--network",
        "6e31",
        "--password-file",
        "password.txt",
    ];

    let cli = Cli::try_parse_from(line).expect("a valid `publish-device-list`");

    let Command::PublishDeviceList(args) = cli.command else {
        panic!("not a `publish-device-list`: {:?}", cli.command);
    };
    assert_eq!(args.node, node);
    assert_eq!(args.network.0, b"n1");
    assert_eq!(args.profile.profile.to_str(), Some("alice.db"));
    assert_eq!(
        args.profile
            .password_file
            .as_deref()
            .and_then(std::path::Path::to_str),
        Some("password.txt")
    );
}

/// The two texts of a device list that no node confirmed, chosen by the kept
/// fact: kept, it says so; not kept, it says nothing was kept. Both name the
/// command to run again. Kills: the branches swapped, an empty or a constant
/// text.
#[test]
fn the_failure_text_follows_the_kept_fact() {
    let kept = CommandError::DeviceListNotPublished { kept: true }.to_string();
    let not_kept = CommandError::DeviceListNotPublished { kept: false }.to_string();

    assert_eq!(
        kept,
        "the device list is kept on this device and no node confirmed it; run \
         publish-device-list again"
    );
    assert_eq!(not_kept, "nothing was kept; run publish-device-list again");
}
