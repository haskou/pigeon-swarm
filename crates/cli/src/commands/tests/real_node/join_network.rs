// SPDX-License-Identifier: AGPL-3.0-only
//! `join-network` and `list-networks` against real nodes: the file of the first command is the one
//! that `pigeon-node network-member add` takes, and the second one says of each node what it
//! serves to the account.

use std::{
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{NetworkId, Profile};

use crate::{
    args::{DialArgs, JoinNetworkArgs, ListNetworksArgs, NetworkIdBytes, ProfileArgs},
    commands::{CommandError, join_network, list_networks, networks::hand_over, tests::block_on},
    notice_support::{
        OneDevice, PASSWORD, account_with_one_device_at, connector, identity_node_with,
        node_process::PRIVATE_NETWORK, observe_served_list, recovery_of, reopen,
    },
};

const PUBLIC: &str = "7075626c6963";

/// How long the node may take to see an account that its owner added: it looks once a second.
const TAKEN_WITHIN: Duration = Duration::from_secs(30);

fn profile_args(account: &OneDevice) -> ProfileArgs {
    ProfileArgs {
        profile: account.first_profile.clone(),
        password_file: None,
    }
}

/// `join-network` at the node of the account: what it printed.
fn join(
    account: &OneDevice,
    profile: &Profile,
    network: &[u8],
    member_file: PathBuf,
) -> Result<String, CommandError> {
    let args = JoinNetworkArgs {
        profile: profile_args(account),
        node: account.address.clone(),
        network: NetworkIdBytes(network.to_vec()),
        member_file,
        dial: DialArgs::default(),
    };
    let mut out = Vec::new();
    block_on(join_network(&args, profile, &mut out))?;
    Ok(String::from_utf8(out).unwrap())
}

/// `list-networks` at `node`: its lines, in the order of their text.
fn list(account: &OneDevice, profile: &Profile, node: &str) -> Vec<String> {
    let args = ListNetworksArgs {
        profile: profile_args(account),
        node: node.to_owned(),
        dial: DialArgs::default(),
    };
    let mut out = Vec::new();
    block_on(list_networks(&args, profile, &mut out)).unwrap();
    let mut lines: Vec<_> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    lines.sort_unstable();
    lines
}

fn line(network: &str, status: &str) -> String {
    format!("network={network} status={status}")
}

#[test]
fn the_owner_of_a_node_lets_an_account_in_with_the_file_of_its_join() {
    let account =
        account_with_one_device_at(identity_node_with(&["--private-network", PRIVATE_NETWORK]));
    let profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    let file = account.directory.path().join("member");

    let printed = join(&account, &profile, b"n1", file.clone()).unwrap();

    let after_the_name = printed.strip_prefix("account-id ").unwrap();
    let (account_id, of_the_list) = after_the_name.split_once('\n').unwrap();
    assert_eq!(account_id.len(), 64);
    assert_eq!(of_the_list, "device-list-version 1\nactive-devices 1\n");
    assert_eq!(
        list(&account, &profile, &account.address),
        [
            line(PRIVATE_NETWORK, "not-available-from-this-node"),
            line(PUBLIC, "available"),
        ],
        "the owner of the node has not let the account in"
    );
    assert_eq!(
        account.node.add_member(&file),
        format!("added {after_the_name}"),
        "the owner reads the numbers that the person reads"
    );
    let added = Instant::now();
    let both = [
        line(PRIVATE_NETWORK, "available"),
        line(PUBLIC, "available"),
    ];
    while list(&account, &profile, &account.address) != both {
        assert!(added.elapsed() < TAKEN_WITHIN, "the member is not served");
        thread::sleep(Duration::from_millis(250));
    }
}

/// Another device joins the account after the file was made, and this device keeps the list
/// with it before the numbers are told: they are those of the list in the file, which the node
/// of the owner reads there.
#[test]
fn the_numbers_told_are_those_of_the_file_when_the_list_changes_after_it() {
    let account =
        account_with_one_device_at(identity_node_with(&["--private-network", PRIVATE_NETWORK]));
    let profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    let network = NetworkId::new(b"n1".to_vec()).unwrap();
    let joined = block_on(profile.join_network(&connector(), &network, &account.address)).unwrap();
    let second = account.directory.path().join("second.db");
    block_on(async {
        let candidate = recovery_of(&account.address, &account.seed).await;
        candidate
            .activate(&connector(), &second, PASSWORD.as_bytes(), 1, &SystemClock)
            .await
            .unwrap();
    });
    observe_served_list(&profile, &account.seed, &account.address);
    let kept = profile.published_records(&joined.account_id);
    assert_eq!(kept.unwrap().unwrap().device_list().version(), 2);
    let file = account.directory.path().join("member");
    let mut out = Vec::new();

    hand_over(&joined, &file, &mut out).unwrap();

    let told = String::from_utf8(out).unwrap();
    let told = told.strip_prefix("account-id ").unwrap();
    let (_, numbers) = told.split_once('\n').unwrap();
    assert_eq!(numbers, "device-list-version 1\nactive-devices 1\n");
    assert_eq!(account.node.add_member(&file), format!("added {told}"));
}

#[test]
fn another_node_and_a_node_that_is_gone_are_told_apart() {
    let account = account_with_one_device_at(identity_node_with(&[]));
    let profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    let file = account.directory.path().join("member");
    join(&account, &profile, b"n1", file).unwrap();
    let (mut other, address) = identity_node_with(&[]);

    let elsewhere = format!("not-available-from-this-node reach={}", account.address);
    assert_eq!(
        list(&account, &profile, &address),
        [line(PRIVATE_NETWORK, &elsewhere), line(PUBLIC, "available")]
    );
    other.stop();
    assert_eq!(
        list(&account, &profile, &address),
        [
            line(PRIVATE_NETWORK, "not-known"),
            line(PUBLIC, "not-known")
        ]
    );
}

#[test]
fn the_public_network_is_not_joined_and_no_file_is_written() {
    let account = account_with_one_device_at(identity_node_with(&[]));
    let profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    let file = account.directory.path().join("member");

    let refused = join(&account, &profile, b"public", file.clone()).unwrap_err();

    assert!(matches!(refused, CommandError::JoinNetwork(_)), "{refused}");
    assert_eq!(
        refused.to_string(),
        "the account is in the public network already"
    );
    assert!(!file.exists());
}
