// SPDX-License-Identifier: AGPL-3.0-only
//! The texts about the networks that do not know a revocation yet, on values.

use pigeon_sdk::{NetworkId, UnreachedNetwork, UnreachedReason, error::SdkError};

use super::{write_after_a_revocation, write_left, write_networks_not_checked, write_waiting};

const PRIVATE_HEX: &str = "66616d696c79";
const PUBLIC_HEX: &str = "7075626c6963";

fn network(name: &str, reason: UnreachedReason) -> UnreachedNetwork {
    UnreachedNetwork::new(NetworkId::new(name.as_bytes().to_vec()).unwrap(), reason)
}

/// The private network waits for the next check, the public one for the password.
fn both() -> [UnreachedNetwork; 2] {
    [
        network("family", UnreachedReason::NextCheck),
        network("public", UnreachedReason::Password),
    ]
}

fn after(unreached: &[UnreachedNetwork], own: bool) -> String {
    let mut text = Vec::new();
    write_after_a_revocation(&mut text, unreached, own).unwrap();
    String::from_utf8(text).unwrap()
}

fn waiting(unreached: &[UnreachedNetwork]) -> String {
    let mut text = Vec::new();
    write_waiting(&mut text, unreached).unwrap();
    String::from_utf8(text).unwrap()
}

#[test]
fn nothing_is_said_when_every_network_knows_the_revocation() {
    assert_eq!(after(&[], false), "");
    assert_eq!(after(&[], true), "");
    assert_eq!(waiting(&[]), "");
}

#[test]
fn each_network_is_one_line_with_the_command_that_goes_on() {
    assert_eq!(
        waiting(&both()),
        format!(
            "revocation not known in network {PRIVATE_HEX}: waiting: pigeon-cli receive with \
             --network {PRIVATE_HEX} tries again\n\
             revocation not known in network {PUBLIC_HEX}: needs your password: run pigeon-cli \
             publish-device-list --profile <PROFILE> --node <NODE> --network {PUBLIC_HEX}\n"
        )
    );
    assert_eq!(
        waiting(&[network("public", UnreachedReason::AnotherDevice)]),
        format!(
            "revocation not known in network {PUBLIC_HEX}: waiting for another device of the \
             account, which tells it once it is open\n"
        )
    );
}

#[test]
fn a_network_whose_use_ended_names_the_command_that_still_works_there() {
    let text = waiting(&[network("family", UnreachedReason::NetworkNotInUse)]);

    assert_eq!(
        text,
        format!(
            "revocation not known in network {PRIVATE_HEX}: this device no longer uses it: run \
             pigeon-cli publish-device-list --profile <PROFILE> --node <NODE> --network \
             {PRIVATE_HEX}\n"
        )
    );
}

#[test]
fn a_revocation_names_its_networks_and_what_they_still_allow() {
    let text = after(&both(), false);

    assert_eq!(
        text,
        format!(
            "The device is removed. These networks do not know it yet: {PRIVATE_HEX}, \
             {PUBLIC_HEX}. Until they do, it can still read there who is in the network, and \
             contacts there can still send it messages.\n{}",
            waiting(&both())
        )
    );
}

#[test]
fn the_revocation_of_this_device_names_another_device_and_no_command_of_this_one() {
    let text = after(&[network("family", UnreachedReason::AnotherDevice)], true);

    assert_eq!(
        text,
        format!(
            "This device is removed. These networks do not know it yet: {PRIVATE_HEX}. Until \
             they do, it can still read there who is in the network, and contacts there can \
             still send it messages. Open another device of the account: it learns the removal \
             and tells these networks. If no other device is active, recover the account with \
             the recovery seed. The recovered device can tell the public network only, not a \
             private one.\n"
        )
    );
}

fn not_checked(own: bool) -> String {
    let mut text = Vec::new();
    write_networks_not_checked(&mut text, own).unwrap();
    String::from_utf8(text).unwrap()
}

#[test]
fn a_revocation_that_could_not_check_the_networks_says_so() {
    let told = "The networks of the account could not be checked. If another device of the \
                account joined a network that this device does not know, that network does not \
                know the removal. ";
    assert_eq!(
        not_checked(false),
        format!(
            "{told}Run pigeon-cli receive with --network {PUBLIC_HEX} later: it reads them, and \
             pigeon-cli devices then names each network that is left. If this device no longer uses \
             that network, run pigeon-cli use-network with --network {PUBLIC_HEX} first.\n"
        )
    );
    assert_eq!(
        not_checked(true),
        format!(
            "{told}Open another device of the account: it reads them and tells the networks that \
             are left.\n"
        )
    );
}

#[test]
fn networks_that_cannot_be_read_are_told_as_any_network_and_change_no_result() {
    let told = |left| {
        let mut text = Vec::new();
        write_left(left, &mut text).unwrap();
        String::from_utf8(text).unwrap()
    };

    assert_eq!(
        told(Err(SdkError::NoNodeAddress)),
        "The networks that do not know a revocation yet could not be read, so a revoked device \
         may still have access in any network of the account. Run pigeon-cli publish-device-list \
         --profile <PROFILE> --node <NODE> --network <NETWORK> once for each network.\n"
    );
    assert_eq!(told(Ok(both().to_vec())), waiting(&both()));
}

#[test]
fn no_text_says_that_the_device_is_removed_everywhere() {
    for text in [
        after(&both(), false),
        after(&both(), true),
        waiting(&both()),
        not_checked(false),
        not_checked(true),
    ] {
        assert!(!text.contains("everywhere"), "{text}");
    }
}
