// SPDX-License-Identifier: AGPL-3.0-only
//! `end-network` and `use-network` over a profile that no node knows, and their texts on values.
//! The rows behind them are tested in `pigeon-store` and `pigeon-sdk`, and a waiting revocation in
//! `commands/tests/real_node/revoke_networks.rs`.

use pigeon_sdk::{NodeRoles, Profile, error::SdkError};

use super::{CommandError, end_network, use_network};
use crate::{
    args::{EndNetworkArgs, NetworkIdBytes, ProfileArgs, UseNetworkArgs},
    commands::messenger,
    failure,
    notice_support::{connector, runtime, unpublished_profile},
};

/// Nobody listens there: a dial is refused at once.
const NODE: &str = "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

fn args_of_the_profile() -> ProfileArgs {
    ProfileArgs {
        profile: "p.db".into(),
        password_file: None,
    }
}

/// `end-network` of `network`: its error or what it wrote.
fn end(profile: &Profile, network: &[u8]) -> Result<String, CommandError> {
    let args = EndNetworkArgs {
        profile: args_of_the_profile(),
        network: NetworkIdBytes(network.to_vec()),
        even_if_revocation_waits: false,
    };
    let mut output = Vec::new();
    end_network(&args, profile, &mut output)?;
    Ok(String::from_utf8(output).unwrap())
}

/// `use-network` of `network`: its error or what it wrote.
fn use_again(profile: &Profile, network: &[u8]) -> Result<String, CommandError> {
    let args = UseNetworkArgs {
        profile: args_of_the_profile(),
        network: NetworkIdBytes(network.to_vec()),
    };
    let mut output = Vec::new();
    use_network(&args, profile, &mut output)?;
    Ok(String::from_utf8(output).unwrap())
}

/// Opens the inbox of `network` at a node that does not answer: this device uses the network from
/// then on, and the call fails.
fn open_the_inbox(profile: &Profile, network: &[u8]) -> SdkError {
    let messenger = messenger(profile, connector()).unwrap();
    let network = pigeon_sdk::NetworkId::new(network.to_vec()).unwrap();
    let roles = NodeRoles::choose(&[NODE.to_owned()]).unwrap();
    let opened = runtime().block_on(messenger.publish_inbox(&network, &roles));
    opened.err().expect("nobody listens there")
}

#[test]
fn the_end_the_second_end_and_the_new_use_each_say_what_they_did() {
    let (_directory, profile) = unpublished_profile();
    for network in [&b"family"[..], b"public"] {
        assert_ne!(open_the_inbox(&profile, network), SdkError::NetworkNotInUse);
    }

    let first = end(&profile, b"family").unwrap();
    let again = end(&profile, b"family").unwrap();
    let last = end(&profile, b"public").unwrap();

    let body = "unsent texts deleted: 0\n\
                copies of messages ended: 0\n\
                No node and no contact was told. Contacts may still write to this device there, \
                and it does not read it. Other devices of this account are not changed.\n";
    assert_eq!(
        first,
        format!("network 66616d696c79: this device no longer uses it\n{body}")
    );
    assert_eq!(
        again,
        "network 66616d696c79: this device does not use it; nothing was changed\n"
    );
    assert_eq!(
        last,
        format!(
            "network 7075626c6963: this device no longer uses it\n{body}This device now uses no \
             network and receives no messages.\n"
        )
    );
    assert_eq!(
        open_the_inbox(&profile, b"family"),
        SdkError::NetworkNotInUse
    );

    let used = use_again(&profile, b"family").unwrap();
    let twice = use_again(&profile, b"family").unwrap();

    assert_eq!(
        used,
        "network 66616d696c79: this device uses it again. Run receive to open its mailbox. \
         Contacts are told after that.\n"
    );
    assert_eq!(
        twice,
        "network 66616d696c79: its use was not ended on this device; nothing was changed\n"
    );
    assert_ne!(
        open_the_inbox(&profile, b"family"),
        SdkError::NetworkNotInUse
    );
}

#[test]
fn a_network_id_that_is_empty_is_refused() {
    let (_directory, profile) = unpublished_profile();

    let refused = [end(&profile, b""), use_again(&profile, b"")];

    for refused in refused {
        assert!(
            matches!(refused, Err(CommandError::InvalidNetwork)),
            "{refused:?}"
        );
    }
}

#[test]
fn the_refusals_name_the_network_and_the_commands_that_go_on() {
    let waits = |record_unreadable| CommandError::RevocationWaits {
        network: "70".to_owned(),
        record_unreadable,
    };
    let ended = CommandError::NetworkUseEnded {
        network: "70".to_owned(),
    };

    let texts = [waits(false), waits(true), ended].map(|error| failure::lines(&error));

    assert_eq!(
        texts,
        [
            [
                "a removed device may still have access to network 70, because no node there has \
                 taken the device list yet. Run publish-device-list with a node of that network \
                 first, or repeat with --even-if-revocation-waits. Nothing was changed."
            ],
            [
                "it is not known whether a revocation has reached network 70: its record on this \
                 device cannot be read. A removed device may still have access there. Run \
                 publish-device-list with a node of that network first, then repeat with \
                 --even-if-revocation-waits. Nothing was changed."
            ],
            ["this device no longer uses network 70. Run use-network to use it again."],
        ]
    );
}
