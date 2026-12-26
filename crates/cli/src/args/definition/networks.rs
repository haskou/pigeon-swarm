// SPDX-License-Identifier: AGPL-3.0-only
//! The builders of the commands about the networks of the account.

use clap::{Arg, Command};

use super::{device_profile, id, path_arg, single_network_id, single_node};

pub(super) fn list_networks() -> Command {
    device_profile(Command::new("list-networks"))
        .about("List the networks of the account and say which of them a node serves to it")
        .long_about(
            "List the networks of the account and say which of them a node serves to it.\n\n\
             Connects to `--node`, proves the account to it and prints one line per network of \
             the account: `network=<hex> status=available`, or \
             `status=not-available-from-this-node`, followed by `reach=<address>` when this \
             device knows other nodes of that network, or `status=not-known` when the node gave \
             no answer that says it. The networks and the addresses come from this device, never \
             from the node.",
        )
        .arg(single_node(
            "The node to ask: a multiaddr ending in `/p2p/<peer-id>`. It learns the account of \
             this device",
        ))
}

pub(super) fn join_network() -> Command {
    device_profile(Command::new("join-network"))
        .about(
            "Add a private network to the account and write the file with which the owner of a \
             node lets the account in",
        )
        .long_about(
            "Add a private network to the account and write the file with which the owner of a \
             node lets the account in.\n\n\
             Signs the next identity document of the account with the network in it, publishes it \
             at the node of the account and writes it, with the device list, to `--member-file`. \
             Both are public, and so is the name of the network from then on. Give the file and, \
             over another way, the account id that the command prints to the owner of the node, \
             who runs `pigeon-node network-member add`. Until then no node serves the network to \
             the account. A command that failed is run again as it was: a document is signed \
             once.",
        )
        .arg(single_node(
            "A node of the network to join: a multiaddr ending in `/p2p/<peer-id>`. This device \
             keeps its address as a way to reach the network",
        ))
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help("The network to join, as the hexadecimal of its id (1 to 255 bytes)")
                .required(true)
                .value_parser(single_network_id),
        )
        .arg(
            path_arg(id::MEMBER_FILE, "member-file", "MEMBER_FILE")
                .help(
                    "Where to write the file for the owner of the node (public data). A file that \
                     is there is replaced; a file of the profile is refused",
                )
                .required(true),
        )
}
