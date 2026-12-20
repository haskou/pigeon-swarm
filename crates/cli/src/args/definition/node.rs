// SPDX-License-Identifier: AGPL-3.0-only
//! The builder of `node-id`: one positional argument, the node as a name and a port. The value
//! parser is the grammar of the typed node address of `pigeon-sdk`, so this command and every
//! other typed address refuse the same forms; no rule is written here.

use clap::{Arg, Command};
use pigeon_sdk::node_address::{NodeAddressError, NodeEndpoint};

use super::id;

pub(super) fn node_id() -> Command {
    Command::new("node-id")
        .about(
            "Connect to a node typed as a name and a port and print the node ID that its \
             handshake proved, to compare and to paste into `--peer` of `pigeon-node`",
        )
        .long_about(
            "Connect to a node typed as a name and a port and print the node ID that its \
             handshake proved, to compare and to paste into `--peer` of `pigeon-node`.\n\n\
             The name is ASCII letters, digits, hyphens and dots, the port is 1 to 65535, and \
             nothing else is accepted. The ID comes from the authenticated handshake of the \
             connection and from nothing else. Opens no profile, reads no password, writes \
             nothing to disk and adds no peer: compare the short ID with the owner of the node \
             over a channel you trust, then paste the printed address into `--peer`.",
        )
        .arg(
            Arg::new(id::ADDRESS)
                .value_name("NAME:PORT")
                .help("The node as a name and a port, for example `node.example.org:2049`")
                .required(true)
                .value_parser(typed_node),
        )
}

/// Reads the node as the typed node address of the SDK reads it.
fn typed_node(text: &str) -> Result<NodeEndpoint, NodeAddressError> {
    NodeEndpoint::parse(text)
}
