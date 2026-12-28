// SPDX-License-Identifier: AGPL-3.0-only
//! The builder of `add-contact`: a contact card, or a full username and the node that is asked for
//! it. The value parser of the username is the one parser of the SDK; no rule is written here.

use clap::{Arg, ArgGroup, Command};
use pigeon_sdk::handle::{FullHandle, FullHandleError};

use super::{PUBLIC_NETWORK_HEX, id, network, path_arg, single_node, with_profile};

/// `add-contact`: the contact is stored unverified, and its safety number is printed (spec section
/// 3.2, "Verification").
pub(super) fn add_contact() -> Command {
    with_profile(Command::new("add-contact"))
        .about(
            "Add the contact that a contact card or a full username names: check its records, \
             store it unverified and print its safety number",
        )
        .long_about(
            "Add the contact that a contact card or a full username names: check its records, \
             store it unverified and print its safety number.\n\n\
             The person hands you a card; a full username is looked up at `--node`. Both are only \
             a claim. The command asks the nodes of the card, or `--node`, for the account's \
             `IdentityDoc` and `DeviceList` and stores the contact only when the account is the \
             hash of the verified identity key; records that do not verify print no number. The \
             contact is added unverified: compare the 60 digits it prints with the contact over \
             a channel you trust, such as a call. Nothing is sent to the contact.",
        )
        .group(
            ArgGroup::new("contact")
                .args([id::CARD, id::USERNAME])
                .required(true),
        )
        .arg(
            path_arg(id::CARD, "card", "CARD")
                .help("Contact card of the contact (written by their `--card-out`)"),
        )
        .arg(username())
        .arg(
            single_node(
                "The node to ask for `--username`: a multiaddr ending in `/p2p/<peer-id>`. A card \
                 names its own nodes",
            )
            .required(false)
            .conflicts_with(id::CARD),
        )
        .arg(
            network(
                "The network to ask the nodes in, and no other one, as the hexadecimal of its id \
                 (1 to 255 bytes); the public network by default",
            )
            .required(false)
            .default_value(PUBLIC_NETWORK_HEX),
        )
}

fn username() -> Arg {
    Arg::new(id::USERNAME)
        .long("username")
        .value_name("NAME#TAG")
        .help(
            "Full username of the contact, for example `alice#0123-4567-89AB-CDEF`; quote it, \
             because a shell can read `#` as a comment",
        )
        .requires(id::NODE)
        .value_parser(full_username)
}

/// Reads the full username as every client reads it.
fn full_username(text: &str) -> Result<FullHandle, FullHandleError> {
    FullHandle::parse(text)
}
