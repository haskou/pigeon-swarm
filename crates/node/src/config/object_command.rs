// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-node object`: its definition for `clap` and the reader of its matches. What the
//! commands do is in [`crate::object_cli`].

use std::path::PathBuf;

use clap::{Arg, ArgAction, ArgMatches, Command as ClapCommand, value_parser};
use pigeon_proto::{identity_records::NetworkId, object_manifest::ObjectRoot};

use super::{
    PeerAddr,
    builder::{ExtractError, optional, repeated, required},
    network_id, parse_peer_addr,
};
use crate::object_cli::{ObjectAction, ObjectCommand};

const COMMAND: &str = "object";
const IMPORT: &str = "import";
const LIST: &str = "list";
const PULL: &str = "pull";
const REMOVE: &str = "remove";
const FILE: &str = "file";
const ROOT: &str = "root";
const PEER: &str = "peer";

/// The argument is not an object root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("an object is named by 64 lowercase hexadecimal digits")]
pub(crate) struct BadObjectRoot;

/// The object that `text` names in its one text form. The files of an object have the same
/// form in their names.
pub(crate) fn object_root(text: &str) -> Result<ObjectRoot, BadObjectRoot> {
    network_id::bytes_of(text)
        .and_then(|bytes| bytes.try_into().ok())
        .map(ObjectRoot::new)
        .ok_or(BadObjectRoot)
}

/// The command with its four subcommands. One of them is required.
pub(super) fn definition() -> ClapCommand {
    let network = || {
        network_id::argument(
            "The private network of the object, as `--private-network` lists it. Without it the \
             command works on the public network",
        )
    };
    ClapCommand::new(COMMAND)
        .about(
            "Store, pull, list and remove the objects of the node on `--data-dir`. Each command \
             runs beside a serving node; only `pull` needs one",
        )
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            ClapCommand::new(IMPORT)
                .about(
                    "Store a file as an object under `--data-plane-store-cap` and print its root. \
                     The file must be encrypted already: whoever knows the root can read it",
                )
                .arg(network())
                .arg(
                    Arg::new(FILE)
                        .value_name("FILE")
                        .required(true)
                        .value_parser(value_parser!(PathBuf))
                        .help("The file: a regular file, not a link, that nothing writes to"),
                ),
        )
        .subcommand(
            ClapCommand::new(LIST)
                .about("Show each object: its root, its length and the bytes it takes on the disk")
                .arg(network()),
        )
        .subcommand(
            ClapCommand::new(PULL)
                .about(
                    "Order the running node to fetch an object from other nodes, under \
                     `--data-plane-store-cap`, and wait for the end. The same command goes on \
                     where an earlier pull stopped",
                )
                .arg(network())
                .arg(
                    Arg::new(PEER)
                        .long(PEER)
                        .value_name("MULTIADDR")
                        .action(ArgAction::Append)
                        .required(true)
                        .value_parser(parse_peer_addr)
                        .help(
                            "A node that may have the object, ending in `/p2p/<peer-id>`; repeat \
                             it for 1 to 8 addresses. On a private network only nodes that \
                             `--private-peer` lists",
                        ),
                )
                .arg(
                    Arg::new(ROOT)
                        .value_name("ROOT")
                        .required(true)
                        .value_parser(object_root)
                        .help("The 64 lowercase hexadecimal digits that name the object"),
                ),
        )
        .subcommand(
            ClapCommand::new(REMOVE)
                .about("Remove an object and free its bytes")
                .arg(network())
                .arg(
                    Arg::new(ROOT)
                        .value_name("ROOT")
                        .required(true)
                        .value_parser(object_root)
                        .help("The 64 lowercase hexadecimal digits that `list` shows"),
                ),
        )
}

/// What the owner typed after `object`.
pub(super) fn command(mut matches: ArgMatches) -> Result<ObjectCommand, ExtractError> {
    let Some((name, mut matches)) = matches.remove_subcommand() else {
        return Err(ExtractError::UnknownCommand);
    };
    let action = match name.as_str() {
        IMPORT => ObjectAction::Import {
            file: required::<PathBuf>(&mut matches, FILE)?,
        },
        LIST => ObjectAction::List,
        PULL => ObjectAction::Pull {
            root: required::<ObjectRoot>(&mut matches, ROOT)?,
            peers: repeated::<PeerAddr>(&mut matches, PEER)?,
        },
        REMOVE => ObjectAction::Remove {
            root: required::<ObjectRoot>(&mut matches, ROOT)?,
        },
        _ => return Err(ExtractError::UnknownCommand),
    };
    Ok(ObjectCommand {
        network: optional::<NetworkId>(&mut matches, network_id::NETWORK)?,
        action,
    })
}

#[cfg(test)]
mod tests;
