// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-node network-member`: its definition for `clap` and the reader of its
//! matches. What the commands do is in [`crate::network_member_cli`].

use std::path::PathBuf;

use clap::{Arg, ArgMatches, Command as ClapCommand, value_parser};
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

use super::{
    builder::{ExtractError, required},
    network_id,
};
use crate::network_member_cli::{MemberAction, MemberCommand};

const COMMAND: &str = "network-member";
const ADD: &str = "add";
const REMOVE: &str = "remove";
const LIST: &str = "list";
const FILE: &str = "file";
const ACCOUNT: &str = "account";

/// An account id as `list` shows it.
type AccountId = [u8; ACCOUNT_ID_BYTES];

/// The argument is not an account id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("an account id is 64 lowercase hexadecimal digits")]
struct BadAccountId;

fn account_id(text: &str) -> Result<AccountId, BadAccountId> {
    network_id::bytes_of(text)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(BadAccountId)
}

/// The command with its three subcommands. One of them is required.
pub(super) fn definition() -> ClapCommand {
    let network = || {
        network_id::argument("The private network, as `--private-network` lists it").required(true)
    };
    ClapCommand::new(COMMAND)
        .about(
            "Add, remove and list the accounts of a private network of the node on `--data-dir`. \
             Each command runs beside a serving node, which takes the change within two seconds. \
             The node must have started once with the network",
        )
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            ClapCommand::new(ADD)
                .about(
                    "Add the account of a file with its signed identity document and device \
                     list, or give a member these later records",
                )
                .arg(network())
                .arg(
                    Arg::new(FILE)
                        .value_name("FILE")
                        .required(true)
                        .value_parser(value_parser!(PathBuf))
                        .help("The file that the client of the account made for the network"),
                ),
        )
        .subcommand(
            ClapCommand::new(REMOVE)
                .about(
                    "Remove an account with every record it has in the network, and free its \
                     place. The access ends at its next request",
                )
                .arg(network())
                .arg(
                    Arg::new(ACCOUNT)
                        .value_name("ACCOUNT_ID")
                        .required(true)
                        .value_parser(account_id)
                        .help("The 64 lowercase hexadecimal digits that `list` shows"),
                ),
        )
        .subcommand(
            ClapCommand::new(LIST)
                .about(
                    "Show each account: its id, whether its identity document still lists the \
                     network, and how many of its devices are active",
                )
                .arg(network()),
        )
}

/// What the owner typed after `network-member`.
pub(super) fn command(mut matches: ArgMatches) -> Result<MemberCommand, ExtractError> {
    let Some((name, mut matches)) = matches.remove_subcommand() else {
        return Err(ExtractError::UnknownCommand);
    };
    let action = match name.as_str() {
        ADD => MemberAction::Add {
            file: required::<PathBuf>(&mut matches, FILE)?,
        },
        REMOVE => MemberAction::Remove {
            account_id: required::<AccountId>(&mut matches, ACCOUNT)?,
        },
        LIST => MemberAction::List,
        _ => return Err(ExtractError::UnknownCommand),
    };
    Ok(MemberCommand {
        network: required::<NetworkId>(&mut matches, network_id::NETWORK)?,
        action,
    })
}

#[cfg(test)]
mod tests;
