// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-node admission-token`: its definition for `clap` and the reader of
//! its matches. What the commands do is in [`crate::admission_cli`].

use clap::{Arg, ArgMatches, Command as ClapCommand};
use pigeon_proto::identity_records::NetworkId;

use super::{
    Command,
    builder::{ExtractError, optional, required},
    network_id,
};
use crate::{
    admission_cli::AdmissionCommand,
    admission_tokens::{TokenId, TokenTtl},
};

const COMMAND: &str = "admission-token";
const ISSUE: &str = "issue";
const LIST: &str = "list";
const REVOKE: &str = "revoke";
const TTL: &str = "ttl";
const TOKEN_ID: &str = "token_id";

/// `--network` of each subcommand.
const NETWORK_HELP: &str = "The private network of the token, as `--private-network` lists it; \
     without it the public network";

/// The command with its three subcommands. One of them is required.
pub(super) fn definition() -> ClapCommand {
    ClapCommand::new(COMMAND)
        .about(
            "Issue, list and revoke the single-use admission tokens of a node that runs with \
             `--mailbox-admission token`, or of one of its private networks. `issue` takes the lock of `--data-dir`, so the node \
             must be stopped; `list` and `revoke` run beside a serving node; none creates the \
             registry",
        )
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            ClapCommand::new(ISSUE)
                .about(
                    "Make one token and print it once; only its hash is stored. Needs \
                     `--mailbox-admission token` and `--max-mailboxes`, or with `--network` the \
                     `--private-max-mailboxes` of that network",
                )
                .arg(network_id::argument(NETWORK_HELP))
                .arg(
                    Arg::new(TTL)
                        .long(TTL)
                        .value_name("TTL")
                        .value_parser(TokenTtl::parse)
                        .default_value("7d")
                        .help(
                            "How long the token stays good: a whole number with the unit s, m, \
                             h or d, from 1 hour to 30 days",
                        ),
                ),
        )
        .subcommand(
            ClapCommand::new(LIST)
                .about("Show the tokens still good: their ids and expiry, never the tokens")
                .arg(network_id::argument(NETWORK_HELP)),
        )
        .subcommand(
            ClapCommand::new(REVOKE)
                .about("Take one token away by the id `list` shows")
                .arg(network_id::argument(NETWORK_HELP))
                .arg(
                    Arg::new(TOKEN_ID)
                        .value_name("ID")
                        .required(true)
                        .value_parser(TokenId::parse)
                        .help("The 16 lower-case hexadecimal digits of the id"),
                ),
        )
}

/// What the owner typed after `admission-token`.
pub(super) fn command(mut matches: ArgMatches) -> Result<Command, ExtractError> {
    let Some((name, mut matches)) = matches.remove_subcommand() else {
        return Err(ExtractError::UnknownCommand);
    };
    let command = match name.as_str() {
        ISSUE => AdmissionCommand::Issue {
            ttl: required::<TokenTtl>(&mut matches, TTL)?,
        },
        LIST => AdmissionCommand::List,
        REVOKE => AdmissionCommand::Revoke {
            id: required::<TokenId>(&mut matches, TOKEN_ID)?,
        },
        _ => return Err(ExtractError::UnknownCommand),
    };
    Ok(Command::AdmissionToken {
        network: optional::<NetworkId>(&mut matches, network_id::NETWORK)?,
        command,
    })
}

#[cfg(test)]
mod tests;
