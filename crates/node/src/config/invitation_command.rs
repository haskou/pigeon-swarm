// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-node invitation create`: its definition for `clap` and the reader of
//! its matches. What the command does is in [`crate::invitation_cli`].

use std::path::PathBuf;

use clap::{Arg, ArgAction, ArgMatches, Command as ClapCommand, ValueHint, value_parser};
use libp2p::Multiaddr;

use super::builder::{ExtractError, optional, repeated, required};
use crate::{admission_tokens::TokenTtl, invitation_cli::InvitationRequest};

const COMMAND: &str = "invitation";
const CREATE: &str = "create";
const TOKEN: &str = "token";
const TTL: &str = "ttl";
const ADDRESS: &str = "address";
const OUT: &str = "out";

/// The command with its one subcommand, which is required.
pub(super) fn definition() -> ClapCommand {
    ClapCommand::new(COMMAND)
        .about("Make a public invitation for a node that has no address yet")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create())
}

fn create() -> ClapCommand {
    ClapCommand::new(CREATE)
        .about(
            "Make a public invitation: the addresses you say this node is reachable at, each \
             completed with the id of this node, and an expiry. Takes the lock of `--data-dir`, \
             so the node must be stopped; needs the operator key and the sealed identity of the \
             first start, and makes no key",
        )
        .arg(
            Arg::new(ADDRESS)
                .long(ADDRESS)
                .value_name("MULTIADDR")
                .action(ArgAction::Append)
                .required(true)
                .value_parser(value_parser!(Multiaddr))
                .help(
                    "An address of this node, as `/ip4/<a>/tcp/<port>` or \
                     `/ip4/<a>/udp/<port>/quic-v1` (also `/ip6/`), without `/p2p`; repeat it \
                     for 1 to 8 addresses",
                ),
        )
        .arg(Arg::new(TOKEN).long(TOKEN).action(ArgAction::SetTrue).help(
            "Also issue one admission token of this node and put it in the invitation; \
                     the invitation then expires when the token does. Needs \
                     `--mailbox-admission token` and `--max-mailboxes`",
        ))
        .arg(
            Arg::new(TTL)
                .long(TTL)
                .value_name("TTL")
                .value_parser(TokenTtl::parse)
                .default_value("7d")
                .help(
                    "How long the invitation (and its token) stays good: a whole number with \
                     the unit s, m, h or d, from 1 hour to 30 days",
                ),
        )
        .arg(
            Arg::new(OUT)
                .long(OUT)
                .value_name("PATH")
                .value_parser(value_parser!(PathBuf))
                .value_hint(ValueHint::FilePath)
                .help(
                    "Write the invitation to a new file at this path, mode 0600, that must not \
                     exist; without it the invitation is printed on the standard output",
                ),
        )
}

/// What the owner typed after `invitation`.
pub(super) fn command(mut matches: ArgMatches) -> Result<InvitationRequest, ExtractError> {
    let Some((name, mut matches)) = matches.remove_subcommand() else {
        return Err(ExtractError::UnknownCommand);
    };
    match name.as_str() {
        CREATE => Ok(InvitationRequest {
            with_token: required::<bool>(&mut matches, TOKEN)?,
            ttl: required::<TokenTtl>(&mut matches, TTL)?,
            addresses: repeated::<Multiaddr>(&mut matches, ADDRESS)?,
            out: optional::<PathBuf>(&mut matches, OUT)?,
        }),
        _ => Err(ExtractError::UnknownCommand),
    }
}

#[cfg(test)]
mod tests;
