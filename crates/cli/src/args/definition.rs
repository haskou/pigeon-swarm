// SPDX-License-Identifier: AGPL-3.0-only
//! The command line as `clap` builder values: every command, argument,
//! default and value parser is built here, with no derive.
//!
//! Why no derive: the derive macro emits its code under
//! `#[allow(clippy::style, ...)]` and keeps the user's tokens (a `value_parser
//! = <path>`, a `default_value_t = <expr>`) under that allow, so a call that
//! the clippy ban list forbids would pass there unseen. Here the value parsers
//! are plain functions that clippy lints with no allow around them. The help
//! text below is the text the derive made from the doc comments of [`super`];
//! `tests/it/cli_surface.rs` pins it byte for byte.

use std::{path::PathBuf, sync::LazyLock};

use clap::{Arg, ArgAction, ArgGroup, Command, ValueHint, value_parser};
use pigeon_sdk::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;

use super::{NetworkIdBytes, PUBLIC_NETWORK_HEX};
use crate::hex::{self, HexError};

mod credentials;
use credentials::{change_password, forget_key_store_attempts, unlock};
mod devices;
use devices::{
    contact_devices, device_profile, devices, publish_device_list, resend_first_publication,
    revoke_device,
};
mod identity;
use identity::{answer_change, create_identity, recover};
mod linking;
use linking::{approve_link, link_device};
mod network_use;
use network_use::{end_network, use_network};
mod node;
use node::node_id;
mod invitation;
use invitation::accept_invitation;
mod networks;
use networks::{join_network, list_networks};
mod messaging;
use messaging::{delete_history, history_retention, receive, resend, send};

/// The default of `--one-time-prekeys`, as `clap` takes it: text that lives for
/// the whole program. One source of truth: the SDK limit of one publish batch.
static DEFAULT_ONE_TIME_PREKEYS: LazyLock<String> =
    LazyLock::new(|| MAX_ONE_TIME_PREKEYS_PER_PUBLISH.to_string());

/// Identifier of every argument, shared with [`super::extract`].
pub(super) mod id {
    pub(in super::super) const PROFILE: &str = "profile";
    pub(in super::super) const PASSWORD_FILE: &str = "password_file";
    pub(in super::super) const NODE: &str = "node";
    pub(in super::super) const NETWORK: &str = "network";
    pub(in super::super) const NETWORKS: &str = "networks";
    pub(in super::super) const MEMBER_FILE: &str = "member_file";
    pub(in super::super) const TO: &str = "to";
    pub(in super::super) const CARD: &str = "card";
    pub(in super::super) const CARD_OUT: &str = "card_out";
    pub(in super::super) const TIMEOUT_SECS: &str = "timeout_secs";
    pub(in super::super) const EXPECT_STDIN: &str = "expect_stdin";
    pub(in super::super) const EXPECT_SENDER: &str = "expect_sender";
    pub(in super::super) const ONE_TIME_PREKEYS: &str = "one_time_prekeys";
    pub(in super::super) const ALLOW_NON_TERMINAL_SEED_OUTPUT: &str =
        "allow_non_terminal_seed_output";
    pub(in super::super) const CHANGE: &str = "change";
    pub(in super::super) const ANSWER: &str = "answer";
    pub(in super::super) const FINISH: &str = "finish";
    pub(in super::super) const GIVE_UP: &str = "give_up";
    pub(in super::super) const ACCEPT_DATA_LOSS: &str = "accept_data_loss";
    pub(in super::super) const RESUME: &str = "resume";
    pub(in super::super) const PASSWORD_ONLY: &str = "password_only";
    pub(in super::super) const NEW_PASSWORD_FILE: &str = "new_password_file";
    pub(in super::super) const DEVICE: &str = "device";
    pub(in super::super) const ACCOUNT: &str = "account";
    pub(in super::super) const GOT_IT: &str = "got_it";
    pub(in super::super) const COUNT: &str = "count";
    pub(in super::super) const KEEP: &str = "keep";
    pub(in super::super) const OFF: &str = "off";
    pub(in super::super) const ADDRESS: &str = "address";
    pub(in super::super) const INVITATION: &str = "invitation";
    pub(in super::super) const EVEN_IF_REVOCATION_WAITS: &str = "even_if_revocation_waits";
    pub(in super::super) const ALLOW_INTERNAL_ADDRESSES: &str = "allow_internal_addresses";
}

/// The answer `mine` of `--answer`.
pub(super) const ANSWER_MINE: &str = "mine";
/// The answer `not-mine` of `--answer`.
pub(super) const ANSWER_NOT_MINE: &str = "not-mine";
/// The kind `removed` of `--got-it`.
pub const GOT_IT_REMOVED: &str = "removed";
/// The kind `added` of `--got-it`.
pub const GOT_IT_ADDED: &str = "added";

/// The whole program: `pigeon-cli` and its commands.
pub(super) fn cli() -> Command {
    Command::new("pigeon-cli")
        .version(env!("CARGO_PKG_VERSION"))
        .about("`pigeon-cli`: headless Pigeon Swarm client")
        .long_about(
            "`pigeon-cli`: headless Pigeon Swarm client.\n\n\
             `create-identity`, `recover`, `send` and `receive` keep a profile \
             (`--profile`): an encrypted database and its key file. The profile keeps the \
             recovery seed sealed in itself, so `send` and `receive` open it with the \
             local password alone: the password is the first line of standard input, or \
             the first line of `--password-file`; the rest of standard input is the \
             message (`send`) or, with `--expect-stdin`, the message `receive` must see. \
             `recover` is the only command that reads a seed. The password, the seed and \
             the message never appear in arguments, in the environment or in the log.",
        )
        .subcommand_required(true)
        .arg_required_else_help(true)
        .arg(allow_internal_addresses())
        .subcommand(send())
        .subcommand(resend())
        .subcommand(receive())
        .subcommand(create_identity())
        .subcommand(recover())
        .subcommand(answer_change())
        .subcommand(unlock())
        .subcommand(change_password())
        .subcommand(add_contact())
        .subcommand(accept_invitation())
        .subcommand(end_network())
        .subcommand(use_network())
        .subcommand(verify())
        .subcommand(reconfirm())
        .subcommand(delete_history())
        .subcommand(history_retention())
        .subcommand(devices())
        .subcommand(contact_devices())
        .subcommand(revoke_device())
        .subcommand(publish_device_list())
        .subcommand(link_device())
        .subcommand(approve_link())
        .subcommand(forget_key_store_attempts())
        .subcommand(node_id())
        .subcommand(resend_first_publication())
        .subcommand(list_networks())
        .subcommand(join_network())
}

/// `--allow-internal-addresses`, global: off unless the flag or its variable is set. It is read
/// into the setting that every command that dials gives its connector, so one switch covers
/// every address that someone else wrote.
fn allow_internal_addresses() -> Arg {
    Arg::new(id::ALLOW_INTERNAL_ADDRESSES)
        .long("allow-internal-addresses")
        .env("PIGEON_ALLOW_INTERNAL_ADDRESSES")
        .global(true)
        .help(
            "Dial RFC 1918, unique local (ULA) and CGNAT addresses that a contact card, a \
             linking code, an invitation or a device record names, for a network that is \
             private by construction. Off unless set. Loopback, link-local, multicast, the \
             unspecified address, port 0 and IPv4-mapped addresses stay refused, and a node \
             typed with `--node` is dialled as typed",
        )
        .action(ArgAction::SetTrue)
}

/// `add-contact`: the contact a card names, stored unverified, and its safety
/// number (spec section 3.2, "Verification"). It reaches the nodes the card names
/// and takes no `--node`.
fn add_contact() -> Command {
    with_profile(Command::new("add-contact"))
        .about(
            "Add the contact a contact card names: check its records on the card's nodes, store \
             it unverified and print its safety number",
        )
        .long_about(
            "Add the contact a contact card names: check its records on the card's nodes, store \
             it unverified and print its safety number.\n\n\
             The card is only a claim. The command asks the card's nodes for the account's \
             `IdentityDoc` and `DeviceList` and stores the contact only when the account is the \
             hash of the verified identity key; a card whose records do not verify stores \
             nothing and prints no number. The contact is added unverified: compare the 60 \
             digits it prints with the contact over a channel you trust, such as a call. \
             Nothing is sent to the contact.",
        )
        .arg(
            path_arg(id::CARD, "card", "CARD")
                .help("Contact card of the contact (written by their `--card-out`)")
                .required(true),
        )
        .arg(
            network(
                "The network to ask the card's nodes in, and no other one, as the hexadecimal \
                 of its id (1 to 255 bytes); the public network by default",
            )
            .required(false)
            .default_value(PUBLIC_NETWORK_HEX),
        )
}

/// `verify`: the user types the safety number of a held contact on standard
/// input (spec section 3.2, "Verification"). No flag takes the number.
fn verify() -> Command {
    with_card_of_a_held_contact(Command::new("verify"))
        .about(
            "Verify a contact: compare its safety number with the contact over a channel you \
             trust, then type it on standard input",
        )
        .long_about(
            "Verify a contact: compare its safety number with the contact over a channel you \
             trust, then type it on standard input.\n\n\
             The contact is the one the profile holds for the account of `--card`; no node is \
             asked. Standard input is the password line (unless `--password-file` supplies it), \
             then the number line: the 60 digits, in groups or not. The number is never an \
             argument or a variable of the environment, and is never printed. A number that \
             differs records nothing.",
        )
}

/// `reconfirm`: as [`verify`], for a contact marked changed (ADR 0025 section
/// 10, "Verification").
fn reconfirm() -> Command {
    with_card_of_a_held_contact(Command::new("reconfirm"))
        .about(
            "Reconfirm a contact whose identity changed: compare the safety number again, then \
             type it on standard input as for `verify`",
        )
        .long_about(
            "Reconfirm a contact whose identity changed: compare the safety number again, then \
             type it on standard input as for `verify`.\n\n\
             Only for a contact marked as changed. The safety number does not change with the \
             identity material it does not cover, so the number is the one shown before; the \
             changed key is then accepted and sends go again.",
        )
}

/// The profile arguments and the `--card` of `verify` and `reconfirm`.
fn with_card_of_a_held_contact(command: Command) -> Command {
    with_held_contact_card(command, id::CARD, "card", "CARD")
}

/// The profile arguments and the card flag of a command that acts on a contact the profile holds:
/// only the account the card names is read.
fn with_held_contact_card(
    command: Command,
    argument_id: &'static str,
    long: &'static str,
    value_name: &'static str,
) -> Command {
    with_profile(command).arg(
        path_arg(argument_id, long, value_name)
            .help(
                "Contact card of the contact: only the account it names is read, and the \
                 contact must be one the profile holds",
            )
            .required(true),
    )
}

/// Adds the two arguments of [`super::ProfileArgs`], first in the command.
fn with_profile(command: Command) -> Command {
    command
        .group(
            ArgGroup::new("ProfileArgs")
                .multiple(true)
                .args([id::PROFILE, id::PASSWORD_FILE]),
        )
        .arg(
            path_arg(id::PROFILE, "profile", "PROFILE")
                .help(
                    "The profile database file, with the key file `<profile>.rootkey` next to \
                     it. `create-identity` and `recover` make it (it must not exist yet; \
                     `recover --finish`, `recover --give-up` and `recover --resume` open the one \
                     that a recovery left); `send`, `receive`, `unlock` and `change-password` \
                     open it and make nothing",
                )
                .required(true),
        )
        .arg(
            path_arg(id::PASSWORD_FILE, "password-file", "PASSWORD_FILE").help(
                "Read the local password from the first line of this file instead of from standard \
             input. On Linux a path such as `/dev/fd/3` reads a descriptor the caller opened; on \
             macOS a pipe reports group bits and is refused, so use a file of mode 600 with no \
             extended ACL allow entry, or standard input. The file must be readable by its owner \
             only (mode 600); one that the group or others can read is refused",
            ),
        )
}

/// An argument that holds one path.
fn path_arg(argument_id: &'static str, long: &'static str, value_name: &'static str) -> Arg {
    Arg::new(argument_id)
        .long(long)
        .value_name(value_name)
        .value_parser(value_parser!(PathBuf))
        .value_hint(ValueHint::AnyPath)
}

/// `--node` of `send` and `receive`: required, repeatable.
fn node_list() -> Arg {
    Arg::new(id::NODE)
        .long("node")
        .value_name("NODE")
        .help(
            "A reachable node: a multiaddr ending in `/p2p/<peer-id>`. Repeat the flag for \
             several. The first one keeps this device's own mailbox (class U) and the next \
             different one takes the directory, bundle and intro requests (class N); `send` \
             takes the own mailbox node from outside the recipient's card, and `receive` \
             writes a card only when its intro node serves the intro queue of this \
             device. With one node it does both",
        )
        .required(true)
        .action(ArgAction::Append)
        .value_parser(value_parser!(String))
}

/// `--node` of `create-identity` and `recover`: required, once.
fn single_node(help: &'static str) -> Arg {
    Arg::new(id::NODE)
        .long("node")
        .value_name("NODE")
        .help(help)
        .required(true)
        .value_parser(value_parser!(String))
}

/// `--one-time-prekeys` of `create-identity` and `recover`.
fn one_time_prekeys() -> Arg {
    Arg::new(id::ONE_TIME_PREKEYS)
        .long("one-time-prekeys")
        .value_name("ONE_TIME_PREKEYS")
        .help("How many one-time prekeys to publish (one batch holds at most 100)")
        .value_parser(value_parser!(usize))
        .default_value(DEFAULT_ONE_TIME_PREKEYS.as_str())
}

/// `--network` of a command that works in one network, required, with its `help`.
fn network(help: impl Into<String>) -> Arg {
    Arg::new(id::NETWORK)
        .long("network")
        .value_name("NETWORK")
        .help(help.into())
        .required(true)
        .value_parser(single_network_id)
}

/// Reads a network id given as hexadecimal.
fn network_id(text: &str) -> Result<Vec<u8>, HexError> {
    hex::decode(text)
}

/// Reads one network id given as hexadecimal.
fn single_network_id(text: &str) -> Result<NetworkIdBytes, HexError> {
    network_id(text).map(NetworkIdBytes)
}
