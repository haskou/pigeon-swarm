// SPDX-License-Identifier: AGPL-3.0-only
//! The command line as `clap` builder values: every command, argument,
//! default and value parser is built here, with no derive.
//!
//! Why no derive (PS-836): the derive macro emits its code under
//! `#[allow(clippy::style, ...)]` and keeps the user's tokens (a
//! `value_parser = <path>`, a `default_value_t = <expr>`) under that allow, so
//! a call that the clippy ban list forbids would pass there unseen. Here the
//! value parsers are plain functions that clippy lints with no allow around
//! them. The help text below is the text the derive made from the doc comments
//! of [`super`]; `tests/cli_surface.rs` pins it byte for byte.

use std::{path::PathBuf, sync::LazyLock};

use clap::{Arg, ArgAction, ArgGroup, Command, ValueHint, value_parser};
use pigeon_sdk::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;

use super::NetworkIdBytes;
use crate::hex::{self, HexError};

mod credentials;
use credentials::{change_password, unlock};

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
    pub(in super::super) const TO: &str = "to";
    pub(in super::super) const CARD_OUT: &str = "card_out";
    pub(in super::super) const TIMEOUT_SECS: &str = "timeout_secs";
    pub(in super::super) const EXPECT_STDIN: &str = "expect_stdin";
    pub(in super::super) const ONE_TIME_PREKEYS: &str = "one_time_prekeys";
    pub(in super::super) const ALLOW_NON_TERMINAL_SEED_OUTPUT: &str =
        "allow_non_terminal_seed_output";
    pub(in super::super) const CHANGE: &str = "change";
    pub(in super::super) const ANSWER: &str = "answer";
    pub(in super::super) const FINISH: &str = "finish";
    pub(in super::super) const GIVE_UP: &str = "give_up";
    pub(in super::super) const RESUME: &str = "resume";
    pub(in super::super) const PASSWORD_ONLY: &str = "password_only";
    pub(in super::super) const NEW_PASSWORD_FILE: &str = "new_password_file";
}

/// The answer `mine` of `--answer`.
pub(super) const ANSWER_MINE: &str = "mine";
/// The answer `not-mine` of `--answer`.
pub(super) const ANSWER_NOT_MINE: &str = "not-mine";

/// The whole program: `pigeon-cli` and its seven commands.
pub(super) fn cli() -> Command {
    Command::new("pigeon-cli")
        .version(env!("CARGO_PKG_VERSION"))
        .about("`pigeon-cli`: headless Pigeon Swarm client (skeleton)")
        .long_about(
            "`pigeon-cli`: headless Pigeon Swarm client (skeleton).\n\n\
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
        .subcommand(send())
        .subcommand(receive())
        .subcommand(create_identity())
        .subcommand(recover())
        .subcommand(answer_change())
        .subcommand(unlock())
        .subcommand(change_password())
}

fn send() -> Command {
    with_profile(Command::new("send"))
        .about(
            "Encrypt the message from standard input for the contact card and store it in the \
             contact's mailbox",
        )
        .long_about(
            "Encrypt the message from standard input for the contact card and store it in the \
             contact's mailbox.\n\n\
             Also registers an inbox of its own on `--node`, so the contact can write back to \
             the card written by `--card-out`. Writing needs the contact's write key, which \
             only a grant gives (ADR 0021 section 2.5); a device that holds none stops with an \
             error after the inbox is registered.",
        )
        .arg(node_list())
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help(
                    "The network of this device's own mailbox, as the hexadecimal of its id (1 to \
                     255 bytes)",
                )
                .required(true)
                .value_parser(single_network_id),
        )
        .arg(
            path_arg(id::TO, "to", "TO")
                .help("Contact card of the recipient (written by the recipient's `--card-out`)")
                .required(true),
        )
        .arg(
            path_arg(id::CARD_OUT, "card-out", "CARD_OUT")
                .help("Where to write this device's own contact card (public data)"),
        )
}

fn receive() -> Command {
    with_profile(Command::new("receive"))
        .about(
            "Register an inbox on `--node`, write the contact card, wait for one message and \
             print it (or check it with `--expect-stdin`)",
        )
        .arg(node_list())
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help(
                    "The network of the mailbox, as the hexadecimal of its id (1 to 255 bytes). \
                     The device keeps one mailbox, with keys of its own, per network",
                )
                .required(true)
                .value_parser(single_network_id),
        )
        .arg(
            path_arg(id::CARD_OUT, "card-out", "CARD_OUT")
                .help("Where to write the contact card (public data) once the inbox is ready")
                .required(true),
        )
        .arg(
            Arg::new(id::TIMEOUT_SECS)
                .long("timeout-secs")
                .value_name("TIMEOUT_SECS")
                .help("Seconds to wait for a message")
                .value_parser(value_parser!(u64))
                .default_value("60"),
        )
        .arg(
            Arg::new(id::EXPECT_STDIN)
                .long("expect-stdin")
                .help(
                    "Treat the rest of standard input as the expected message: print `payload \
                     matches` and exit 0 on equality, fail otherwise, and never print the \
                     message itself",
                )
                .action(ArgAction::SetTrue),
        )
}

fn create_identity() -> Command {
    with_profile(Command::new("create-identity"))
        .about(
            "Create a new identity: make a seed, show it once, ask for one group of it back, \
             create the profile, then publish the identity records and one-time prekeys on \
             `--node`",
        )
        .long_about(
            "Create a new identity: make a seed, show it once, ask for one group of it back, \
             create the profile, then publish the identity records and one-time prekeys on \
             `--node`.\n\n\
             Takes nothing on standard input but the password line (unless `--password-file` \
             supplies it) and the retyped group. The seed goes to standard output once and no \
             command shows it again: write it down. A standard output that is not a terminal \
             is refused unless `--allow-non-terminal-seed-output` is given.",
        )
        .arg(single_node(
            "Node that takes the identity: a multiaddr ending in `/p2p/<peer-id>`",
        ))
        .arg(
            Arg::new(id::NETWORKS)
                .long("network")
                .value_name("NETWORKS")
                .help(
                    "A network the identity enters, as the hexadecimal of its id (1 to 255 \
                     bytes). Repeat the flag for several. The node takes a new identity only if \
                     it lists a network that the node serves",
                )
                .required(true)
                .action(ArgAction::Append)
                .value_parser(network_id),
        )
        .arg(one_time_prekeys())
        .arg(
            Arg::new(id::ALLOW_NON_TERMINAL_SEED_OUTPUT)
                .long("allow-non-terminal-seed-output")
                .help(
                    "Write the seed to a standard output that is not a terminal (a pipe, a \
                     file). Without this flag the command refuses before it asks for the \
                     password",
                )
                .action(ArgAction::SetTrue),
        )
        .arg(password_only())
}

/// `--password-only`: the explicit choice of tier T2 when the system key store
/// is there but cannot answer now (ADR 0008 section 2.3 rule 3, card PS-959).
/// It never lowers a store that answers, and without a store the profile is on
/// T2 anyway.
fn password_only() -> Arg {
    Arg::new(id::PASSWORD_ONLY)
        .long("password-only")
        .help(
            "When the system key store is there but cannot answer now (a locked keyring), make \
             the profile with the password alone instead of stopping. A store that answers is \
             still used",
        )
        .action(ArgAction::SetTrue)
}

fn recover() -> Command {
    with_profile(Command::new("recover"))
        .about(
            "Recover an existing account on this device from its recovery seed: find the \
             account on `--node`, show it, make the profile, list this device in a new \
             `DeviceList` and publish its bundle and one-time prekeys",
        )
        .long_about(
            "Recover an existing account on this device from its recovery seed: find the \
             account on `--node`, show it, make the profile, list this device in a new \
             `DeviceList` and publish its bundle and one-time prekeys.\n\n\
             The only command that reads a seed. Standard input is the password line (unless \
             `--password-file` supplies it), then the seed line. The profile keeps the seed \
             sealed in itself, so every later `send` and `receive` needs the password alone.\n\n\
             A recovery that stopped after this device's `DeviceList` may have reached the node \
             leaves its profile unconfirmed. `--finish` settles it (the device is listed and its \
             keys are published) and `--give-up` revokes the device and removes the profile; \
             both read the password and the seed again.\n\n\
             A recovery whose `DeviceList` the node already shows, but whose bundle or \
             one-time prekeys are missing, is ended by `--resume`: it sends the bundle and the \
             prekeys, the same signed bytes again when an earlier attempt had started, and signs no \
             device list. It reads the password and the seed again.",
        )
        .arg(single_node(
            "A node that holds the account's records: a multiaddr ending in `/p2p/<peer-id>`. \
             The device list and the bundle are published there",
        ))
        .arg(one_time_prekeys())
        .arg(
            Arg::new(id::FINISH)
                .long("finish")
                .help(
                    "Settle the unconfirmed profile that an earlier recovery left at \
                     `--profile`: list this device and publish its keys",
                )
                .action(ArgAction::SetTrue)
                .conflicts_with_all([id::GIVE_UP, id::RESUME]),
        )
        .arg(
            Arg::new(id::GIVE_UP)
                .long("give-up")
                .help(
                    "Give up the unconfirmed profile that an earlier recovery left at \
                     `--profile`: revoke this device's key and remove the profile",
                )
                .action(ArgAction::SetTrue)
                .conflicts_with_all([id::FINISH, id::RESUME]),
        )
        .arg(
            Arg::new(id::RESUME)
                .long("resume")
                .help(
                    "Publish the bundle and the one-time prekeys of the profile an earlier \
                     recovery left at `--profile`, once the node lists this device: the same \
                     signed bytes again when an earlier attempt had started; it signs no device \
                     list",
                )
                .action(ArgAction::SetTrue)
                .conflicts_with_all([id::FINISH, id::GIVE_UP]),
        )
        .arg(password_only().conflicts_with_all([id::FINISH, id::GIVE_UP, id::RESUME]))
}

fn answer_change() -> Command {
    with_profile(Command::new("answer-change"))
        .about("Answer one own-device change that the profile reported: `mine` or `not-mine`")
        .long_about(
            "Answer one own-device change that the profile reported: `mine` (\"I did this on \
             another of my devices\") or `not-mine`.\n\n\
             The answer is local: nothing is signed, revoked or sent, and the account does not \
             change. It is the only way to end a notice; there is no dismiss. Opens the profile \
             with the password alone, like `send`: the password is the first line of standard \
             input, or the first line of `--password-file`.",
        )
        .arg(
            Arg::new(id::CHANGE)
                .long("change")
                .value_name("CHANGE")
                .help("The change id the notice printed: `own-device notice (change N)`")
                .required(true)
                .value_parser(value_parser!(u64)),
        )
        .arg(
            Arg::new(id::ANSWER)
                .long("answer")
                .value_name("ANSWER")
                .help(
                    "`mine` if you made the change on another of your devices, `not-mine` if \
                     you did not (someone else then holds the recovery seed)",
                )
                .required(true)
                .value_parser([ANSWER_MINE, ANSWER_NOT_MINE]),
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
             input. A path such as `/dev/fd/3` reads a descriptor the caller opened. The file \
             must be readable by its owner only (mode 600); one that the group or others can \
             read is refused",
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
             several. The first one is used; a second is accepted and not dialed yet (PS-502)",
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

/// Reads a network id given as hexadecimal.
fn network_id(text: &str) -> Result<Vec<u8>, HexError> {
    hex::decode(text)
}

/// Reads one network id given as hexadecimal.
fn single_network_id(text: &str) -> Result<NetworkIdBytes, HexError> {
    network_id(text).map(NetworkIdBytes)
}
