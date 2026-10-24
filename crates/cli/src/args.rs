// SPDX-License-Identifier: AGPL-3.0-only
//! The command line.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use pigeon_sdk::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;

use crate::hex;

/// `pigeon-cli`: headless Pigeon Swarm client (skeleton).
///
/// Keys live in memory for one run and nothing secret touches the disk. The
/// first line of standard input is the 64-character recovery seed; the rest of
/// standard input is the message (`send`) or, with `--expect-stdin`, the
/// message `receive` must see. The seed and the message never appear in
/// arguments, in the environment or in the log.
#[derive(Debug, Parser)]
#[command(name = "pigeon-cli", version)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// The commands of the skeleton.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Encrypt the message from standard input for the contact card and store
    /// it in the contact's mailbox.
    ///
    /// Also registers an inbox of its own on `--node`, so the contact can write
    /// back to the card written by `--card-out`.
    Send(SendArgs),
    /// Register an inbox on `--node`, write the contact card, wait for one
    /// message and print it (or check it with `--expect-stdin`).
    Receive(ReceiveArgs),
    /// Create a new identity: make a seed, show it once, ask for one group of it
    /// back, then publish the identity records and one-time prekeys on `--node`.
    ///
    /// Takes nothing on standard input but the retyped group. The seed goes to
    /// standard output once and is not kept: write it down.
    CreateIdentity(CreateIdentityArgs),
}

/// Arguments of `send`.
#[derive(Debug, Args)]
pub struct SendArgs {
    /// Node that keeps this device's own mailbox: a multiaddr ending in
    /// `/p2p/<peer-id>`.
    #[arg(long)]
    pub node: String,
    /// Contact card of the recipient (written by the recipient's `--card-out`).
    #[arg(long)]
    pub to: PathBuf,
    /// Where to write this device's own contact card (public data).
    #[arg(long)]
    pub card_out: Option<PathBuf>,
}

/// Arguments of `receive`.
#[derive(Debug, Args)]
pub struct ReceiveArgs {
    /// Node that keeps the mailbox: a multiaddr ending in `/p2p/<peer-id>`.
    #[arg(long)]
    pub node: String,
    /// Where to write the contact card (public data) once the inbox is ready.
    #[arg(long)]
    pub card_out: PathBuf,
    /// Seconds to wait for a message.
    #[arg(long, default_value_t = 60)]
    pub timeout_secs: u64,
    /// Treat the rest of standard input as the expected message: print
    /// `payload matches` and exit 0 on equality, fail otherwise, and never
    /// print the message itself.
    #[arg(long)]
    pub expect_stdin: bool,
}

/// Arguments of `create-identity`.
#[derive(Debug, Args)]
pub struct CreateIdentityArgs {
    /// Node that takes the identity: a multiaddr ending in `/p2p/<peer-id>`.
    #[arg(long)]
    pub node: String,
    /// A network the identity enters, as the hexadecimal of its id (1 to 255
    /// bytes). Repeat the flag for several. The node takes a new identity only
    /// if it lists a network that the node serves.
    #[arg(long = "network", required = true, value_parser = network_id)]
    pub networks: Vec<Vec<u8>>,
    /// How many one-time prekeys to publish (one batch holds at most 100).
    #[arg(long, default_value_t = MAX_ONE_TIME_PREKEYS_PER_PUBLISH)]
    pub one_time_prekeys: usize,
}

/// Reads a network id given as hexadecimal.
fn network_id(text: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|error| error.to_string())
}
