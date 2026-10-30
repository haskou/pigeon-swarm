// SPDX-License-Identifier: AGPL-3.0-only
//! The command line.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use pigeon_sdk::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;

use crate::hex;

/// `pigeon-cli`: headless Pigeon Swarm client (skeleton).
///
/// `create-identity`, `recover`, `send` and `receive` keep a profile
/// (`--profile`): an encrypted database and its key file. The profile keeps the
/// recovery seed sealed in itself, so `send` and `receive` open it with the
/// local password alone: the password is the first line of standard input, or
/// the first line of `--password-file`; the rest of standard input is the
/// message (`send`) or, with `--expect-stdin`, the message `receive` must see.
/// `recover` is the only command that reads a seed. The password, the seed and
/// the message never appear in arguments, in the environment or in the log.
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
    /// back to the card written by `--card-out`. Writing needs the contact's
    /// write key, which only a grant gives (ADR 0021 section 2.5); a device that
    /// holds none stops with an error after the inbox is registered.
    Send(SendArgs),
    /// Register an inbox on `--node`, write the contact card, wait for one
    /// message and print it (or check it with `--expect-stdin`).
    Receive(ReceiveArgs),
    /// Create a new identity: make a seed, show it once, ask for one group of it
    /// back, create the profile, then publish the identity records and one-time
    /// prekeys on `--node`.
    ///
    /// Takes nothing on standard input but the password line (unless
    /// `--password-file` supplies it) and the retyped group. The seed goes to
    /// standard output once and no command shows it again: write it down.
    CreateIdentity(CreateIdentityArgs),
    /// Recover an existing account on this device from its recovery seed: find
    /// the account on `--node`, make the profile, list this device in a new
    /// `DeviceList` and publish its bundle and one-time prekeys.
    ///
    /// The only command that reads a seed. Standard input is the password line
    /// (unless `--password-file` supplies it), then the seed line. The profile
    /// keeps the seed sealed in itself, so every later `send` and `receive`
    /// needs the password alone.
    Recover(RecoverArgs),
}

/// Where the profile of this device is and how to unlock it.
#[derive(Debug, Args)]
pub struct ProfileArgs {
    /// The profile database file, with the key file `<profile>.rootkey` next to
    /// it. `create-identity` and `recover` make it (it must not exist yet);
    /// `send` and `receive` open it and make nothing.
    #[arg(long)]
    pub profile: PathBuf,
    /// Read the local password from the first line of this file instead of
    /// from standard input. A path such as `/dev/fd/3` reads a descriptor the
    /// caller opened.
    /// The file must be readable by its owner only (mode 600); one that the
    /// group or others can read is refused.
    #[arg(long)]
    pub password_file: Option<PathBuf>,
}

/// Arguments of `send`.
#[derive(Debug, Args)]
pub struct SendArgs {
    /// The profile of this device.
    #[command(flatten)]
    pub profile: ProfileArgs,
    /// A reachable node: a multiaddr ending in `/p2p/<peer-id>`. Repeat the flag
    /// for several. The first one is used; a second is accepted and not dialed
    /// yet (PS-502).
    #[arg(long, required = true)]
    pub node: Vec<String>,
    /// The network of this device's own mailbox, as the hexadecimal of its id
    /// (1 to 255 bytes).
    #[arg(long, required = true, value_parser = single_network_id)]
    pub network: NetworkIdBytes,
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
    /// The profile of this device.
    #[command(flatten)]
    pub profile: ProfileArgs,
    /// A reachable node: a multiaddr ending in `/p2p/<peer-id>`. Repeat the flag
    /// for several. The first one is used; a second is accepted and not dialed
    /// yet (PS-502).
    #[arg(long, required = true)]
    pub node: Vec<String>,
    /// The network of the mailbox, as the hexadecimal of its id (1 to 255
    /// bytes). The device keeps one mailbox, with keys of its own, per network.
    #[arg(long, required = true, value_parser = single_network_id)]
    pub network: NetworkIdBytes,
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
    /// The profile that keeps this device: it must not exist yet. The password
    /// is the first line of standard input (before the seed question), or the
    /// first line of `--password-file`.
    #[command(flatten)]
    pub profile: ProfileArgs,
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

/// Arguments of `recover`.
#[derive(Debug, Args)]
pub struct RecoverArgs {
    /// The profile that keeps this device: it must not exist yet. The password
    /// is the first line of standard input (before the seed line), or the first
    /// line of `--password-file`.
    #[command(flatten)]
    pub profile: ProfileArgs,
    /// A node that holds the account's records: a multiaddr ending in
    /// `/p2p/<peer-id>`. The device list and the bundle are published there.
    #[arg(long)]
    pub node: String,
    /// How many one-time prekeys to publish (one batch holds at most 100).
    #[arg(long, default_value_t = MAX_ONE_TIME_PREKEYS_PER_PUBLISH)]
    pub one_time_prekeys: usize,
}

/// Reads a network id given as hexadecimal.
fn network_id(text: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|error| error.to_string())
}

/// The bytes of one network id given on the command line. A type of its own
/// because `clap` reads a bare `Vec<u8>` as a repeated list of numbers.
#[derive(Debug, Clone)]
pub struct NetworkIdBytes(pub Vec<u8>);

/// Reads one network id given as hexadecimal.
fn single_network_id(text: &str) -> Result<NetworkIdBytes, String> {
    network_id(text).map(NetworkIdBytes)
}
