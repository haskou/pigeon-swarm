// SPDX-License-Identifier: AGPL-3.0-only
//! The command line.

mod definition;
pub use definition::{GOT_IT_ADDED, GOT_IT_REMOVED};
mod extract;
#[cfg(test)]
mod tests;

use std::path::PathBuf;

use clap::{ArgMatches, CommandFactory, FromArgMatches, Parser};
use pigeon_sdk::{
    ContactDeviceChangeKind, DeviceId, NoticeAnswer, RetentionSetting,
    handle::FullHandle,
    node_address::{NodeEndpoint, ThirdPartyAddresses},
    profile::FirstRunChoice,
};

/// `pigeon-cli`: headless Pigeon Swarm client.
///
/// `create-identity`, `recover`, `send` and `receive` keep a profile
/// (`--profile`): an encrypted database and its key file. The profile keeps the
/// recovery seed sealed in itself, so `send` and `receive` open it with the
/// local password alone: the password is the first line of standard input, or
/// the first line of `--password-file`; the rest of standard input is the
/// message (`send`) or, with `--expect-stdin`, the message `receive` must see.
/// `recover` is the only command that reads a seed. The password, the seed and
/// the message never appear in arguments, in the environment or in the log.
#[derive(Debug)]
pub struct Cli {
    /// What to do.
    pub command: Command,
}

/// The commands of the command-line tool.
#[derive(Debug)]
pub enum Command {
    /// Encrypt the message from standard input for the contact card and store
    /// it in the contact's mailbox.
    ///
    /// Also registers an inbox of its own on `--node`, so the contact can write
    /// back to the card written by `--card-out`. The message goes to every
    /// active device of the contact: into the mailbox it granted to this device
    /// (ADR 0021 section 2.5), or else into its intro queue (section 2.7). The
    /// command fails when a device could not be reached.
    Send(SendArgs),
    /// Send again the copies that no node took for the account of the contact
    /// card, in the order they were queued, and say how many left.
    ///
    /// A message whose copies were queued because no node answered (see `send`)
    /// stays queued in the profile; this command, and `send` to the same card,
    /// send it again. Standard input is the password line (unless
    /// `--password-file` supplies it) and nothing else. The command fails while
    /// a copy is still queued.
    Resend(ResendArgs),
    /// Register an inbox on `--node`, write the contact card, wait for one
    /// message and print it (or check it with `--expect-stdin`).
    Receive(ReceiveArgs),
    /// Add the contact that a contact card or a full username names: check its
    /// records, store it unverified and print its safety number.
    ///
    /// The person hands you a card; a full username is looked up at `--node`.
    /// Both are only a claim. The command asks the nodes of the card, or
    /// `--node`, for the account's `IdentityDoc` and `DeviceList` and stores the
    /// contact only when the account is the hash of the verified identity key;
    /// records that do not verify print no number. The contact is added
    /// unverified: compare the 60 digits it prints with the contact over a
    /// channel you trust, such as a call. Nothing is sent to the contact.
    AddContact(AddContactArgs),
    /// Keep the admission token of a public invitation, read from a file or
    /// from standard input, for the network it names.
    ///
    /// The invitation is a path or `-`, never text on the command line.
    AcceptInvitation(AcceptInvitationArgs),
    /// End the use of one network on this device. No node is asked and no contact is told.
    EndNetwork(EndNetworkArgs),
    /// Use a network again whose use `end-network` ended on this device. No node is asked.
    UseNetwork(UseNetworkArgs),
    /// Verify a contact: compare its safety number with the contact over a
    /// channel you trust, then type it on standard input.
    ///
    /// The contact is the one the profile holds for the account of `--card`;
    /// no node is asked. Standard input is the password line (unless
    /// `--password-file` supplies it), then the number line: the 60 digits, in
    /// groups or not. The number is never an argument or a variable of the
    /// environment, and is never printed. A number that differs records nothing.
    Verify(TrustArgs),
    /// Reconfirm a contact whose identity changed: compare the safety number
    /// again, then type it on standard input as for `verify`.
    ///
    /// Only for a contact marked as changed. The safety number does not change
    /// with the identity material it does not cover, so the number is the one
    /// shown before; the changed key is then accepted and sends go again.
    Reconfirm(TrustArgs),
    /// Delete the whole local chat history with a contact: its messages and
    /// the queued copies that carry their texts.
    ///
    /// The contact is the one the profile holds for the account of `--to`; no
    /// node is asked and nothing is sent. The contact and its trust state stay.
    /// Standard input is the password line (unless `--password-file` supplies
    /// it). It cannot be undone.
    DeleteHistory(DeleteHistoryArgs),
    /// Keep only the newest rows of every conversation (`--keep`), or keep
    /// them all again (`--off`).
    ///
    /// The older rows are deleted when the setting is stored and again while
    /// `receive` runs (after its first round, then once a day); a conversation
    /// with a queued copy is left alone until the copy is settled. It frees room
    /// only in a conversation that holds more rows than the count. No node is
    /// asked.
    HistoryRetention(HistoryRetentionArgs),
    /// Create a new identity: make a seed, show it once, ask for one group of it
    /// back, create the profile, then publish the identity records and one-time
    /// prekeys on `--node`.
    ///
    /// Takes nothing on standard input but the password line (unless
    /// `--password-file` supplies it) and the retyped group. The seed goes to
    /// standard output once and no command shows it again: write it down. A
    /// standard output that is not a terminal is refused unless
    /// `--allow-non-terminal-seed-output` is given.
    CreateIdentity(CreateIdentityArgs),
    /// Recover an existing account on this device from its recovery seed: find
    /// the account on `--node`, show it, make the profile, list this device in a
    /// new `DeviceList` and publish its bundle and one-time prekeys.
    ///
    /// The only command that reads a seed. Standard input is the password line
    /// (unless `--password-file` supplies it), then the seed line. The profile
    /// keeps the seed sealed in itself, so every later `send` and `receive`
    /// needs the password alone. `--finish` and `--give-up` settle a profile
    /// that an earlier recovery left unconfirmed, and `--resume` publishes the
    /// bundle and the one-time prekeys of a profile whose listing is confirmed.
    Recover(RecoverArgs),
    /// Answer one own-device change that the profile reported: `mine` ("I did
    /// this on another of my devices") or `not-mine`.
    ///
    /// The answer is local: nothing is signed, revoked or sent, and the account
    /// does not change. It is the only way to end a notice; there is no
    /// dismiss. Opens the profile with the password alone, like `send`.
    AnswerChange(AnswerChangeArgs),
    /// Unlock the profile with the local password, and with the factor of the
    /// system key store when the profile is protected by it, and say how its key
    /// is protected.
    ///
    /// Contacts no node and changes nothing. The password is the first line of
    /// standard input, or the first line of `--password-file`. A wrong password
    /// and a wrong factor give one refusal; a key store that cannot answer now
    /// says to unlock it and try again, a key store that refuses this build says
    /// so: open the profile with the build that made it, and one that lost the key
    /// says to restore from the seed.
    Unlock(UnlockArgs),
    /// Change the local password of the profile.
    ///
    /// Standard input is the current password line, then the new password line
    /// (unless `--password-file` and `--new-password-file` supply them); on a
    /// terminal both are asked without echo and the new one twice. The profile,
    /// its key and the key store item stay as they are; after the change the old
    /// password no longer opens the key file on disk, but a copy of the key file
    /// made earlier still opens with it (the root key and the database key do not
    /// change). Contacts no node.
    ChangePassword(ChangePasswordArgs),
    /// List the devices of the account.
    Devices(DevicesArgs),
    /// Show the removed and the added devices of a contact that the user has not
    /// seen, or end one line.
    ContactDevices(ContactDevicesArgs),
    /// Revoke one device of the account by its device id.
    RevokeDevice(RevokeDeviceArgs),
    /// Publish the device list this device kept when no node serves it (spec
    /// section 3.2, "A revocation that no node confirmed").
    PublishDeviceList(PublishDeviceListArgs),
    /// Link this device to an account: show a linking code and its check code,
    /// then confirm the account number (spec section 3.2, "Linking a device").
    LinkDevice(LinkDeviceArgs),
    /// Send this account to a new device behind the check code, the password
    /// and the account number (spec section 3.2, "Linking a device").
    ApproveLink(ApproveLinkArgs),
    /// Forget the key store set-up attempts of a profile path that its key store
    /// can no longer answer for, after a typed yes; a key store that answers
    /// clears their items first, and items in a key store this device cannot
    /// reach stay there (spec section 3.15.7, "Remove anyway").
    ForgetKeyStoreAttempts(ForgetKeyStoreAttemptsArgs),
    /// Connect to a node typed as a name and a port and print the node ID that
    /// its handshake proved, to compare and to paste into `--peer` of
    /// `pigeon-node`.
    ///
    /// Opens no profile and reads no password. Writes nothing to disk and adds
    /// no peer anywhere: the ID is shown, never saved.
    NodeId(NodeIdArgs),
    /// List the networks of the account and say which of them the node of `--node` serves to it.
    ListNetworks(ListNetworksArgs),
    /// Add a private network to the account and write the file with which the owner of a node lets
    /// the account in.
    JoinNetwork(JoinNetworkArgs),
    /// Send again the first records that `create-identity` signed and kept and that no node
    /// confirmed.
    ///
    /// Signs nothing and reads no seed: the same signed bytes go to the node they are signed
    /// for, after the profile checked that they are its own. Every other command that opens
    /// such a profile stops and names this one.
    ResendFirstPublication(ResendFirstPublicationArgs),
}

/// How a command that dials judges an address someone else wrote.
#[derive(Debug, Clone, Copy, Default)]
pub struct DialArgs {
    /// How an address someone else wrote is judged (`--allow-internal-addresses`): a node typed
    /// in `--node`, where the command takes one, is dialled as typed whatever this is.
    pub third_party: ThirdPartyAddresses,
}

/// Where the profile of this device is and how to unlock it.
#[derive(Debug)]
pub struct ProfileArgs {
    /// The profile database file, with the key file `<profile>.rootkey` next to
    /// it. `create-identity` and `recover` make it (it must not exist yet);
    /// `send` and `receive` open it and make nothing.
    pub profile: PathBuf,
    /// Read the local password from the first line of this file instead of
    /// from standard input. On Linux a path such as `/dev/fd/3` reads a
    /// descriptor the caller opened; on macOS a pipe reports group bits and is
    /// refused, so use a file of mode 600 with no extended ACL allow entry, or
    /// standard input.
    /// The file must be readable by its owner only (mode 600); one that the
    /// group or others can read is refused.
    pub password_file: Option<PathBuf>,
}

/// Arguments of `send`.
#[derive(Debug)]
pub struct SendArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// A reachable node: a multiaddr ending in `/p2p/<peer-id>`. Repeat the flag
    /// for several. The first one keeps this device's own mailbox (class U) and
    /// the next different one takes the directory, bundle and intro requests
    /// (class N); `send` takes the own mailbox node from outside the recipient's
    /// card, and `receive` writes a card only when its intro node serves the
    /// intro queue of this device. With one node it does both.
    pub node: Vec<String>,
    /// The network of this device's own mailbox, as the hexadecimal of its id
    /// (1 to 255 bytes).
    pub network: NetworkIdBytes,
    /// Contact card of the recipient (written by the recipient's `--card-out`).
    pub to: PathBuf,
    /// Where to write this device's own contact card (public data).
    pub card_out: Option<PathBuf>,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// Arguments of `resend`.
#[derive(Debug)]
pub struct ResendArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// A reachable node, as for `send`: the first keeps this device's own
    /// mailbox and the next different one takes the directory, bundle and
    /// intro requests.
    pub node: Vec<String>,
    /// The network the copies were sent in, as the hexadecimal of its id (1 to
    /// 255 bytes).
    pub network: NetworkIdBytes,
    /// Contact card of the recipient: the account whose copies are sent again
    /// and the nodes to ask.
    pub to: PathBuf,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// Arguments of `receive`.
#[derive(Debug)]
pub struct ReceiveArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// A reachable node: a multiaddr ending in `/p2p/<peer-id>`. Repeat the flag
    /// for several. The first one keeps this device's own mailbox (class U) and
    /// the next different one takes the directory, bundle and intro requests
    /// (class N); `send` takes the own mailbox node from outside the recipient's
    /// card, and `receive` writes a card only when its intro node serves the
    /// intro queue of this device. With one node it does both.
    pub node: Vec<String>,
    /// The network of the mailbox, as the hexadecimal of its id (1 to 255
    /// bytes). The device keeps one mailbox, with keys of its own, per network.
    pub network: NetworkIdBytes,
    /// Where to write the contact card (public data) once the inbox is ready.
    pub card_out: PathBuf,
    /// Seconds to wait for a message.
    pub timeout_secs: u64,
    /// Treat the rest of standard input as the expected message: print
    /// `payload matches` and exit 0 on equality, fail otherwise, and never
    /// print the message itself.
    pub expect_stdin: bool,
    /// The contact card of the account the message must come from: its device
    /// list is fetched from the card's node before the wait, so this run can
    /// confirm the sender, and a message from any other sender, or whose sender
    /// is not confirmed, is refused with nothing on standard output.
    pub expect_sender: Option<PathBuf>,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// Arguments of `add-contact`.
#[derive(Debug)]
pub struct AddContactArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// Whom to add.
    pub contact: ContactSource,
    /// The network the nodes are asked in, and no other one, as the hexadecimal of its id (1 to
    /// 255 bytes); the public one when the flag is not given.
    pub network: NetworkIdBytes,
    /// How the addresses that a card wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// What names the contact of `add-contact`.
#[derive(Debug)]
pub enum ContactSource {
    /// A contact card (written by the `--card-out` of the contact). Every address it holds was
    /// written by someone else.
    Card(PathBuf),
    /// A full username, looked up at one node.
    Username {
        /// The full username, read by the parser of the SDK.
        username: FullHandle,
        /// The node to ask: a multiaddr ending in `/p2p/<peer-id>`.
        node: String,
    },
}

/// Arguments of `accept-invitation`.
#[derive(Debug)]
pub struct AcceptInvitationArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// The network the invitation is for, as the hexadecimal of its id (1 to
    /// 255 bytes).
    pub network: NetworkIdBytes,
    /// The file that holds the invitation, or `-` for standard input. The
    /// invitation text itself is refused here: it holds the token.
    pub invitation: PathBuf,
}

/// Arguments of `end-network`.
#[derive(Debug)]
pub struct EndNetworkArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// The network whose use ends, as the hexadecimal of its id (1 to 255 bytes).
    pub network: NetworkIdBytes,
    /// End it also while a revocation has not reached the network.
    pub even_if_revocation_waits: bool,
}

/// Arguments of `use-network`.
#[derive(Debug)]
pub struct UseNetworkArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// The network to use again, as the hexadecimal of its id (1 to 255 bytes).
    pub network: NetworkIdBytes,
}

/// Arguments of `verify` and `reconfirm`.
#[derive(Debug)]
pub struct TrustArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// Contact card of the contact: only the account it names is read, and the
    /// contact must be one the profile holds.
    pub card: PathBuf,
}

/// Arguments of `delete-history`.
#[derive(Debug)]
pub struct DeleteHistoryArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// Contact card of the contact whose conversation is deleted: only the
    /// account it names is read, and the contact must be one the profile holds.
    pub to: PathBuf,
}

/// Arguments of `history-retention`.
#[derive(Debug)]
pub struct HistoryRetentionArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// The rows of each conversation to keep (`--keep`), or `None` for `--off`.
    pub keep: Option<RetentionSetting>,
}

/// Arguments of `create-identity`.
#[derive(Debug)]
pub struct CreateIdentityArgs {
    /// The profile that keeps this device: it must not exist yet. The password
    /// is the first line of standard input (before the seed question), or the
    /// first line of `--password-file`.
    pub profile: ProfileArgs,
    /// Node that takes the identity: a multiaddr ending in `/p2p/<peer-id>`.
    pub node: String,
    /// A network the identity enters, as the hexadecimal of its id (1 to 255
    /// bytes). Repeat the flag for several. The node takes a new identity only
    /// if it lists a network that the node serves.
    pub networks: Vec<Vec<u8>>,
    /// How many one-time prekeys to publish (one batch holds at most 100).
    pub one_time_prekeys: usize,
    /// Write the seed to a standard output that is not a terminal (a pipe, a
    /// file). Without it `create-identity` refuses before it asks for the
    /// password, because a redirected seed lands in a file, a log or a pipe
    /// buffer that this program cannot wipe.
    pub allow_non_terminal_seed_output: bool,
    /// The first-run choice of the new profile: `--password-only` gives
    /// [`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`], its absence
    /// [`FirstRunChoice::FollowSelection`] (ADR 0008 section 2.3 rule 3).
    pub first_run: FirstRunChoice,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// What `recover` does with its profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverMode {
    /// Make the profile and list this device (the default).
    Recover,
    /// `--finish`: settle an unconfirmed profile that an earlier recovery
    /// kept, so that the device is listed and its keys are published.
    Finish,
    /// `--give-up`: revoke the device of an unconfirmed profile and remove the
    /// profile; also the exit of a confirmed or linked profile whose
    /// publication is stuck beyond the re-sign window, and of a recovery whose
    /// device was removed from the account, behind
    /// [`RecoverArgs::accept_data_loss`].
    GiveUp,
    /// `--resume`: publish the bundle and the one-time prekeys of a profile
    /// whose listing the node already shows, sending the same signed bytes
    /// again when an earlier attempt had started. Signs nothing.
    Resume,
}

/// Arguments of `recover`.
#[derive(Debug)]
pub struct RecoverArgs {
    /// The profile that keeps this device. A plain recovery makes it, so it must
    /// not exist yet; `--finish`, `--give-up` and `--resume` open the profile
    /// that an earlier recovery left. The password is the first line of
    /// standard input (before the seed line), or the first line of
    /// `--password-file`.
    pub profile: ProfileArgs,
    /// A node that holds the account's records: a multiaddr ending in
    /// `/p2p/<peer-id>`. The device list and the bundle are published there.
    pub node: String,
    /// How many one-time prekeys to publish (one batch holds at most 100). A
    /// recovery that lists this device or finishes its listing publishes them;
    /// `--give-up` publishes none, and `--resume` ignores the number when it
    /// sends again a batch an earlier attempt signed.
    pub one_time_prekeys: usize,
    /// What to do with the profile.
    pub mode: RecoverMode,
    /// `--accept-data-loss`, which only `--give-up` takes: the user accepts that
    /// a profile whose publication is stuck beyond the re-sign window, or whose
    /// device was removed from the account, is removed with the data it holds,
    /// which `--give-up` shows first and otherwise stops without signing anything.
    pub accept_data_loss: bool,
    /// The first-run choice of the profile a plain recovery makes:
    /// `--password-only` gives [`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`],
    /// its absence [`FirstRunChoice::FollowSelection`] (ADR 0008 section 2.3 rule
    /// 3). The settling flags make no profile and refuse it.
    pub first_run: FirstRunChoice,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// Arguments of `answer-change`.
#[derive(Debug)]
pub struct AnswerChangeArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// The change id the notice printed: `own-device notice (change N)`.
    pub change: u64,
    /// `mine` or `not-mine`.
    pub answer: NoticeAnswer,
}

/// Arguments of `unlock`.
#[derive(Debug)]
pub struct UnlockArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
}

/// Arguments of `change-password`.
#[derive(Debug)]
pub struct ChangePasswordArgs {
    /// The profile of this device; its password is the current one.
    pub profile: ProfileArgs,
    /// Read the new password from the first line of this file instead of from
    /// standard input. Owner-only like `--password-file`.
    pub new_password_file: Option<PathBuf>,
}

/// Arguments of `devices`.
#[derive(Debug)]
pub struct DevicesArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
}

/// The 32 bytes of an account id, as typed: a claim until the profile holds a contact of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountIdBytes(pub [u8; 32]);

/// The line that `contact-devices --got-it` ends: its kind and the number it was printed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeenChange {
    /// What happened to the devices the line counts.
    pub kind: ContactDeviceChangeKind,
    /// The number of devices the line was printed with.
    pub count: u32,
}

/// Arguments of `contact-devices`.
#[derive(Debug)]
pub struct ContactDevicesArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// The account of the contact.
    pub account: AccountIdBytes,
    /// The line to end; `None` shows the lines.
    pub got_it: Option<SeenChange>,
}

/// Arguments of `revoke-device`.
#[derive(Debug)]
pub struct RevokeDeviceArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// The node that takes the new device list: a multiaddr ending in
    /// `/p2p/<peer-id>`.
    pub node: String,
    /// The device id (1 to 127) of the device to revoke.
    pub device: DeviceId,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// Arguments of `resend-first-publication`: the profile, and optionally another address of the
/// node the kept records are signed for.
#[derive(Debug)]
pub struct ResendFirstPublicationArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// Another address of the node the first records are signed for (a multiaddr ending in
    /// `/p2p/<peer-id>`); without it, the address the first publication was made at.
    pub node: Option<String>,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// Arguments of `publish-device-list`: the profile, the node and the network. No device, key
/// or fingerprint: the command decides no new revocation.
#[derive(Debug)]
pub struct PublishDeviceListArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// The node that takes the device list: a multiaddr ending in
    /// `/p2p/<peer-id>`.
    pub node: String,
    /// The network in which the list is published, and no other one, as the hexadecimal of its id
    /// (1 to 255 bytes).
    pub network: NetworkIdBytes,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// Arguments of `link-device`, run on the new device (flow F06, spec section
/// 3.2, "Linking a device"). Neither this command nor `approve-link` takes a
/// password, the code, the check code or an answer: those come from standard
/// input only.
#[derive(Debug)]
pub struct LinkDeviceArgs {
    /// The profile this device makes once it is listed: it must not exist yet.
    /// Its password is the new profile's password, read before anything is
    /// published.
    pub profile: ProfileArgs,
    /// The node that keeps the invitation, the new device's mailbox and the
    /// reply to the existing device: a multiaddr ending in `/p2p/<peer-id>`.
    pub node: String,
    /// The first-run choice of the new profile, as for `create-identity`:
    /// `--password-only` gives [`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`],
    /// its absence [`FirstRunChoice::FollowSelection`].
    pub first_run: FirstRunChoice,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// Arguments of `approve-link`, run on the existing device.
#[derive(Debug)]
pub struct ApproveLinkArgs {
    /// The profile of this device; `--password-file` only opens it and never
    /// confirms the send.
    pub profile: ProfileArgs,
    /// The node that keeps this device's own mailbox, where the new device's
    /// reply arrives, and takes the new device list: a multiaddr ending in
    /// `/p2p/<peer-id>`.
    pub node: String,
    /// The network of this device's own mailbox, as the hexadecimal of its id
    /// (1 to 255 bytes): its write grant goes to the new device, which replies
    /// into it. The command refuses every network but the public one.
    pub network: NetworkIdBytes,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// Arguments of `forget-key-store-attempts`: the profile path and nothing else.
/// No password, no node and no flag that gives the confirmation: the question is
/// answered by a person at a terminal.
#[derive(Debug)]
pub struct ForgetKeyStoreAttemptsArgs {
    /// The profile database path. The profile at the path may not open, or may
    /// not exist any more.
    pub profile: PathBuf,
}

/// Arguments of `node-id`: the node as a name and a port, already checked by the
/// grammar of the typed node address (ASCII name, port 1 to 65535).
#[derive(Debug)]
pub struct NodeIdArgs {
    /// The node to connect to.
    pub endpoint: NodeEndpoint,
}

/// Arguments of `list-networks`.
#[derive(Debug)]
pub struct ListNetworksArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// The node that is asked: a multiaddr ending in `/p2p/<peer-id>`.
    pub node: String,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// Arguments of `join-network`.
#[derive(Debug)]
pub struct JoinNetworkArgs {
    /// The profile of this device.
    pub profile: ProfileArgs,
    /// A node of the network to join: a multiaddr ending in `/p2p/<peer-id>`.
    pub node: String,
    /// The network to join, as the hexadecimal of its id (1 to 255 bytes).
    pub network: NetworkIdBytes,
    /// Where to write the file for the owner of the node (public data).
    pub member_file: PathBuf,
    /// How the addresses someone else wrote are judged; see [`DialArgs`].
    pub dial: DialArgs,
}

/// The bytes of one network id given on the command line. A type of its own
/// because `clap` reads a bare `Vec<u8>` as a repeated list of numbers.
#[derive(Debug, Clone)]
pub struct NetworkIdBytes(pub Vec<u8>);

/// The id of the public network as the hexadecimal that `--network` takes.
pub(crate) const PUBLIC_NETWORK_HEX: &str = "7075626c6963";

impl CommandFactory for Cli {
    fn command() -> clap::Command {
        definition::cli()
    }

    /// The same definition: nothing here updates a parsed value in place.
    fn command_for_update() -> clap::Command {
        definition::cli()
    }
}

impl FromArgMatches for Cli {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            command: extract::command(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl Parser for Cli {}
