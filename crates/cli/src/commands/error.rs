// SPDX-License-Identifier: AGPL-3.0-only
//! The error of the commands: one typed [`CommandError`] for every failure a command
//! reports, carrying no password, seed or message.

use std::path::PathBuf;

use pigeon_platform::key_files::NotOwnerOnly;
use pigeon_sdk::{
    AnswerError, ContactDeviceChangeError, HandleError, OutgoingTextError, OwnExitError,
    ProfileError, RecoveryError,
    error::{SdkError, TransportError, TrustError},
    profile::NodeFaultCause,
};

use crate::input::InputError;

/// Why a command failed. No variant carries the password, the seed or the
/// message.
#[derive(Debug, thiserror::Error)]
pub enum CommandError {
    /// The domain or the network refused.
    #[error(transparent)]
    Sdk(#[from] SdkError),
    /// `join-network`: no file was made.
    #[error(transparent)]
    JoinNetwork(#[from] pigeon_sdk::JoinNetworkError),
    /// A card file could not be read or written. The operating-system error is
    /// the `source`.
    #[error("cannot access {path}")]
    File {
        /// The file.
        path: String,
        /// The operating-system error.
        source: std::io::Error,
    },
    /// `node-id`: the node typed as a name and a port could not be reached. The cause (a failed
    /// lookup, a refused destination or a failed connection) is the `source`.
    #[error("cannot reach the node")]
    NodeNotReached(#[from] pigeon_sdk::node_address::ReachError),
    /// `add-contact --username`: the node names no account that holds the username now. It says the
    /// same of a network that the own account is not in, so that nobody learns that it is there.
    #[error(
        "no account holds this username at the node; nobody was added. Check the name, the \
         tag and the network, or ask the person for a contact card"
    )]
    UsernameNotFound,
    /// `add-contact --username`: the node serves several accounts that hold the username, and the
    /// program picks none.
    #[error(
        "more than one account holds this username; nobody was added. Ask the person for a \
         contact card"
    )]
    UsernameHeldTwice,
    /// `add-contact --username`: the node answered the lookup with a refusal, which is the
    /// `source`.
    #[error("the node refused the lookup of the username; nobody was added")]
    LookupRefused(#[source] TransportError),
    /// `add-contact --username`: the node could not be reached or gave no answer. The cause is the
    /// `source`.
    #[error("cannot reach the node to look up the username; nobody was added")]
    LookupNotAnswered(#[source] TransportError),
    /// `add-contact --username`: a failure of the handle that is no answer of a node.
    #[error(transparent)]
    Handle(HandleError),
    /// The network id is empty or longer than 255 bytes.
    #[error("the network id must be 1 to 255 bytes")]
    InvalidNetwork,
    /// `send`, `resend` and `receive` in a network whose use ended on this device: opening its
    /// mailbox does not begin a new use. No node was asked.
    #[error("this device no longer uses network {network}. Run use-network to use it again.")]
    NetworkUseEnded {
        /// The network, as `--network` takes it.
        network: String,
    },
    /// `end-network` while a device removed from the account may still have access to the network.
    /// Nothing was changed.
    #[error("{}", revocation_waits(.network, *.record_unreadable))]
    RevocationWaits {
        /// The network, as `--network` takes it.
        network: String,
        /// It is not known whether a revocation has reached the network.
        record_unreadable: bool,
    },
    /// `send`: standard input holds a text that no message can carry. No node was dialled and the
    /// profile is as it was. What is wrong with the text is the `source`; no byte of it is in the
    /// error.
    #[error("the text cannot be sent; no node was asked and nothing was sent")]
    TextNotSendable(#[source] OutgoingTextError),
    /// No node took the message for every device of the recipient: a node refused
    /// it, or no node of the card took it. Nothing says why (a node answers one
    /// way for every refusal). The message is in the profile: a copy that is queued
    /// or kept is sent again by a later `resend` or `send` to the same card, and the
    /// same text is never sent again by hand, which would reach a device that took
    /// its copy twice. A node that took a copy does not say that the device has it.
    /// Every other failure of `send` means that nothing was written.
    #[error("the message was not taken by a node for every device of the recipient")]
    NotDelivered,
    /// After a `resend`, at least one queued copy or kept text is left to send: no
    /// node took it, its address waits, or an earlier copy of the same device is
    /// queued. It stays in the profile and a later `resend` or `send` to the same
    /// card tries it again.
    #[error("a copy or a kept text is left to send; it stays in the profile and can be sent again")]
    StillQueued,
    /// The received message differs from the expected one.
    #[error("payload mismatch")]
    PayloadMismatch,
    /// With `--expect-sender`: the message came from another account than the
    /// one the card names. Nothing of it was written to standard output.
    #[error("sender mismatch: the message does not come from the account of the expected card")]
    SenderMismatch,
    /// With `--expect-sender`: no device list fetched in this run confirmed the
    /// sender of the message, so it cannot be the expected one, or the message is
    /// of an account the user did not accept, and stays with its message request.
    /// Nothing of it was written to standard output.
    #[error("sender not confirmed: the message cannot be checked against the expected card")]
    SenderNotConfirmed,
    /// The linking handler took a blob of the mailbox although this command
    /// started no linking: nothing is pending in its fresh linking state, so
    /// this cannot happen unless the handler is broken.
    #[error("the linking handler took a blob, but this command started no linking")]
    UnexpectedLinkingBlob,
    /// Standard output could not be written.
    #[error("cannot write the message to standard output")]
    Output(#[source] std::io::Error),
    /// The terminal could not be read or written during `create-identity`.
    #[error("cannot use the terminal")]
    Terminal(#[from] std::io::Error),
    /// Standard input ended before the user answered the seed question.
    #[error("standard input ended before the seed group was typed")]
    NoAnswer,
    /// The profile could not be opened or created: a wrong password, a damaged
    /// profile or a password that cannot be used. A failure of the change of
    /// the password is never this one, because the profile opened before it.
    #[error("cannot open the profile")]
    Profile(#[from] ProfileError),
    /// `change-password`: the change was refused or failed, and the key file is the one it was.
    /// The cause is the `source`.
    #[error("the password was not changed; the old password is still the one to use")]
    PasswordUnchanged(#[source] ProfileError),
    /// `change-password`: the change ended with an error and the new key file may be in place, so
    /// exactly one of the two passwords opens the profile (ADR 0008 section 2.10). No cause is
    /// kept: it could name a refused character of the password.
    #[error(
        "the change of the password could not be confirmed: try the new password first; if it \
         does not open the profile, use the old one, and keep both until one of them does"
    )]
    PasswordChangeNotConfirmed,
    /// The account was not found on the node, or the recovery stopped.
    #[error(transparent)]
    Recovery(pigeon_sdk::RecoveryError),
    /// A recovery step ended on a publication that is stuck beyond the re-sign
    /// window. The SDK error is the `source` and names the cause; this error
    /// names the way out only.
    #[error(
        "the publication of this profile is stuck; try the node again later, and if every \
         answer is the same, run `recover --give-up` on this profile (it shows what would \
         be lost and asks you to accept it) and then run `recover` again"
    )]
    PublicationBeyondWindow(#[source] pigeon_sdk::RecoveryError),
    /// The typed seed is not a seed: a character that is not accepted, a wrong
    /// length, or (in the 80-character form) check letters that do not match.
    /// It is refused before any node is asked, so nothing was created or sent.
    /// The inner error names the position or the groups (counted from 1, as
    /// `create-identity` numbers them), never a character.
    #[error(
        "the recovery seed was refused before any node was asked and nothing was created; a \
         seed is 64 characters, or 80 with the check letters that `create-identity` shows, so \
         compare it with the paper copy and type it again"
    )]
    SeedRefused(#[source] pigeon_sdk::RecoveryError),
    /// The seed line is not text.
    #[error("the recovery seed must be text")]
    SeedNotText,
    /// The recovery stopped after the profile was written, so the profile at
    /// `profile` is kept. It is never removed by hand: ADR 0025 2.8.4 point 3
    /// removes an unconfirmed profile only through a list that revokes its key,
    /// which `RecoveryCandidate::finish` or `give_up` signs behind the gate, and
    /// a key that stays listed without a holder is what that rule avoids.
    /// `recover --finish` and `recover --give-up` are those two operations while
    /// the node does not show the device listed; `recover --resume` ends a
    /// recovery whose list the node shows and whose bundle or prekeys are
    /// missing. A second plain `recover` on the same path is refused.
    #[error(
        "{reason}; the profile at {profile} is kept: leave the file where it is and, with the \
         same --profile and --node, the password and the seed, settle it with `recover \
         --finish` (list this device and publish its keys) or `recover --give-up` (revoke this \
         device and remove the profile) while the node does not show this device listed, or \
         with `recover --resume` (publish its bundle and keys; signs no device list) once it does"
    )]
    UnconfirmedProfile {
        /// Why the recovery stopped, in words.
        reason: String,
        /// The profile file the recovery left behind.
        profile: PathBuf,
    },
    /// A command that needs a usable identity found a profile whose recovery is
    /// not finished (`ProfileError::ListingUnconfirmed`).
    #[error(
        "the recovery that made the profile at {profile} is not finished, so its device list is \
         unconfirmed and this command cannot use it: settle it with `recover --finish` (list \
         this device and publish its keys) or `recover --give-up` (revoke this device and \
         remove the profile), with the same --profile and --node, the password and the seed"
    )]
    ProfileUnconfirmed {
        /// The profile file.
        profile: PathBuf,
    },
    /// A command that talks to a node found a profile whose first records were signed and kept
    /// but that no node confirmed (`FirstPublication::Unconfirmed`). Nothing was sent.
    #[error(
        "the first records of this profile were signed and kept, but no node confirmed them, so \
         this command cannot talk to a node yet: send them again with \
         `resend-first-publication` (it signs nothing and sends the kept records to the node \
         they are signed for), with the same --profile; nothing was sent"
    )]
    FirstPublicationUnconfirmed,
    /// A command that talks to a node found a profile that never signed its first records
    /// (`FirstPublication::NotSigned`). Nothing was sent.
    #[error(
        "this profile never signed its first records, so, as far as this profile knows, no node \
         holds this account and this command cannot talk to a node with it; nothing was sent. \
         Make an identity with `create-identity` on another --profile path"
    )]
    AccountNeverMade,
    /// `create-identity` kept the first records of the identity at `profile` and the send did
    /// not end in a read-back. `cause` is the failure of the send.
    #[error(
        "the first records of the profile at {profile} were signed and kept, but no node \
         confirmed them: send them again with `resend-first-publication` and the same \
         --profile, and do not make another identity; the send failed"
    )]
    FirstRecordsNotConfirmed {
        /// The profile file the identity was made at.
        profile: PathBuf,
        /// What stopped the send.
        #[source]
        cause: SdkError,
    },
    /// `resend-first-publication` found a profile whose first publication a node confirmed
    /// already. Nothing was sent.
    #[error(
        "the first records of this profile are confirmed by a node already, so there is nothing \
         to send again; nothing was sent"
    )]
    FirstPublicationConfirmed,
    /// `resend-first-publication` found a profile that never signed its first records. Nothing
    /// was sent.
    #[error(
        "this profile never signed its first records, so there is nothing to send again and, as \
         far as this profile knows, no node holds this account; nothing was sent. Make an \
         identity with `create-identity` on another --profile path"
    )]
    FirstPublicationNotSigned,
    /// A command that opens a profile found none at its path. It is refused
    /// before the password is read, so nothing waited on standard input.
    #[error(
        "no profile was found at {profile}; `create-identity` or `recover` makes one on this path"
    )]
    NoProfile {
        /// The profile file the command was pointed at.
        profile: PathBuf,
    },
    /// `recover` found a profile at its path. Either another profile lives
    /// there, or an earlier recovery left it unconfirmed.
    #[error(
        "a profile already exists at {profile}; a recovery makes its profile on a path that has \
         none. If an earlier recovery left it, settle it with `recover --finish` or `recover \
         --give-up`, or with `recover --resume` when only its bundle and keys are missing"
    )]
    RecoverPathTaken {
        /// The profile file.
        profile: PathBuf,
    },
    /// `recover --finish` or `recover --give-up` found a profile whose listing
    /// is confirmed already: the node shows the device listed, so there is
    /// nothing to finish or give up. What may be left is the bundle and the
    /// one-time prekeys, which `recover --resume` publishes.
    #[error(
        "the listing of this profile is confirmed already, so `recover --finish` and `recover \
         --give-up` do not apply; if its bundle and one-time prekeys are missing, publish them \
         with `recover --resume`, with the same --profile and --node, the password and the seed"
    )]
    ListingConfirmed,
    /// `recover --give-up` found a profile whose publication is stuck beyond the
    /// re-sign window and was not given `--accept-data-loss`: the profile is
    /// kept and nothing was signed or sent. What would be removed was printed.
    #[error(
        "this profile's publication is stuck beyond the re-sign window; what giving it up \
         removes is listed above and nothing was changed: if you accept that loss, run the \
         same command again with `--accept-data-loss`, then run `recover` again"
    )]
    StuckNeedsAcceptance,
    /// `recover --resume` found that the node's list revokes this device's key: the
    /// device was removed from the account before its keys went out. The profile
    /// is kept.
    #[error(
        "this device was removed from the account, so this recovery cannot be finished; nothing \
         was sent. Delete its profile with `recover --give-up`, with the same --profile and \
         --node, the password and the seed, then run `recover` again"
    )]
    RecoveredDeviceRemoved,
    /// `recover --give-up` found the profile of a device that was removed from the
    /// account and was not given `--accept-data-loss`. What the deletion removes
    /// was printed.
    #[error(
        "nothing was changed: if you accept that loss, run the same command again with \
         `--accept-data-loss`, then run `recover` again"
    )]
    RemovedNeedsAcceptance,
    /// `recover --give-up` found a profile whose listing is confirmed, and the
    /// node's list does not revoke its key: the node may serve an older list.
    #[error(
        "the listing of this profile is confirmed already and this node does not show that the \
         device was removed; nothing was changed. If its keys are missing, publish them with \
         `recover --resume`. If you removed this device, run `recover --give-up` with another \
         node of the account"
    )]
    ConfirmedAndRemovalNotShown,
    /// `recover --give-up` deleted the profile of a removed device, and something
    /// of it is still there: the source names what.
    #[error(transparent)]
    ProfileNotWhollyRemoved(OwnExitError),
    /// `recover --finish` ended with the profile removed: the node's list
    /// revokes this device's key, or the profile never sent anything. The
    /// device is not recovered; a plain `recover` on the same path makes a new
    /// one.
    #[error(
        "this device was not recovered: {reason}; the profile was removed, run `recover` again"
    )]
    RecoveryRemoved {
        /// Why the profile was removed, in words.
        reason: &'static str,
    },
    /// The password file could not be read.
    #[error(transparent)]
    Input(#[from] InputError),
    /// The password was expected on standard input and is not there.
    #[error("no password was read")]
    NoPassword,
    /// The terminal could not be read during `create-identity`, or the user
    /// cancelled.
    #[error(transparent)]
    Prompt(#[from] pigeon_platform::terminal::TerminalError),
    /// The two entries of the new password differ.
    #[error("the two passwords are not the same; nothing was created")]
    PasswordMismatch,
    /// The answer to an own-device change was not taken: no such change, or it
    /// was answered already (ADR 0027 section 2.4).
    #[error(transparent)]
    Answer(#[from] AnswerError),
    /// The notice stream of a freshly opened profile was taken before, so its
    /// notices could not be shown. Cannot happen unless the CLI is broken.
    #[error("the own-device notice stream of the profile was already taken")]
    NoticeStreamTaken,
    /// The seed would go to a standard output that is not a terminal and the
    /// flag that allows it was not given.
    #[error(
        "standard output is not a terminal, so the recovery seed would be written to a file \
         or a pipe; run on a terminal, or pass --allow-non-terminal-seed-output"
    )]
    SeedOutputNotTerminal,
    /// Standard input is a terminal that cannot be read without echo here (a
    /// Windows console): `create-identity` stops before any seed exists.
    #[error(
        "standard input is a terminal that this platform cannot read without echo, so the \
         seed question could not be answered here; nothing was created"
    )]
    HiddenAnswerUnsupported,
    /// Standard input is a terminal that cannot be read without echo here (a
    /// Windows console): `recover` stops before it asks for the password or the
    /// seed, because it would have to show what is typed.
    #[error(
        "standard input is a terminal that this platform cannot read without echo, so the \
         password and the recovery seed could not be typed here without showing them; pipe \
         standard input in instead (the password may also come from --password-file); nothing \
         was created"
    )]
    HiddenSeedUnsupported,
    /// `verify` or `reconfirm` of a card whose account the profile holds no
    /// contact of: the number is compared with the keys the profile pinned, so
    /// the contact is added first. No number was read and nothing was written.
    #[error(
        "this profile holds no contact of the account of this card; add it first with \
         `add-contact`"
    )]
    NotAContact,
    /// `contact-devices` for an account the profile holds no contact of. Nothing changed.
    #[error("this profile holds no contact of this account; nothing was changed")]
    NoContactOfAccount,
    /// `contact-devices --got-it` for a kind the contact has no line of. Nothing changed.
    #[error("there is no such line for this account; nothing was changed")]
    NoContactDeviceChange,
    /// `contact-devices --got-it` with a number that is not the one of the line, which may count
    /// devices the user has not seen. Nothing changed.
    #[error(
        "the line counts {stored} now, not the number you gave, so nothing was changed; read the \
         line again"
    )]
    OtherContactDeviceCount {
        /// The number of devices the line counts.
        stored: u32,
    },
    /// The line about the devices of a contact was not ended.
    #[error(transparent)]
    ContactDeviceChange(#[from] ContactDeviceChangeError),
    /// The number did not match, the contact is not in the state the command
    /// needs, or the trust state moved meanwhile (`verify`, `reconfirm`).
    #[error(transparent)]
    Trust(#[from] TrustError),
    /// `revoke-device` names an id that no active key holds in the lists of this
    /// device (absent, revoked, or revoked in the observed set). Nothing was
    /// signed.
    #[error(
        "no active device {device} in the account: nothing was signed; `devices` lists the \
         devices of the account"
    )]
    NoActiveDevice {
        /// The id that was asked for.
        device: u8,
    },
    /// The answer to the question of `revoke-device` was not exactly `yes`
    /// (or the input ended, or the line was over its bound).
    #[error("not revoked: the answer was not yes; nothing was signed")]
    NotConfirmed,
    /// The gate refused the password of a revocation. Nothing was signed. The
    /// refusal of the key wraps is not kept: it would tell a wrong password
    /// from an edited key file, and the line says only that the password is
    /// wrong.
    #[error("the password is wrong; nothing was signed")]
    WrongPassword,
    /// The gate of a signing command could not use the key (a key store that
    /// cannot answer now, a lost key): never told as a wrong password. Nothing
    /// was signed; the retry or restore line follows from the source.
    #[error("nothing was signed")]
    GateUnavailable(#[source] ProfileError),
    /// Standard input is a terminal that cannot be read without echo here, so
    /// the password of the revocation could not be typed without showing it.
    #[error(
        "standard input is a terminal that this platform cannot read without echo, so the \
         password could not be typed here without showing it; nothing was signed"
    )]
    HiddenPasswordUnsupported,
    /// The node of `--node` could not be reached, before the confirmation was
    /// spent. Nothing was signed.
    #[error("cannot reach the node; nothing was signed")]
    NodeUnreachable(#[source] SdkError),
    /// After the password: the revocation of another device was not confirmed
    /// by a node. `kept` is the SDK's kept fact: when it is true the list is
    /// kept on this device and `publish-device-list` publishes it; when it is
    /// false nothing was kept and `revoke-device` is run again (spec section
    /// 3.2, "A revocation that no node confirmed").
    #[error("{}", sibling_not_published(*.device, *.kept))]
    RevocationNotPublished {
        /// The id that was revoked.
        device: u8,
        /// Whether a keep of the call returned `Ok` (the SDK's kept fact).
        kept: bool,
    },
    /// After the password: the revocation of this device's own key was not
    /// confirmed by a node. A removed device publishes nothing (ADR 0027
    /// section 2.4), so a kept revocation names another device or the
    /// recovery from the seed, never `publish-device-list`.
    #[error("{}", own_not_published(*.device, *.kept))]
    OwnRevocationNotPublished {
        /// The id of this device.
        device: u8,
        /// Whether a keep of the call returned `Ok` (the SDK's kept fact).
        kept: bool,
    },
    /// After the password: the device list that `publish-device-list` signs or
    /// kept was not confirmed by a node. `kept` is the SDK's kept fact: whether
    /// a keep of the call returned `Ok`.
    #[error("{}", device_list_not_published(*.kept))]
    DeviceListNotPublished {
        /// Whether a keep of the call returned `Ok`.
        kept: bool,
    },
    /// A linking command ended without a link (flow F06): the line says what
    /// it left behind.
    #[error(transparent)]
    Linking(#[from] super::linking::LinkingFailure),
    /// `forget-key-store-attempts` found a standard input that is not a terminal:
    /// the yes of that command comes only from a person, so nothing was read
    /// and no file of the path was opened.
    #[error(
        "standard input is not a terminal: forget-key-store-attempts takes its yes only from a \
         person at a terminal, never from a pipe or a file; nothing was read or changed"
    )]
    ForgetNeedsTerminal,
    /// The answer to the question of `forget-key-store-attempts` was not exactly
    /// `yes` (or the input ended, or the line was over its bound).
    #[error("nothing was forgotten: the answer was not yes")]
    ForgetNotConfirmed,
    /// The attempt list or the locator of the profile path could not be read, or a
    /// write of `forget-key-store-attempts` failed: every entry of the call is
    /// still in the list. The text names the kind of the failure and no path.
    #[error(
        "nothing was forgotten; the key store set-up list of this profile could not be read or \
         written"
    )]
    ForgetAttemptsFailed(#[source] ProfileError),
    /// The password file is not private to its owner.
    #[error("{}", password_file_not_private(.path, *.reason))]
    PasswordFileNotPrivate {
        /// The file.
        path: String,
        /// What lets other users in, or that nothing shows that they are kept out.
        reason: NotOwnerOnly,
    },
}

/// An error of the library that came through its handle is the one a command without a handle gives.
impl From<HandleError> for CommandError {
    fn from(error: HandleError) -> Self {
        match error {
            HandleError::Sdk(error) => Self::Sdk(error),
            other => Self::Handle(other),
        }
    }
}

/// The text of a password file that is not private: a mode is corrected by the
/// person, an access list is not (it can hold rules that protect others).
fn password_file_not_private(path: &str, reason: NotOwnerOnly) -> String {
    match reason {
        NotOwnerOnly::OpenToOthers => format!(
            "the password file {path} can be read by other users; restrict it to its owner \
             (chmod 600) and try again"
        ),
        NotOwnerOnly::ExtendedAcl(reason) => {
            reason.refusal_of(format_args!("the password file {path}"))
        }
    }
}

/// The text of an `end-network` that a waiting revocation refused: why a removed device may still
/// have access to `network`, and the two ways on.
fn revocation_waits(network: &str, record_unreadable: bool) -> String {
    if record_unreadable {
        format!(
            "it is not known whether a revocation has reached network {network}: its record on \
             this device cannot be read. A removed device may still have access there. Run \
             publish-device-list with a node of that network first, then repeat with \
             --even-if-revocation-waits. Nothing was changed."
        )
    } else {
        format!(
            "a removed device may still have access to network {network}, because no node there \
             has taken the device list yet. Run publish-device-list with a node of that network \
             first, or repeat with --even-if-revocation-waits. Nothing was changed."
        )
    }
}

/// The text of a sibling's revocation that no node confirmed (spec section
/// 3.2, "A revocation that no node confirmed"): kept, it names the command
/// that publishes it; not kept, it says so.
fn sibling_not_published(device: u8, kept: bool) -> String {
    if kept {
        format!(
            "the revocation of device {device} is kept on this device and no node confirmed it: \
             devices shows it revoked here, and nodes and contacts learn it only when a list \
             that revokes it reaches them; run pigeon-cli publish-device-list --profile \
             <PROFILE> --node <NODE> --network <NETWORK> to publish it."
        )
    } else {
        format!(
            "the revocation of device {device} was not published and nothing was kept; run \
             revoke-device again."
        )
    }
}

/// The text of this device's own revocation that no node confirmed: a removed
/// device publishes nothing, so a kept one is finished from another device.
fn own_not_published(device: u8, kept: bool) -> String {
    if kept {
        format!(
            "the revocation of this device is kept here and no node confirmed it; this device \
             now signs and sends nothing for the account, so revoke device {device} from \
             another device of the account, or, if no other device is active, recover the \
             account on another device with the recovery seed and revoke device {device} there."
        )
    } else {
        "the revocation of this device was not published and nothing was kept; run revoke-device \
         again."
            .to_owned()
    }
}

/// The text of a device list that `publish-device-list` could not get a node to
/// confirm.
const fn device_list_not_published(kept: bool) -> &'static str {
    if kept {
        "the device list is kept on this device and no node confirmed it; run \
         publish-device-list again"
    } else {
        "nothing was kept; run publish-device-list again"
    }
}

impl From<RecoveryError> for CommandError {
    /// A node fault beyond the re-sign window is
    /// [`CommandError::PublicationBeyondWindow`]; every other recovery error is
    /// [`CommandError::Recovery`].
    fn from(error: RecoveryError) -> Self {
        let beyond_window = matches!(
            &error,
            RecoveryError::Profile(ProfileError::PublicationNodeFault {
                cause: NodeFaultCause::BeyondWindow,
                ..
            })
        );
        if beyond_window {
            Self::PublicationBeyondWindow(error)
        } else {
            Self::Recovery(error)
        }
    }
}
