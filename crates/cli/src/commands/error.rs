// SPDX-License-Identifier: AGPL-3.0-only
//! The error of the commands, apart from their code so that neither file grows
//! past the size limit (PS-409).

use std::path::PathBuf;

use pigeon_sdk::{
    AnswerError, ProfileError,
    error::{SdkError, TrustError},
};

use crate::input::InputError;

/// Why a command failed. No variant carries the password, the seed or the
/// message.
#[derive(Debug, thiserror::Error)]
pub enum CommandError {
    /// The domain or the network refused.
    #[error(transparent)]
    Sdk(#[from] SdkError),
    /// A card file could not be read or written.
    #[error("cannot access {path}: {source}")]
    File {
        /// The file.
        path: String,
        /// The operating-system error.
        source: std::io::Error,
    },
    /// The network id is empty or longer than 255 bytes.
    #[error("the network id must be 1 to 255 bytes")]
    InvalidNetwork,
    /// The message reached no device of the recipient, or only some of them: a
    /// node refused it, or no node of the card took it. Nothing says why (a node
    /// answers one way for every refusal).
    #[error("the message was not delivered to every device of the recipient")]
    NotDelivered,
    /// The received message differs from the expected one.
    #[error("payload mismatch")]
    PayloadMismatch,
    /// With `--expect-sender`: the message came from another account than the
    /// one the card names. Nothing of it was written to standard output.
    #[error("sender mismatch: the message does not come from the account of the expected card")]
    SenderMismatch,
    /// With `--expect-sender`: no device list fetched in this run confirmed the
    /// sender of the message, so it cannot be the expected one. Nothing of it
    /// was written to standard output.
    #[error("sender not confirmed: the message cannot be checked against the expected card")]
    SenderNotConfirmed,
    /// The linking handler took a blob of the mailbox although this command
    /// started no linking: nothing is pending in its fresh linking state, so
    /// this cannot happen unless the handler is broken.
    #[error("the linking handler took a blob, but this command started no linking")]
    UnexpectedLinkingBlob,
    /// Standard output could not be written.
    #[error("cannot write the message to standard output: {0}")]
    Output(std::io::Error),
    /// The terminal could not be read or written during `create-identity`.
    #[error("cannot use the terminal: {0}")]
    Terminal(#[from] std::io::Error),
    /// Standard input ended before the user answered the seed question.
    #[error("standard input ended before the seed group was typed")]
    NoAnswer,
    /// The profile could not be opened or created: a wrong password, a damaged
    /// profile or a password that cannot be used.
    #[error("cannot open the profile: {0}")]
    Profile(#[from] ProfileError),
    /// The profile keeps no seed: it was made before profiles kept their seed
    /// (card PS-826) and the password alone cannot open it. `send` and
    /// `receive` read no seed (card PS-698), so the user makes a new profile.
    #[error(
        "this profile was made before profiles kept their seed, so the password alone \
         cannot open it; make a new profile with `create-identity`, or with `recover` \
         from the account's seed"
    )]
    ProfileKeepsNoSeed,
    /// The account was not found on the node, or the recovery stopped.
    #[error(transparent)]
    Recovery(#[from] pigeon_sdk::RecoveryError),
    /// The typed seed is not a seed: a character that is not accepted, a wrong
    /// length, or (in the 80-character form) check letters that do not match.
    /// It is refused before any node is asked, so nothing was created or sent.
    /// The inner error names the position or the groups (counted from 1, as
    /// `create-identity` numbers them), never a character.
    #[error(
        "the recovery seed was refused before any node was asked and nothing was created: {0}. \
         A seed is 64 characters, or 80 with the check letters that `create-identity` shows; \
         compare it with the paper copy and type it again"
    )]
    SeedRefused(pigeon_sdk::RecoveryError),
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
    /// missing (card PS-738). A second plain `recover` on the same path is
    /// refused.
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
    /// one-time prekeys, which `recover --resume` publishes (card PS-738).
    #[error(
        "the listing of this profile is confirmed already, so `recover --finish` and `recover \
         --give-up` do not apply; if its bundle and one-time prekeys are missing, publish them \
         with `recover --resume`, with the same --profile and --node, the password and the seed"
    )]
    ListingConfirmed,
    /// `recover --give-up` found a profile whose publication is stuck beyond the
    /// re-sign window and was not given `--accept-data-loss`: the profile is
    /// kept and nothing was signed or sent. What would be removed was printed
    /// (card PS-1098).
    #[error(
        "this profile's publication is stuck beyond the re-sign window; what giving it up \
         removes is listed above and nothing was changed: if you accept that loss, run the \
         same command again with `--accept-data-loss`, then run `recover` again"
    )]
    StuckNeedsAcceptance,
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
    /// flag that allows it was not given (PS-409).
    #[error(
        "standard output is not a terminal, so the recovery seed would be written to a file \
         or a pipe; run on a terminal, or pass --allow-non-terminal-seed-output"
    )]
    SeedOutputNotTerminal,
    /// Standard input is a terminal that cannot be read without echo here (a
    /// Windows console): `create-identity` stops before any seed exists (PS-409).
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
    /// The gate refused the password of a revocation. Nothing was signed.
    #[error("the password is wrong; nothing was signed")]
    WrongPassword(#[source] ProfileError),
    /// Standard input is a terminal that cannot be read without echo here, so
    /// the password of the revocation could not be typed without showing it.
    #[error(
        "standard input is a terminal that this platform cannot read without echo, so the \
         password could not be typed here without showing it; nothing was signed"
    )]
    HiddenPasswordUnsupported,
    /// The node of `--node` could not be reached, before the confirmation was
    /// spent. Nothing was signed.
    #[error("cannot reach the node: {0}; nothing was signed")]
    NodeUnreachable(SdkError),
    /// After the password: the revocation of another device was not confirmed
    /// by a node. The keep may have happened, so `devices` shows the key
    /// revoked here, and a second run is refused (holder SL-HOLD-1266 3B).
    #[error(
        "the revocation of device {device} may be kept on this device and not yet published: \
         devices shows it revoked here, and nodes and contacts learn it only when a list that \
         revokes it reaches them"
    )]
    RevocationNotPublished {
        /// The id that was revoked.
        device: u8,
    },
    /// After the password: the revocation of this device's own key was not
    /// confirmed by a node (holder SL-HOLD-1266 3A). A second run on this device
    /// is refused, so the text names another device.
    #[error(
        "the revocation of this device may be kept here and not yet published; this device now \
         signs and sends nothing for the account, so revoke device {device} from another \
         device of the account"
    )]
    OwnRevocationNotPublished {
        /// The id of this device.
        device: u8,
    },
    /// The password file can be read by other users.
    #[error(
        "the password file {path} can be read by other users; \
         restrict it to its owner (chmod 600) and try again"
    )]
    PasswordFileNotPrivate {
        /// The file.
        path: String,
    },
}
