// SPDX-License-Identifier: AGPL-3.0-only
//! The commands, over the `sdk`.

use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    ContactCard, DeviceIdentity, InboxOutcome, Libp2pConnector, Messenger, NetworkId, NodeRoles,
    ProfileError, PublishRequest, RecoveryError, error::SdkError,
    messenger::MIN_RECEIVE_POLL_INTERVAL,
};
use zeroize::Zeroizing;

use crate::{
    args::{CreateIdentityArgs, ReceiveArgs, RecoverArgs, SendArgs},
    hex,
    input::{Input, InputError},
    profile::OpenedProfile,
};

/// How often `receive` asks the node for new blobs: the shortest the SDK
/// accepts (spec section 4.5, "Reading the own mailbox").
const POLL_INTERVAL: Duration = MIN_RECEIVE_POLL_INTERVAL;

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
    /// The device holds no write key for the contact's mailbox, so it cannot
    /// write there (ADR 0021 section 2.5).
    #[error(
        "cannot send: this device holds no write grant for the contact's mailbox \
         (a grant arrives from the contact; ADR 0021 section 2.5)"
    )]
    NoWriteGrant,
    /// The received message differs from the expected one.
    #[error("payload mismatch")]
    PayloadMismatch,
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
    /// The seed line is not text.
    #[error("the recovery seed must be text")]
    SeedNotText,
    /// The recovery stopped after the profile was written, so the profile at
    /// `profile` is kept but unconfirmed. It is never removed by hand: ADR 0025
    /// 2.8.4 point 3 removes an unconfirmed profile only through a list that
    /// revokes its key, which `RecoveryCandidate::finish` or `give_up` signs
    /// behind the gate, and a key that stays listed without a holder is what
    /// that rule avoids. A second `recover` on the same path is refused. This
    /// command has no finishing or giving up yet (a follow-up of PS-693).
    #[error(
        "{reason}; the profile at {profile} is unconfirmed and is kept: leave the file \
         where it is, a recovery that is not finished cannot be tried again on this \
         path yet"
    )]
    UnconfirmedProfile {
        /// Why the node refused, in words.
        reason: &'static str,
        /// The profile file the recovery left behind.
        profile: PathBuf,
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

/// The messenger of this run, on the device of the profile.
///
/// The registration id of every bundle and session comes from the profile's
/// `DeviceState` (spec §3.2); the mailbox key and write key of every mailbox
/// come from the profile's sealed store, one pair per network (ADR 0021 section
/// 2.1). The same device on the next run uses the same ones.
fn messenger(profile: OpenedProfile) -> Messenger<Libp2pConnector> {
    Messenger::new(
        Libp2pConnector,
        profile.account,
        profile.vault,
        Arc::new(SystemClock),
    )
}

/// The network of `bytes`.
fn network(bytes: &[u8]) -> Result<NetworkId, CommandError> {
    NetworkId::new(bytes.to_vec()).map_err(|_| CommandError::InvalidNetwork)
}

fn write_card(path: &Path, card: &ContactCard) -> Result<(), CommandError> {
    let file_error = |source| CommandError::File {
        path: path.display().to_string(),
        source,
    };
    let bytes = card.encode().map_err(SdkError::from)?;
    fs::write(path, bytes).map_err(file_error)
}

fn read_card(path: &Path) -> Result<ContactCard, CommandError> {
    let bytes = fs::read(path).map_err(|source| CommandError::File {
        path: path.display().to_string(),
        source,
    })?;
    Ok(ContactCard::decode(&bytes).map_err(SdkError::from)?)
}

/// `send`: publish an inbox of our own, then write the message to the card's
/// mailbox.
///
/// Writing needs the write key of the contact's mailbox, and only a grant from
/// the contact gives it (ADR 0021 section 2.5). This build receives no grants
/// yet, so after the inbox is registered the command stops with
/// [`CommandError::NoWriteGrant`].
///
/// # Errors
/// [`CommandError`] for a bad card, a node that cannot be used, or a
/// contact whose write key this device does not hold, or a profile that cannot
/// be opened with the password.
pub async fn send(args: &SendArgs, profile: OpenedProfile) -> Result<(), CommandError> {
    let messenger = messenger(profile);
    let _card = read_card(&args.to)?;
    let roles = NodeRoles::choose(&args.node)?;
    let (_receiver, own_card) = messenger
        .publish_inbox(&network(&args.network.0)?, &roles)
        .await?;
    tracing::info!("inbox registered");
    if let Some(path) = &args.card_out {
        write_card(path, &own_card)?;
    }
    Err(CommandError::NoWriteGrant)
}

/// `receive`: publish an inbox, write its card, wait for one message.
///
/// # Errors
/// [`CommandError`] for a node that cannot be used, a timeout, or
/// (with `--expect-stdin`) a message that differs.
pub async fn receive(
    args: &ReceiveArgs,
    input: &Input,
    profile: OpenedProfile,
) -> Result<(), CommandError> {
    let messenger = messenger(profile);
    let roles = NodeRoles::choose(&args.node)?;
    let (mut receiver, card) = messenger
        .publish_inbox(&network(&args.network.0)?, &roles)
        .await?;
    write_card(&args.card_out, &card)?;
    tracing::info!("inbox registered, contact card written, waiting for a message");
    // This command links nothing, so the linking state of the profile has
    // nothing pending and asks nobody's blob to be the linking handler's; the
    // Receiver still asks it first (rule A1 of ADR 0025 section 2.8.4). The
    // state is the profile's own: the command cannot pass another (card PS-730).
    let outcome = receiver
        .receive(Duration::from_secs(args.timeout_secs), POLL_INTERVAL)
        .await?;
    let InboxOutcome::Message(plaintext) = outcome else {
        return Err(CommandError::UnexpectedLinkingBlob);
    };
    tracing::info!(bytes = plaintext.len(), "message received and decrypted");
    if args.expect_stdin {
        if plaintext.as_slice() != input.message() {
            return Err(CommandError::PayloadMismatch);
        }
        println!("payload matches");
        return Ok(());
    }
    std::io::stdout()
        .write_all(&plaintext)
        .map_err(CommandError::Output)
}

/// `recover`: find the account of `typed_seed` on the node, make the profile at
/// `args.profile` under `password`, list this device and publish its bundle and
/// one-time prekeys (flow F08, identity part).
///
/// The seed is held by the SDK only until the profile has sealed it; this
/// function keeps no copy. Standard output gets the account id and the device
/// id, as two lines; the log gets the same ids and the version of the new
/// `DeviceList`.
///
/// # Errors
/// [`CommandError::SeedNotText`] for a seed line that is not text;
/// [`CommandError::Recovery`] when the node does not know the account, serves a
/// record that does not verify, or refuses the listing; [`CommandError::Sdk`]
/// for the transport.
pub async fn recover(
    args: &RecoverArgs,
    password: &[u8],
    typed_seed: Zeroizing<Vec<u8>>,
) -> Result<(), CommandError> {
    let text = std::str::from_utf8(&typed_seed).map_err(|_| CommandError::SeedNotText)?;
    let candidate = pigeon_sdk::begin_recovery(&Libp2pConnector, &args.node, text).await?;
    // The candidate holds the seed from here on; the typed copy is wiped now,
    // not when the command ends.
    drop(typed_seed);
    let account_id = hex::encode(candidate.account_id().as_bytes());
    tracing::info!(account_id = %account_id, "account found on the node");
    // The lowest free id of the fetched list: the id `activate` gives the
    // device, read before the candidate is consumed.
    let device_id = candidate.device_id()?;
    let recovered = candidate
        .activate(
            &Libp2pConnector,
            &args.profile.profile,
            password,
            args.one_time_prekeys,
            &SystemClock,
        )
        .await
        .map_err(|error| unconfirmed_profile(error, &args.profile.profile))?;
    tracing::info!(
        device_id = device_id.get(),
        device_list_version = recovered.device_list_version,
        one_time_prekeys = recovered.published.one_time_prekeys_stored,
        "device listed and published"
    );
    println!("account-id {account_id}");
    println!("device-id {}", device_id.get());
    Ok(())
}

/// Turns the refusals that leave a written but unconfirmed profile into
/// [`CommandError::UnconfirmedProfile`], which tells the user to keep the file
/// (ADR 0025 2.8.4 point 3); any other recovery error is passed on as it is.
fn unconfirmed_profile(error: RecoveryError, profile: &Path) -> CommandError {
    let reason = match error {
        RecoveryError::DeviceIdTaken => "another device took the device id this device chose",
        RecoveryError::DeviceListConflict => {
            "the node refused the device list as a conflict with a revocation it holds"
        }
        other => return CommandError::Recovery(other),
    };
    CommandError::UnconfirmedProfile {
        reason,
        profile: profile.to_path_buf(),
    }
}

/// `create-identity`, second half: publish the records and the one-time
/// prekeys of a confirmed identity on the node.
///
/// The profile of `identity` keeps the device key and the registration id the
/// records carry, the ids of the published one-time prekeys and, sealed under
/// its root key, their private halves, written before anything is sent. The
/// copy of the private halves in the returned value is dropped (and wiped) when
/// the command ends. The account id is public and goes to standard output as
/// one line.
///
/// # Errors
/// [`CommandError`] for a node that cannot be reached, refuses a record or does
/// not serve the records back.
pub async fn publish_identity(
    args: &CreateIdentityArgs,
    identity: &DeviceIdentity,
) -> Result<(), CommandError> {
    let request = PublishRequest {
        node_address: args.node.clone(),
        networks: args.networks.clone(),
        one_time_prekeys: args.one_time_prekeys,
    };
    let published = identity
        .publish(&Libp2pConnector, &request, &SystemClock)
        .await?;
    let account_id = hex::encode(&published.account_id);
    tracing::info!(
        account_id = %account_id,
        one_time_prekeys = published.one_time_prekeys_stored,
        "identity published and read back"
    );
    if published.one_time_prekeys_rejected > 0 {
        tracing::warn!(
            rejected = published.one_time_prekeys_rejected,
            "the node did not add some one-time prekeys"
        );
    }
    println!("account-id {account_id}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::ProfileArgs;

    #[test]
    fn a_seed_line_that_is_not_text_is_refused_before_any_node_is_asked() {
        let args = RecoverArgs {
            profile: ProfileArgs {
                profile: "/nonexistent/profile.db".into(),
                password_file: None,
            },
            node: "not an address".to_owned(),
            one_time_prekeys: 1,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let error = runtime
            .block_on(recover(
                &args,
                b"password",
                Zeroizing::new(vec![0xFF, 0xFE, 0x80]),
            ))
            .err()
            .unwrap();

        assert!(matches!(error, CommandError::SeedNotText), "{error}");
    }

    #[test]
    fn a_refusal_that_leaves_an_unconfirmed_profile_names_the_file_and_asks_to_keep_it() {
        for (refusal, reason) in [
            (
                RecoveryError::DeviceIdTaken,
                "another device took the device id this device chose",
            ),
            (
                RecoveryError::DeviceListConflict,
                "the node refused the device list as a conflict with a revocation it holds",
            ),
        ] {
            let error = unconfirmed_profile(refusal, Path::new("/data/phone.db"));

            let text = error.to_string();
            assert_eq!(
                text,
                format!(
                    "{reason}; the profile at /data/phone.db is unconfirmed and is kept: \
                     leave the file where it is, a recovery that is not finished cannot \
                     be tried again on this path yet"
                )
            );
            assert!(!text.contains("remove"), "{text}");
        }
    }

    #[test]
    fn a_refusal_that_leaves_no_profile_is_passed_on_unchanged() {
        let error = unconfirmed_profile(RecoveryError::DeviceListMissing, Path::new("/x.db"));

        assert!(matches!(error, CommandError::Recovery(_)), "{error}");
    }
}
