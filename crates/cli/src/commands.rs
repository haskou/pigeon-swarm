// SPDX-License-Identifier: AGPL-3.0-only
//! The commands, over the `sdk`.

use std::{fs, io::Write as _, path::Path, sync::Arc, time::Duration};

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    ContactCard, DeviceIdentity, DeviceState, Libp2pConnector, Messenger, ProfileError,
    PublishRequest, device::device_account, error::SdkError,
};

use crate::{
    args::{CreateIdentityArgs, ReceiveArgs, SendArgs},
    hex,
    input::{Input, InputError},
};

/// How often `receive` asks the node for new blobs.
const POLL_INTERVAL: Duration = Duration::from_millis(500);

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
    /// The received message differs from the expected one.
    #[error("payload mismatch")]
    PayloadMismatch,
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
/// The registration id of every bundle and session, and the key every mailbox
/// registers with, come from the profile's `DeviceState` (spec §3.2); the same
/// device on the next run uses the same ones.
fn messenger(
    input: &Input,
    device: Arc<DeviceState>,
) -> Result<Messenger<Libp2pConnector>, CommandError> {
    let account = device_account(input.seed(), &device)?;
    Ok(Messenger::with_device(
        Libp2pConnector,
        account,
        device,
        Arc::new(SystemClock),
    ))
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

/// `send`: publish an inbox of our own, then write the message to the card's mailbox.
///
/// # Errors
/// [`CommandError`] for a bad seed or card, or a node that cannot be used.
pub async fn send(
    args: &SendArgs,
    input: &Input,
    device: Arc<DeviceState>,
) -> Result<(), CommandError> {
    let messenger = messenger(input, device)?;
    let card = read_card(&args.to)?;
    let (_receiver, own_card) = messenger.publish_inbox(&args.node).await?;
    tracing::info!("inbox registered");
    if let Some(path) = &args.card_out {
        write_card(path, &own_card)?;
    }
    messenger.send(&card, input.message()).await?;
    tracing::info!(
        bytes = input.message().len(),
        "message stored in the contact's mailbox"
    );
    Ok(())
}

/// `receive`: publish an inbox, write its card, wait for one message.
///
/// # Errors
/// [`CommandError`] for a bad seed, a node that cannot be used, a timeout, or
/// (with `--expect-stdin`) a message that differs.
pub async fn receive(
    args: &ReceiveArgs,
    input: &Input,
    device: Arc<DeviceState>,
) -> Result<(), CommandError> {
    let messenger = messenger(input, device)?;
    let (mut receiver, card) = messenger.publish_inbox(&args.node).await?;
    write_card(&args.card_out, &card)?;
    tracing::info!("inbox registered, contact card written, waiting for a message");
    let plaintext = receiver
        .receive(Duration::from_secs(args.timeout_secs), POLL_INTERVAL)
        .await?;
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
