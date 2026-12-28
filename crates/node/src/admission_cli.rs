// SPDX-License-Identifier: AGPL-3.0-only
//! The owner's `pigeon-node admission-token` commands: `issue`, `list` and
//! `revoke` (ADR 0021 section 2.3.1).
//!
//! `issue` takes the lock of the data directory first, through
//! [`lock_for_command`] (ADR 0031 section 5.3 rule 1), and never waits for it:
//! while a node (or another command) holds it, the command refuses. It reads
//! the operator key and opens the node secret that the first start sealed
//! (never making one), draws a token hedged with it (ADR 0013 row 45), prints it
//! once and stores only its hash with its expiry. The token is not written to
//! any log, file or error.
//!
//! `list` and `revoke` read no key file, so they take no lock (ADR 0031 section
//! 5.3 rule 1) and run beside a serving node: the registry is a `SQLite` file
//! that the node and the command open together, and a write of the other side
//! is waited for at most [`crate::store::REGISTRY_BUSY_TIMEOUT`].
//!
//! No command creates the registry file: a data directory whose node never ran
//! has no registry to put a token in.
//!
//! Each network of the node has a registry of its own, so a token opens nothing in
//! another network. `--network` names a private one; without it a command works on the
//! public one. A running node reads the tokens at its start, so `issue` refuses beside one.

use std::{io, num::NonZeroU64, path::Path};

use pigeon_crypto::{
    admission_token::AdmissionToken,
    clock::Clock,
    error::CryptoError,
    node_keys::{NodeInstance, NodeSecret},
};
use pigeon_node_charter::NodeCharter;
use pigeon_platform::data_dir::{self, DataDirError};
use pigeon_proto::identity_records::NetworkId;

use crate::{
    admission_tokens::{IssueError, RevokeOutcome, TokenId, TokenTtl},
    config::{
        Config, PrivateNetwork, PrivateNetworksError,
        command_lock::{CommandLock, lock_for_command},
        operator_key::OperatorKeyError,
    },
    identity::{IdentityError, open_existing_node_secret, with_command_key_files},
    millis::node_time_ms,
    networks::{FolderError, existing_file},
    store::{AdmissionTokenFile, StoreError},
};

/// What the owner asked of the admission tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionCommand {
    /// Make one token good for `ttl`.
    Issue {
        /// How long it stays good.
        ttl: TokenTtl,
    },
    /// Show the tokens still good: id and expiry, never the token.
    List,
    /// Take one token away by its id.
    Revoke {
        /// The id `list` shows.
        id: TokenId,
    },
}

/// Why a command did not run.
#[derive(Debug, thiserror::Error)]
pub enum AdmissionCliError {
    /// The data directory is refused or missing, or (for `issue`) its lock is
    /// held by a node or another command.
    #[error("the data directory is refused, or a node or another command holds its lock")]
    DataDir(#[from] DataDirError),
    /// The data directory holds no registry file: no node ran on it.
    #[error("the data directory holds no mailbox registry: start the node on it once first")]
    NoRegistry,
    /// `issue` needs the node to admit by token and to have a most mailboxes.
    #[error("issue needs --mailbox-admission token and --max-mailboxes")]
    NotATokenNode,
    /// `--network` names no private network of the node.
    #[error("the network of the command is refused")]
    Network(#[from] PrivateNetworksError),
    /// The stores of the private network are missing or refused.
    #[error("the private network holds no mailbox registry: start the node with it once first")]
    NetworkFiles(#[from] FolderError),
    /// `issue` for a private network needs its most mailboxes.
    #[error("issue needs --private-max-mailboxes for this network")]
    NoPrivateMailboxes,
    /// The operator key file could not be read.
    #[error("the operator key cannot be read")]
    OperatorKey(#[from] OperatorKeyError),
    /// The node secret of the data directory cannot be opened: none was made
    /// by a first start, or it does not open under this operator key.
    #[error("the node secret of this data directory cannot be opened")]
    NodeSecret(#[from] IdentityError),
    /// The token could not be made (the clock gives no start time).
    #[error("the admission token could not be made")]
    Draw(#[from] CryptoError),
    /// The registry file failed.
    #[error("the mailbox registry failed")]
    Store(#[from] StoreError),
    /// The token could not be recorded: the registry holds as many unspent
    /// tokens as the node keeps mailboxes, or the file failed.
    #[error("the admission token could not be recorded")]
    Issue(#[from] IssueError),
    /// No token has the id.
    #[error("no admission token has this id")]
    UnknownToken,
    /// The id starts more than one token.
    #[error("more than one admission token starts with this id; nothing was revoked")]
    AmbiguousToken,
    /// The answer could not be written.
    #[error("cannot write the answer")]
    Output(#[source] io::Error),
}

/// Runs `command` on the registry `registry_file` of `network` in the data directory of
/// `config`, `None` for the public network, writing the answer to `out`.
///
/// Only `issue` reads `config.operator_key_file` and the most mailboxes of the
/// network; `list` and `revoke` need neither and take no lock.
///
/// # Errors
/// [`AdmissionCliError`]: the lock is held (`issue`), the network is not one of the
/// node, the directory or the registry is missing or refused, the network does not
/// admit by token (`issue`), the operator key or the node secret cannot be used (`issue`), the bound is
/// reached (`issue`), the id names none or more than one token (`revoke`), or
/// the file or the output fails.
pub fn run(
    command: &AdmissionCommand,
    config: &Config,
    network: Option<&NetworkId>,
    registry_file: &str,
    clock: &dyn Clock,
    out: &mut dyn io::Write,
) -> Result<(), AdmissionCliError> {
    let network = network
        .map(|network| config.commanded_network(network))
        .transpose()?;
    let network = network.as_ref();
    match command {
        AdmissionCommand::Issue { ttl } => {
            // Held until this arm ends (`lock` is dropped at its end): the
            // registry and the key files are touched only under it.
            let mut lock = lock_for_command(&config.data_dir)?;
            let issued = issue_token(config, &mut lock, network, registry_file, clock, *ttl)?;
            print_issued(&issued, out)
        }
        AdmissionCommand::List => {
            let file = open_beside_node(config, network, registry_file)?;
            list(&file, node_time_ms(clock), out)
        }
        AdmissionCommand::Revoke { id } => {
            let mut file = open_beside_node(config, network, registry_file)?;
            match file.revoke(id, node_time_ms(clock))? {
                RevokeOutcome::Revoked => {
                    writeln!(out, "revoked {id}").map_err(AdmissionCliError::Output)
                }
                RevokeOutcome::Unknown => Err(AdmissionCliError::UnknownToken),
                RevokeOutcome::Ambiguous => Err(AdmissionCliError::AmbiguousToken),
            }
        }
    }
}

/// The registry of the data directory of `config`, checked and opened with no
/// lock: the commands that call it read no key file.
fn open_beside_node(
    config: &Config,
    network: Option<&PrivateNetwork>,
    registry_file: &str,
) -> Result<AdmissionTokenFile, AdmissionCliError> {
    let directory = data_dir::check(&config.data_dir)?;
    open_registry(directory.path(), network, registry_file)
}

/// The registry file `registry_file` of `network` in the data directory `directory`,
/// which must be there.
fn open_registry(
    directory: &Path,
    network: Option<&PrivateNetwork>,
    registry_file: &str,
) -> Result<AdmissionTokenFile, AdmissionCliError> {
    let registry = match network {
        Some(network) => existing_file(directory, network, registry_file)?,
        None => directory.join(registry_file),
    };
    if !registry.is_file() {
        return Err(AdmissionCliError::NoRegistry);
    }
    Ok(AdmissionTokenFile::open(&registry)?)
}

/// The most unspent tokens of `network`: its most mailboxes.
fn token_quota(
    config: &Config,
    network: Option<&PrivateNetwork>,
) -> Result<NonZeroU64, AdmissionCliError> {
    match network {
        Some(network) => network
            .max_mailboxes()
            .ok_or(AdmissionCliError::NoPrivateMailboxes),
        None => config.token_quota().ok_or(AdmissionCliError::NotATokenNode),
    }
}

/// A token that was drawn and stored and is not shown yet.
pub(crate) struct IssuedToken {
    /// The token itself: it wipes on drop.
    pub(crate) token: AdmissionToken,
    /// The id that `list` and `revoke` show.
    pub(crate) id: TokenId,
    /// When it stops being good, Unix milliseconds: the stored expiry.
    pub(crate) expires_at_ms: u64,
}

/// The one way a token is made: under the lock `lock` of the data directory, it
/// opens the registry of `network`, reads its most mailboxes, opens the node
/// secret, draws a token hedged with it and stores its hash good for `ttl`.
/// Both `admission-token issue` and `invitation create --token` call it.
///
/// # Errors
/// [`AdmissionCliError`]: no registry, not a token node, the operator key or
/// the node secret cannot be used, the clock gives no start time, the bound of
/// unspent tokens is reached or the registry fails.
pub(crate) fn issue_token(
    config: &Config,
    lock: &mut CommandLock,
    network: Option<&PrivateNetwork>,
    registry_file: &str,
    clock: &dyn Clock,
    ttl: TokenTtl,
) -> Result<IssuedToken, AdmissionCliError> {
    let mut file = open_registry(lock.data_dir().path(), network, registry_file)?;
    let max_unspent = token_quota(config, network)?;
    let node_secret = open_node_secret(config, lock, clock)?;
    let now_ms = node_time_ms(clock);
    draw_and_store(
        &mut file,
        &node_secret,
        clock,
        IssueRequest {
            ttl,
            now_ms,
            max_unspent,
        },
    )
}

/// Takes the token `id` out of the public registry again, for a command that stored a
/// token and then could not hand it over. A token that the registry no longer
/// holds is as good as taken out.
///
/// # Errors
/// [`AdmissionCliError`]: the registry is missing or fails, or the id starts
/// more than one token. The token then stays unspent until `revoke`.
pub(crate) fn withdraw_token(
    lock: &CommandLock,
    registry_file: &str,
    id: TokenId,
    clock: &dyn Clock,
) -> Result<(), AdmissionCliError> {
    let mut file = open_registry(lock.data_dir().path(), None, registry_file)?;
    match file.revoke(&id, node_time_ms(clock))? {
        RevokeOutcome::Revoked | RevokeOutcome::Unknown => Ok(()),
        RevokeOutcome::Ambiguous => Err(AdmissionCliError::AmbiguousToken),
    }
}

/// The node secret of the public instance, opened under the operator key of
/// `config` while `lock` is held. It makes no file: a data directory without
/// a node secret is refused, never given one.
fn open_node_secret(
    config: &Config,
    lock: &mut CommandLock,
    clock: &dyn Clock,
) -> Result<NodeSecret, AdmissionCliError> {
    with_command_key_files(config, lock, clock, |files| {
        open_existing_node_secret(files, &NodeInstance::Public)
    })
}

/// What a token is asked for: how long it stays good, the time now and the
/// bound of unspent tokens.
#[derive(Clone, Copy)]
struct IssueRequest {
    ttl: TokenTtl,
    now_ms: u64,
    max_unspent: NonZeroU64,
}

/// Draws a token hedged with `node_secret` and stores its hash. The token is
/// handed back only after the registry holds it: a token is never shown that
/// the node does not hold.
fn draw_and_store(
    file: &mut AdmissionTokenFile,
    node_secret: &NodeSecret,
    clock: &dyn Clock,
    asked: IssueRequest,
) -> Result<IssuedToken, AdmissionCliError> {
    let token = AdmissionToken::draw(&NodeCharter::mint(), node_secret, clock)?;
    let hash = token.hash();
    let expires_at_ms = asked.now_ms.saturating_add(asked.ttl.millis());
    file.issue(&hash, expires_at_ms, asked.now_ms, asked.max_unspent)?;
    Ok(IssuedToken {
        token,
        id: TokenId::of(&hash),
        expires_at_ms,
    })
}

/// Prints the token, its id and its expiry, once.
fn print_issued(issued: &IssuedToken, out: &mut dyn io::Write) -> Result<(), AdmissionCliError> {
    let printed = issued.token.to_printed();
    writeln!(out, "token {}", printed.as_str()).map_err(AdmissionCliError::Output)?;
    writeln!(out, "id {}", issued.id).map_err(AdmissionCliError::Output)?;
    writeln!(out, "expires_at_ms {}", issued.expires_at_ms).map_err(AdmissionCliError::Output)
}

/// One line per token still good: its id and its expiry.
fn list(
    file: &AdmissionTokenFile,
    now_ms: u64,
    out: &mut dyn io::Write,
) -> Result<(), AdmissionCliError> {
    for entry in file.list(now_ms)? {
        writeln!(out, "{} expires_at_ms {}", entry.id, entry.expires_at_ms)
            .map_err(AdmissionCliError::Output)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
