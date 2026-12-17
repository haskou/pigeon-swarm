// SPDX-License-Identifier: AGPL-3.0-only
//! The owner's `pigeon-node admission-token` commands: `issue`, `list` and
//! `revoke` (ADR 0021 section 2.3.1).
//!
//! Each command takes the lock of the data directory first, through
//! [`lock_for_command`] (ADR 0031 section 5.3 rule 1), and never waits for
//! it: while a node (or another command) holds it, the command refuses. It opens
//! the registry file of that directory but never creates it: a data directory
//! whose node never ran has no registry to put a token in.
//!
//! `issue` reads the operator key, opens the node secret that the first start
//! sealed (never making one), draws a token hedged with it (ADR 0013 row 45),
//! prints it once and stores only its hash with its expiry. The token is not
//! written to any log, file or error.

use std::{io, num::NonZeroU64};

use pigeon_crypto::{
    admission_token::AdmissionToken,
    clock::Clock,
    error::CryptoError,
    node_keys::{NodeInstance, NodeSecret},
};
use pigeon_node_charter::NodeCharter;
use pigeon_platform::data_dir::DataDirError;

use crate::{
    admission_tokens::{IssueError, RevokeOutcome, TokenId, TokenTtl},
    config::{
        Config,
        command_lock::{CommandLock, lock_for_command},
        operator_key::{self, OperatorKeyError},
    },
    identity::{IdentityError, KeyFiles, open_existing_node_secret},
    millis::node_time_ms,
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
    /// The data directory is refused, or its lock is held (another node or
    /// command is using it).
    #[error("data directory")]
    DataDir(#[from] DataDirError),
    /// The data directory holds no registry file: no node ran on it.
    #[error("the data directory holds no mailbox registry: start the node on it once first")]
    NoRegistry,
    /// `issue` needs the node to admit by token and to have a most mailboxes.
    #[error("issue needs --mailbox-admission token and --max-mailboxes")]
    NotATokenNode,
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
    /// The node already holds as many unspent tokens as it keeps mailboxes.
    #[error("the node already holds as many unspent tokens as it keeps mailboxes")]
    TooManyTokens,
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

/// Runs `command` on the registry `registry_file` of the data directory of
/// `config`, writing the answer to `out`.
///
/// Only `issue` reads `config.operator_key_file` and the quota of
/// `--max-mailboxes`; `list` and `revoke` need neither.
///
/// # Errors
/// [`AdmissionCliError`]: the lock is held, the directory or the registry is
/// missing or refused, the node does not admit by token (`issue`), the operator
/// key or the node secret cannot be used (`issue`), the bound is reached
/// (`issue`), the id names none or more than one token (`revoke`), or the file
/// or the output fails.
pub fn run(
    command: &AdmissionCommand,
    config: &Config,
    registry_file: &str,
    clock: &dyn Clock,
    out: &mut dyn io::Write,
) -> Result<(), AdmissionCliError> {
    // Held until this function returns (`lock` is dropped at the end): the
    // registry and the key files are touched only under it.
    let mut lock = lock_for_command(&config.data_dir)?;
    let registry = lock.data_dir().path().join(registry_file);
    if !registry.is_file() {
        return Err(AdmissionCliError::NoRegistry);
    }
    let mut file = AdmissionTokenFile::open(&registry)?;
    let now_ms = node_time_ms(clock);
    match command {
        AdmissionCommand::Issue { ttl } => {
            let max_unspent = config
                .token_quota()
                .ok_or(AdmissionCliError::NotATokenNode)?;
            let node_secret = open_node_secret(config, &mut lock, clock)?;
            issue(
                &mut file,
                &node_secret,
                clock,
                IssueRequest {
                    ttl: *ttl,
                    now_ms,
                    max_unspent,
                },
                out,
            )
        }
        AdmissionCommand::List => list(&file, now_ms, out),
        AdmissionCommand::Revoke { id } => match file.revoke(id, now_ms)? {
            RevokeOutcome::Revoked => {
                writeln!(out, "revoked {id}").map_err(AdmissionCliError::Output)
            }
            RevokeOutcome::Unknown => Err(AdmissionCliError::UnknownToken),
            RevokeOutcome::Ambiguous => Err(AdmissionCliError::AmbiguousToken),
        },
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
    let charter = NodeCharter::mint();
    let operator_key = operator_key::load(config, &charter)?;
    let directory = lock.data_dir().path().to_owned();
    let mut files = KeyFiles {
        charter: &charter,
        operator_key: &operator_key,
        lock: lock.lock_mut(),
        directory: &directory,
        clock,
    };
    Ok(open_existing_node_secret(
        &mut files,
        &NodeInstance::Public,
    )?)
}

/// What `issue` is asked for: how long the token stays good, the time now and
/// the bound of unspent tokens.
#[derive(Clone, Copy)]
struct IssueRequest {
    ttl: TokenTtl,
    now_ms: u64,
    max_unspent: NonZeroU64,
}

/// Draws a token hedged with `node_secret`, stores its hash and prints the
/// token, its id and its expiry.
fn issue(
    file: &mut AdmissionTokenFile,
    node_secret: &NodeSecret,
    clock: &dyn Clock,
    asked: IssueRequest,
    out: &mut dyn io::Write,
) -> Result<(), AdmissionCliError> {
    let token = AdmissionToken::draw(&NodeCharter::mint(), node_secret, clock)?;
    let hash = token.hash();
    let expires_at_ms = asked.now_ms.saturating_add(asked.ttl.millis());
    file.issue(&hash, expires_at_ms, asked.now_ms, asked.max_unspent)
        .map_err(|error| match error {
            IssueError::TooManyTokens => AdmissionCliError::TooManyTokens,
            IssueError::Store(error) => AdmissionCliError::Store(error),
        })?;
    // Stored first: a token is never shown that the node does not hold.
    let printed = token.to_printed();
    writeln!(out, "token {}", printed.as_str()).map_err(AdmissionCliError::Output)?;
    writeln!(out, "id {}", TokenId::of(&hash)).map_err(AdmissionCliError::Output)?;
    writeln!(out, "expires_at_ms {expires_at_ms}").map_err(AdmissionCliError::Output)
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
mod tests;
