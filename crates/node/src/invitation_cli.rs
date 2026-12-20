// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-node invitation create`: makes the public invitation of the node on
//! a data directory.
//!
//! The command reads the sealed identity, so it takes the lock of the data
//! directory first, through [`lock_for_command`] (ADR 0031 section 5.3 rule 1):
//! while a node serves it refuses, and it never makes a key. Each address the
//! operator says the node is reachable at is completed with `/p2p/<own
//! PeerId>`. With `--token` the command also issues one admission token, by the
//! same function as `admission-token issue`, and the invitation expires when
//! the stored token does; without it the invitation expires after `--ttl`.
//!
//! Each address is an `InvitationEntry` of `pigeon_proto::invitation`, which
//! refuses a shape or an address class that the reader refuses, and the text is
//! the `Invitation::to_text` of the same crate: the node holds no encoder of its
//! own. The invitation goes to a new owner-only file or to the output and is
//! never logged. A token that was stored and could not be handed over is taken
//! out of the registry again; when that fails too, the error names its id, so
//! the operator can revoke it.

use std::{io, path::PathBuf};

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_crypto::{clock::Clock, node_keys::NodeInstance};
use pigeon_node_charter::NodeCharter;
use pigeon_platform::{
    data_dir::DataDirError,
    key_files::{OwnerOnlyCreateError, create_owner_only_file},
};
use pigeon_proto::invitation::{Invitation, InvitationEntry, InvitationError, MAX_ENTRIES};

use crate::{
    admission_cli::{self, AdmissionCliError, IssuedToken},
    admission_tokens::{TokenId, TokenTtl},
    config::{
        Config,
        command_lock::{CommandLock, lock_for_command},
        operator_key::{self, OperatorKeyError},
    },
    identity::{IdentityError, KeyFiles, open_existing_identity},
    millis::node_time_ms,
};

/// What the owner asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitationRequest {
    /// Also issue one admission token and put it in the invitation.
    pub with_token: bool,
    /// How long the invitation stays good when it has no token.
    pub ttl: TokenTtl,
    /// The addresses of this node, without `/p2p`, 1 to [`MAX_ENTRIES`].
    pub addresses: Vec<Multiaddr>,
    /// The new file to write the invitation to; none for the output.
    pub out: Option<PathBuf>,
}

/// What a made invitation says about itself, never the invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvitationMade {
    /// When the invitation stops being good, Unix milliseconds.
    pub expires_at_ms: u64,
    /// The id of the token it carries, which `admission-token revoke` takes.
    pub token_id: Option<TokenId>,
}

/// Why no invitation was made.
#[derive(Debug, thiserror::Error)]
pub enum InvitationCliError {
    /// The number of addresses is not 1 to [`MAX_ENTRIES`].
    #[error("an invitation holds 1 to {MAX_ENTRIES} addresses")]
    AddressCount,
    /// An address already ends in `/p2p`: the command adds the id of this node.
    #[error("address {position} already names a node with /p2p: give the address without it")]
    AddressNamesANode {
        /// The place of the address, counted from 1.
        position: usize,
    },
    /// An address is not one of the four shapes of an entry, has port 0 or is
    /// of a class that no node dials.
    #[error(
        "address {position} cannot be used in an invitation: use /ip4 or /ip6 with \
         /tcp/<port> or /udp/<port>/quic-v1, a port other than 0 and an address that is not \
         unspecified, loopback, multicast, broadcast or link-local"
    )]
    AddressRefused {
        /// The place of the address, counted from 1.
        position: usize,
    },
    /// Two addresses are the same.
    #[error("address {position} is given twice")]
    AddressTwice {
        /// The place of the second one, counted from 1.
        position: usize,
    },
    /// The data directory is refused or missing, or a node or another command
    /// holds its lock.
    #[error("the data directory is refused, or a node or another command holds its lock")]
    DataDir(#[from] DataDirError),
    /// The operator key file could not be read.
    #[error("the operator key cannot be read")]
    OperatorKey(#[from] OperatorKeyError),
    /// The sealed identity of the data directory cannot be opened: none was
    /// made by a first start, or it does not open under this operator key.
    #[error("the identity of this data directory cannot be opened")]
    Identity(#[from] IdentityError),
    /// The token could not be issued.
    #[error("the admission token could not be issued")]
    Token(#[from] AdmissionCliError),
    /// The token was stored, the invitation could not be handed over and the
    /// token could not be taken out again: it counts against `--max-mailboxes`
    /// until it is revoked.
    #[error(
        "token {id} was stored and not handed over: revoke it with `admission-token revoke {id}`"
    )]
    TokenKept {
        /// The id of the stored token, which `admission-token revoke` takes.
        id: TokenId,
        /// Why the invitation could not be handed over.
        #[source]
        cause: Box<InvitationCliError>,
    },
    /// The checked entries do not make an invitation: a defect, not an input.
    #[error("the invitation cannot be made from the checked addresses")]
    NotMade(#[source] InvitationError),
    /// The new file could not be made.
    #[error("the invitation file cannot be made")]
    OutFile(#[from] OwnerOnlyCreateError),
    /// The invitation could not be written to the output.
    #[error("cannot write the invitation")]
    Output(#[source] io::Error),
}

/// Makes the invitation of the node on the data directory of `config`: to the
/// new file `request.out`, or to `out`.
///
/// # Errors
/// [`InvitationCliError`]: the addresses are not usable, the lock is held, the
/// operator key or the sealed identity cannot be used, the token cannot be
/// issued (`--token`), or the invitation cannot be handed over.
pub fn run(
    request: &InvitationRequest,
    config: &Config,
    registry_file: &str,
    clock: &dyn Clock,
    out: &mut dyn io::Write,
) -> Result<InvitationMade, InvitationCliError> {
    check_count_and_form(&request.addresses)?;
    // Held until this function returns: the key files and the registry are
    // touched only under it.
    let mut lock = lock_for_command(&config.data_dir)?;
    let own = own_peer_id(config, &mut lock, clock)?;
    // Every address the format refuses is found before a token is stored.
    let entries = entries_of(&request.addresses, own)?;
    let without_token_expiry = node_time_ms(clock).saturating_add(request.ttl.millis());
    if !request.with_token {
        let invitation = Invitation::new(without_token_expiry, None, entries)
            .map_err(InvitationCliError::NotMade)?;
        return hand_over(request, &invitation, None, out);
    }
    let issued = admission_cli::issue_token(config, &mut lock, registry_file, clock, request.ttl)?;
    let handed = Invitation::new(
        issued.expires_at_ms,
        // Every entry is this node, so the first is as good an issuer as any.
        Some((issued.token.to_wire(), 0)),
        entries,
    )
    .map_err(InvitationCliError::NotMade)
    .and_then(|invitation| hand_over(request, &invitation, Some(&issued), out));
    match handed {
        Ok(made) => Ok(made),
        Err(cause) => Err(
            // The registry that refuses the withdrawal refuses `revoke` the
            // same way and says why there; this error names the token.
            match admission_cli::withdraw_token(&lock, registry_file, issued.id, clock) {
                Ok(()) => cause,
                Err(_) => InvitationCliError::TokenKept {
                    id: issued.id,
                    cause: Box::new(cause),
                },
            },
        ),
    }
}

/// The count of addresses, and that none names a node already.
fn check_count_and_form(addresses: &[Multiaddr]) -> Result<(), InvitationCliError> {
    if addresses.is_empty() || addresses.len() > MAX_ENTRIES {
        return Err(InvitationCliError::AddressCount);
    }
    for (index, address) in addresses.iter().enumerate() {
        if address.iter().any(|part| matches!(part, Protocol::P2p(_))) {
            return Err(InvitationCliError::AddressNamesANode {
                position: index + 1,
            });
        }
    }
    Ok(())
}

/// The `PeerId` of the sealed identity under the operator key of `config`,
/// while `lock` is held. It makes no file.
fn own_peer_id(
    config: &Config,
    lock: &mut CommandLock,
    clock: &dyn Clock,
) -> Result<PeerId, InvitationCliError> {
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
    Ok(open_existing_identity(&mut files, &NodeInstance::Public)?.peer_id())
}

/// The entries of `addresses` completed with `/p2p/<own>`, strictly ascending
/// bytewise as the format requires (one set has one list). An address the
/// format refuses is named by its place, as the operator gave it.
fn entries_of(
    addresses: &[Multiaddr],
    own: PeerId,
) -> Result<Vec<InvitationEntry>, InvitationCliError> {
    let mut entries = Vec::with_capacity(addresses.len());
    for (index, address) in addresses.iter().enumerate() {
        let position = index + 1;
        let bytes = address.clone().with(Protocol::P2p(own)).to_vec();
        let entry = InvitationEntry::from_bytes(&bytes)
            .map_err(|_| InvitationCliError::AddressRefused { position })?;
        entries.push((position, entry));
    }
    entries.sort_by(|left, right| left.1.as_ref().cmp(right.1.as_ref()));
    // The invitation is the one judge of the order and the count. The expiry
    // is not judged by the constructor, so none is given.
    let judged = Invitation::new(
        0,
        None,
        entries.iter().map(|(_, entry)| entry.clone()).collect(),
    );
    match judged {
        Ok(invitation) => Ok(invitation.into_entries()),
        Err(error) => Err(later_place_of_a_twin(&entries)
            .map_or(InvitationCliError::NotMade(error), |position| {
                InvitationCliError::AddressTwice { position }
            })),
    }
}

/// The place, as the operator gave it, of the later of two equal entries of
/// `sorted`: the sort is stable, so the second of two equal entries is the one
/// given later. It only names the place: the constructor of the invitation
/// judged that the entries are not strictly ascending.
fn later_place_of_a_twin(sorted: &[(usize, InvitationEntry)]) -> Option<usize> {
    sorted
        .windows(2)
        .find(|pair| pair[0].1 == pair[1].1)
        .map(|pair| pair[1].0)
}

/// Hands over the text of `invitation`: to the new file of `--out`, or to `out`.
fn hand_over(
    request: &InvitationRequest,
    invitation: &Invitation,
    issued: Option<&IssuedToken>,
    out: &mut dyn io::Write,
) -> Result<InvitationMade, InvitationCliError> {
    let text = invitation.to_text();
    match &request.out {
        Some(path) => create_owner_only_file(path, text.as_bytes())?,
        // The text has no line end: the output gets one, as the one line it is
        // said to be. A second write, not a longer text, so no copy of the
        // token is made.
        None => out
            .write_all(text.as_bytes())
            .and_then(|()| out.write_all(b"\n"))
            .map_err(InvitationCliError::Output)?,
    }
    Ok(InvitationMade {
        expires_at_ms: invitation.expires_at_ms(),
        token_id: issued.map(|issued| issued.id),
    })
}

#[cfg(test)]
mod tests;
