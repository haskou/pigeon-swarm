// SPDX-License-Identifier: AGPL-3.0-only
//! When a `Register` carries the admission token of an invitation, and what the answer does to
//! the held token (ADR 0021 sections 2.3.1 and 2.13.1).
//!
//! [`settle`] is the one function that decides the fate of the token after an answer. It matches
//! every variant (`#[deny(clippy::wildcard_enum_match_arm)]`), so a new answer or transport
//! failure must be decided here.

use pigeon_crypto::{clock::Clock, mailbox_registration::MailboxRegistration};
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::{
    error::{SdkError, TransportError},
    mailbox_vault::{MailboxVault, SendPermit},
    port::OwnMailboxNode,
};

/// What the answer to a `Register` that carried the token does to the held token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settle {
    /// The token is spent, or can no longer work: delete it.
    Delete,
    /// The token may still work: keep it for the next send.
    Keep,
}

/// The fate of the token after `answer` to the `Register` that carried it.
///
/// `OK` and `REGISTRATION_CLOSED` delete it: the node spent it, or answers that one code for an
/// unknown, spent, expired or revoked token. Everything else keeps it: `QUOTA_EXCEEDED` never
/// spends a token, and a failure with no answer leaves open whether the node took it.
#[deny(clippy::wildcard_enum_match_arm)]
pub(crate) const fn settle(answer: &Result<(), TransportError>) -> Settle {
    match answer {
        Ok(()) => Settle::Delete,
        Err(TransportError::Rejected(code)) => match code {
            ErrorCode::RegistrationClosed => Settle::Delete,
            ErrorCode::Unspecified
            | ErrorCode::Denied
            | ErrorCode::QuotaExceeded
            | ErrorCode::Invalid
            | ErrorCode::Internal => Settle::Keep,
        },
        Err(
            TransportError::InvalidAddress
            | TransportError::Build(_)
            | TransportError::Connect(_)
            | TransportError::Request(_)
            | TransportError::TimedOut
            | TransportError::Proof(_)
            | TransportError::TimestampRefused { .. }
            | TransportError::UnexpectedResponse
            | TransportError::DirectoryRefused { .. },
        ) => Settle::Keep,
    }
}

/// Sends `record` as the first `Register` of the mailbox at this node: with the admission token
/// the vault holds for the node this connection was authenticated as, when it holds one, and
/// plain otherwise.
///
/// The peer id is read from the connection for this send, so a connection swapped after a
/// failure is judged by its own. The token is read and settled under the in-flight lock of the
/// vault, so at most one `Register` with a token is out and a second one reads what the first
/// left. An answer settles the token ([`settle`]) before it is returned.
///
/// # Errors
/// What the send fails with; [`SdkError::Store`] when the token cannot be read or deleted.
pub(super) async fn register_with_held_token<N: OwnMailboxNode, V: MailboxVault + ?Sized>(
    node: &mut N,
    vault: &V,
    clock: &dyn Clock,
    mailbox: &OwnMailbox,
    record: &MailboxRegistration,
    permit: SendPermit<'_>,
) -> Result<(), SdkError> {
    let Some(issuer) = node.node_peer_id() else {
        return Ok(node.register(record, permit).await?);
    };
    let in_flight = vault.admission_in_flight();
    let guard = match &in_flight {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let Some(held) = vault.held_admission(mailbox, &issuer, clock)? else {
        drop(guard);
        return Ok(node.register(record, permit).await?);
    };
    let answer = node.register_admitted(record, held.token(), permit).await;
    if settle(&answer) == Settle::Delete {
        vault.discard_admission(mailbox, &issuer)?;
    }
    drop(guard);
    Ok(answer?)
}

#[cfg(test)]
mod tests;
