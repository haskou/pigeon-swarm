// SPDX-License-Identifier: AGPL-3.0-only
//! The stored-account port of `PublishLinkingBundle` (ADR 0025 §2.6.1 step 10,
//! card PS-616): does this node hold an `IdentityDoc` for the account a bundle
//! derives to?
//!
//! A temporary account is a throwaway key, so a bundle whose derived account
//! already has a stored `IdentityDoc` is an attempt to bind a queue under a
//! real account, and is refused before any cap or signature. The lookup is a
//! port so the linking code stays free of the directory; the adapter reads
//! through [`DirectoryService`], the same door a client's `FetchRecord` uses.

use std::time::Instant;

use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};
use pigeon_proto::mailbox_v1::limits::ACCOUNT_ID_BYTES;

use crate::directory::{DirectoryService, Requester};

/// The lookup could not answer. Step 10 fails closed on it: the publish is
/// `DENIED`, never read as "no stored account". It carries no account id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the stored-account lookup failed")]
pub struct StoredAccountsError;

/// Which accounts this node already holds an `IdentityDoc` for.
pub trait StoredAccounts: Send + Sync {
    /// Whether an `IdentityDoc` of `account_id` is stored.
    ///
    /// # Errors
    /// [`StoredAccountsError`] when the store cannot answer.
    fn has_identity_doc(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<bool, StoredAccountsError>;
}

/// [`StoredAccounts`] over the directory of this node.
///
/// The lookup is a `FetchRecord` of kind `IdentityDoc`, so a stored account
/// costs one copy of its record (at most 64 KiB) and an absent one costs
/// nothing; a request reaches it only after the publish rate of step 6 and
/// the cheap checks before it.
pub struct DirectoryStoredAccounts {
    directory: DirectoryService,
}

impl DirectoryStoredAccounts {
    /// A lookup over `directory`.
    #[must_use]
    pub const fn new(directory: DirectoryService) -> Self {
        Self { directory }
    }
}

impl StoredAccounts for DirectoryStoredAccounts {
    fn has_identity_doc(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<bool, StoredAccountsError> {
        let requester = Requester {
            source: None,
            at: Instant::now(),
        };
        let request = DirectoryRequest::FetchRecord {
            kind: RecordKind::IdentityDoc,
            account_id: *account_id,
        };
        match self.directory.handle(&requester, request) {
            DirectoryResponse::FetchRecord { .. } => Ok(true),
            DirectoryResponse::Error {
                code: ErrorCode::NotFound,
                ..
            } => Ok(false),
            _ => {
                // The response is not logged: it could carry a record.
                tracing::error!("the stored-account lookup got no answer");
                Err(StoredAccountsError)
            }
        }
    }
}
