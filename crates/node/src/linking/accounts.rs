// SPDX-License-Identifier: AGPL-3.0-only
//! The stored-account port of `PublishLinkingBundle` (ADR 0025 §2.6.1 step 10,
//! card PS-616): does this node hold an `IdentityDoc` for the account a bundle
//! derives to?
//!
//! A temporary account is a throwaway key, so a bundle whose derived account
//! already has a stored `IdentityDoc` is an attempt to bind a queue under a
//! real account, and is refused before any cap or signature. The lookup is a
//! port so the linking code stays free of the directory; the adapter asks
//! [`DirectoryService`] whether the document exists and never reads it.

use pigeon_proto::mailbox_v1::limits::ACCOUNT_ID_BYTES;

use crate::directory::DirectoryService;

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
/// The lookup is the existence-only query of the `IdentityDoc` store
/// (`SELECT EXISTS`, PS-632): it copies, decodes and verifies no record, so a
/// stored account costs no more than an absent one, whatever the size of its
/// document.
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
        // The store's own answer, not a `FetchRecord`: no record is copied.
        self.directory.has_identity_doc(account_id).map_err(|_| {
            // The error is not logged with the account: it names no secret, and
            // the lookup fails closed (the publish is DENIED).
            tracing::error!("the stored-account lookup failed");
            StoredAccountsError
        })
    }
}
