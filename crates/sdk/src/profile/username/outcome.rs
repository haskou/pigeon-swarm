// SPDX-License-Identifier: AGPL-3.0-only
//! The typed results of publishing a username (spec 3.6.4, "Typed outcomes"): what
//! the node answered under each key, and why a publication or a rename stopped.

use pigeon_core::error::CoreError;
use pigeon_core::handle_publication::{IndexKeys, PublicationRefusal};
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::directory::HandlePublishOutcome;
use pigeon_store::error::StoreError;

use crate::error::TransportError;

/// What the node answered for one key of a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyOutcome {
    /// The index the record was sent under.
    pub kind: IndexKind,
    /// The node's answer.
    pub outcome: HandlePublishOutcome,
}

impl KeyOutcome {
    /// Whether the node holds the record under this key.
    #[must_use]
    pub const fn is_held(&self) -> bool {
        self.outcome.is_held()
    }
}

/// The keys of `results` under which the node holds the record.
pub(super) fn held_keys(results: &[KeyOutcome]) -> IndexKeys {
    let mut keys = IndexKeys::NONE;
    for result in results.iter().filter(|result| result.is_held()) {
        match result.kind {
            IndexKind::FullHandle => keys.full_handle = true,
            IndexKind::Name => keys.name = true,
        }
    }
    keys
}

/// The answers of `results` that are no hold.
pub(super) fn refused_of(results: &[KeyOutcome]) -> Vec<KeyOutcome> {
    results
        .iter()
        .copied()
        .filter(|result| !result.is_held())
        .collect()
}

/// What [`Profile::publish_username`](crate::profile::Profile::publish_username) did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UsernameOutcome {
    /// The network already held what the user wants; nothing was signed.
    Unchanged,
    /// Every record this call sent is held by the node, `Stored` or
    /// `AlreadyHeld` under each key.
    Published {
        /// One answer per key sent, in the order sent.
        results: Vec<KeyOutcome>,
    },
}

/// Why a username was not published.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UsernameError {
    /// The name is reserved, or the last rename is too recent
    /// ([`PublicationRefusal::RenameTooSoon`]); nothing was signed.
    #[error(transparent)]
    Refused(#[from] PublicationRefusal),
    /// The node did not hold a record under every key it was sent under. The
    /// refused keys are listed with the node's answer; nothing else was sent.
    #[error("the node did not take the record under every key")]
    NodeRefused {
        /// The keys under which the node holds the record.
        held: IndexKeys,
        /// The answer for each key it does not.
        refused: Vec<KeyOutcome>,
    },
    /// A rename stopped after the old name was withdrawn: the new entry was
    /// refused under a key. The account has no published name, or only the
    /// full-handle one, in this network; the user picks another name or takes the
    /// old one back, each a new publication. The sdk never does it alone.
    #[error("the rename stopped: the new username is not held under every key")]
    RenameIncomplete {
        /// The keys under which the node holds the new entry.
        held: IndexKeys,
        /// The answer for each other key.
        refused: Vec<KeyOutcome>,
    },
    /// The store failed or holds a damaged record.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A record could not be signed.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// The clock stands before 1970.
    #[error(transparent)]
    Clock(CryptoError),
    /// The request did not complete; the signed step stays kept and the next
    /// call sends it again, as signed.
    #[error("the request to the node did not complete")]
    Transport(#[from] TransportError),
    /// The network has used every version.
    #[error("the account has no version left in this network")]
    VersionExhausted,
}
