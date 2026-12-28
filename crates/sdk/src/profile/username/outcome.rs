// SPDX-License-Identifier: AGPL-3.0-only
//! The typed results of publishing a username (spec 3.6.4, "Typed outcomes"): what
//! the node answered under each key, and why a publication or a rename stopped.

use std::fmt;

use pigeon_core::error::CoreError;
use pigeon_core::handle_publication::{IndexKeys, PublicationRefusal};
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::handle::name::HandleName;
use pigeon_proto::directory::HandlePublishOutcome;
use pigeon_store::error::StoreError;

use crate::error::{SdkError, TransportError};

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
    results
        .iter()
        .filter(|result| result.is_held())
        .fold(IndexKeys::NONE, |keys, result| {
            keys.with(IndexKeys::only(result.kind))
        })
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
    /// Every step this call sent is done: the node holds the record under each
    /// key, or it serves no entry under a key that a withdrawal was sent to.
    Published {
        /// One answer per key where the node holds the record, in the order
        /// sent. A key with nothing left to withdraw has none.
        results: Vec<KeyOutcome>,
    },
}

impl UsernameOutcome {
    /// The outcome of a call that signed no new step after the kept one, which
    /// came to `results` (`None`: no step was kept).
    pub(super) fn of_resumed(results: Option<Vec<KeyOutcome>>) -> Self {
        results.map_or(Self::Unchanged, |results| Self::Published { results })
    }
}

/// Why a username was not published. Neither its `Display` nor its `Debug` text
/// holds a username, because both end in logs.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum UsernameError {
    /// The name is reserved, or the last rename is too recent
    /// ([`PublicationRefusal::RenameTooSoon`]); nothing was signed.
    #[error(transparent)]
    Refused(#[from] PublicationRefusal),
    /// The node did not hold a record of a step under every key it was sent
    /// under. The refused keys are listed with the node's answer; nothing else
    /// was sent.
    #[error("the node did not take the record under every key")]
    NodeRefused {
        /// The username of the refused step: in a rename the old name, or the
        /// new one when its key has no room. It is for the program: `Debug`
        /// leaves it out.
        name: HandleName,
        /// The keys under which the node took the record, by the answers of this
        /// call only: a key that an earlier call stored is not among them. What a
        /// node may hold is in
        /// [`Profile::own_username`](crate::profile::Profile::own_username) and in
        /// [`Handle::username_status`](crate::Handle::username_status).
        held: IndexKeys,
        /// The answer for each key it does not.
        refused: Vec<KeyOutcome>,
    },
    /// An earlier name was withdrawn, by this rename or before it, and the entry
    /// of the new name was refused under a key. `held` names the keys under which
    /// a node may hold the new name: with none, the person can choose any name at
    /// once; with one, the 24 hours of the rename limit have started. The sdk
    /// never publishes the earlier name again by itself.
    #[error("the rename stopped: the new username is not held under every key")]
    RenameIncomplete {
        /// The keys under which a node may hold the new name.
        held: IndexKeys,
        /// The answer for each refused key.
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
    /// The request did not complete, or the read of the key after a refusal did
    /// not; the signed step stays kept and the next call sends it
    /// again, as signed.
    #[error("the request to the node did not complete")]
    Transport(#[from] TransportError),
    /// This device was removed from the account
    /// ([`SdkError::OwnDeviceRemoved`]), or the list that says so does not
    /// read: nothing more was signed or sent. A step that was kept stays as
    /// signed. A [`Handle`](crate::Handle) gives the inner error as
    /// [`HandleError::Sdk`](crate::HandleError::Sdk).
    #[error("this device may not sign or send for the account")]
    NotPermitted(#[source] SdkError),
    /// The network has used every version.
    #[error("the account has no version left in this network")]
    VersionExhausted,
}

/// Every variant is listed, so a new one decides here what a log may show.
impl fmt::Debug for UsernameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => formatter.debug_tuple("Refused").field(refusal).finish(),
            Self::NodeRefused {
                name: _,
                held,
                refused,
            } => formatter
                .debug_struct("NodeRefused")
                .field("held", held)
                .field("refused", refused)
                .finish_non_exhaustive(),
            Self::RenameIncomplete { held, refused } => formatter
                .debug_struct("RenameIncomplete")
                .field("held", held)
                .field("refused", refused)
                .finish(),
            Self::Store(error) => formatter.debug_tuple("Store").field(error).finish(),
            Self::Core(error) => formatter.debug_tuple("Core").field(error).finish(),
            Self::Clock(error) => formatter.debug_tuple("Clock").field(error).finish(),
            Self::Transport(error) => formatter.debug_tuple("Transport").field(error).finish(),
            Self::NotPermitted(error) => {
                formatter.debug_tuple("NotPermitted").field(error).finish()
            }
            Self::VersionExhausted => formatter.write_str("VersionExhausted"),
        }
    }
}
