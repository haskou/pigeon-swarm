// SPDX-License-Identifier: AGPL-3.0-only
//! What a `Register` asks of the node and what the node may answer (spec §4.5,
//! ADR 0021 section 2.3).
//!
//! A mailbox is registered with a record signed by its own mailbox key `MK`.
//! The record is self-certifying: the mailbox id is the hash of the key inside
//! it and the signature proves the sender holds `MK`, so no node-bound challenge
//! is needed and any node can check a record it is handed. Two things decide
//! whether a record is accepted, and they are kept apart:
//!
//! - **The record rules** (key forms, the mailbox id, the signature, the
//!   version floor), checked by `pigeon-crypto`: the signature first, before the
//!   registry takes its lock, then the floor inside the registry's atomic step
//!   that stores the record ([`MailboxRegistry::register`]).
//! - **Admission** ([`AdmissionPolicy`]): the node owner's choice to allow new
//!   mailboxes through this node at all, and how many it keeps. It applies only
//!   to an id the node does not hold; a new version of a held registration is
//!   never an admission question. Over the limit the node says so and removes
//!   nothing.

use std::{fmt, num::NonZeroU64, sync::Arc};

use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_proto::mailbox_v1::{ErrorCode, RegistrationRecord};

use crate::registry::{MailboxRegistry, RegisterOutcome, RegisterRefusal};

pub mod rate;

/// Whether this node accepts mailboxes it has not seen before (spec §4.5:
/// "allow or not new identities through this node").
///
/// The default is [`AdmissionPolicy::Closed`]: a node whose owner did not opt
/// in registers nobody. A new version of a registration the node already holds
/// is still accepted while closed, because it is not a new mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AdmissionPolicy {
    /// No new mailboxes.
    #[default]
    Closed,
    /// New mailboxes are accepted until the node holds `max_mailboxes`.
    Open {
        /// Most mailboxes the node keeps (`--max-mailboxes`). It is greater
        /// than zero by construction.
        max_mailboxes: NonZeroU64,
    },
}

/// The outcome of a `Register`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterDecision {
    /// The record is stored: a new mailbox, or a higher version of a held one.
    Registered,
    /// The node already held exactly this record; nothing changed.
    AlreadyRegistered,
    /// The node holds as many mailboxes as allowed, or the mailbox has used the
    /// commits its bucket allows for now (ADR 0021 section 2.3); nothing was
    /// registered and nothing was removed. Both mean retry later.
    QuotaExceeded,
    /// The node owner does not allow new mailboxes.
    Closed,
    /// A key in the record is not in canonical form (a well-formed message
    /// that breaks a rule).
    Invalid,
    /// The record is refused: its signature does not verify, its version is not
    /// above the floor of the mailbox (a tombstone included), or it has the held
    /// version with other bytes. One answer for every reason, so it tells a
    /// prober nothing about which mailboxes exist.
    Denied,
    /// The registry failed; the cause is in the node log.
    Internal,
}

impl RegisterDecision {
    /// The error code of the response, or `None` when the registration holds
    /// (new or repeated, which look the same to the requester).
    #[must_use]
    pub const fn error_code(self) -> Option<ErrorCode> {
        match self {
            Self::Registered | Self::AlreadyRegistered => None,
            Self::QuotaExceeded => Some(ErrorCode::QuotaExceeded),
            Self::Closed => Some(ErrorCode::RegistrationClosed),
            Self::Invalid => Some(ErrorCode::Invalid),
            Self::Denied => Some(ErrorCode::Denied),
            Self::Internal => Some(ErrorCode::Internal),
        }
    }
}

/// Maps the registry's verdict on a record to what the requester is told.
fn decision_for(outcome: RegisterOutcome) -> RegisterDecision {
    match outcome {
        RegisterOutcome::Registered | RegisterOutcome::Updated => RegisterDecision::Registered,
        RegisterOutcome::AlreadyRegistered => RegisterDecision::AlreadyRegistered,
        RegisterOutcome::Refused(RegisterRefusal::Closed) => RegisterDecision::Closed,
        // The per-mailbox commit bound and the mailbox quota both answer
        // `QUOTA_EXCEEDED`: the owner's reaction is the same, retry later and
        // never rotate to a new key (ADR 0021 section 2.3).
        RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded | RegisterRefusal::CommitRate) => {
            RegisterDecision::QuotaExceeded
        }
        RegisterOutcome::Refused(RegisterRefusal::Record(_)) => RegisterDecision::Denied,
    }
}

/// The node's answer to a `Register` of `/pigeon/mailbox/1`.
///
/// It takes the record as the wire layer decoded it (size cap, canonical
/// protobuf form and key type bytes already checked by `pigeon-proto`), makes
/// the keys canonical-checked `pigeon-crypto` values and hands the record to
/// the registry, which applies the rules of ADR 0021 section 2.3 in one atomic
/// step. A registration is never replicated by this service.
#[derive(Clone)]
pub struct RegistrationService {
    registry: Arc<dyn MailboxRegistry>,
    admission: AdmissionPolicy,
}

impl fmt::Debug for RegistrationService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationService")
            .field("admission", &self.admission)
            .finish_non_exhaustive()
    }
}

impl RegistrationService {
    /// Builds the service over `registry` with the owner's `admission` policy.
    #[must_use]
    pub fn new(registry: Arc<dyn MailboxRegistry>, admission: AdmissionPolicy) -> Self {
        Self {
            registry,
            admission,
        }
    }

    /// Answers one `Register`.
    ///
    /// The record was sent by a client, so it is untrusted: nothing it claims
    /// is used before `pigeon-crypto` has checked it (ADR 0021 section 2.3:
    /// keys canonical, the id derived from the key, the signature, the version
    /// above the floor, then admission).
    ///
    /// It runs on a blocking thread of the node (`crate::node`), never on the
    /// swarm loop.
    #[must_use]
    pub fn register(&self, record: &RegistrationRecord) -> RegisterDecision {
        let Ok(registration) = MailboxRegistration::from_parts(
            &record.mailbox_public_key,
            record.version,
            &record.write_public_key,
            &record.signature,
        ) else {
            return RegisterDecision::Invalid;
        };
        match self.registry.register(&registration, self.admission) {
            Ok(outcome) => decision_for(outcome),
            Err(err) => {
                tracing::error!(%err, "mailbox registration failed");
                RegisterDecision::Internal
            }
        }
    }
}

#[cfg(test)]
mod tests;
