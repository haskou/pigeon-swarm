// SPDX-License-Identifier: AGPL-3.0-only
//! What the registry is told about a client `Register` besides the record: the owner's
//! admission policy and where and when the request came from (ADR 0021 section 2.3.1).
//! The order in which the registry applies them is written once, at `admit_new` in
//! `crate::registry`.

use std::num::NonZeroU64;

use pigeon_crypto::admission_token::AdmissionTokenHash;

use super::prefix_share::PrefixDivisor;
use crate::connection_gate::SourceKeys;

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
    /// A new mailbox needs a single-use admission token the owner issued, until
    /// the node holds `max_mailboxes`.
    Token {
        /// Most mailboxes the node keeps (`--max-mailboxes`). It is greater
        /// than zero by construction.
        max_mailboxes: NonZeroU64,
    },
    /// New mailboxes are accepted until the node holds `max_mailboxes`, and one
    /// source key takes at most its share of them
    /// ([`super::prefix_share`]).
    Open {
        /// Most mailboxes the node keeps (`--max-mailboxes`). It is greater
        /// than zero by construction.
        max_mailboxes: NonZeroU64,
        /// What the slots are divided by to give one source key its share
        /// (`--mailbox-prefix-divisor`).
        prefix_divisor: PrefixDivisor,
    },
}

impl AdmissionPolicy {
    /// An open policy of `max_mailboxes` with the default share divisor.
    #[must_use]
    pub const fn open(max_mailboxes: NonZeroU64) -> Self {
        Self::Open {
            max_mailboxes,
            prefix_divisor: PrefixDivisor::DEFAULT,
        }
    }

    /// The most mailboxes the node keeps, `None` when it admits none.
    #[must_use]
    pub const fn max_mailboxes(&self) -> Option<NonZeroU64> {
        match self {
            Self::Closed => None,
            Self::Token { max_mailboxes } | Self::Open { max_mailboxes, .. } => {
                Some(*max_mailboxes)
            }
        }
    }
}

/// What the registry needs to know about a client `Register` to decide whether
/// an id it does not hold may come in: the owner's policy, the hash of the
/// token the request carried, where the request came from and the node's time.
///
/// It is built for a client-submitted record only. The hash is `Copy` and not a
/// secret; the token it came from is wiped before the registry sees this.
#[derive(Debug, Clone, Copy)]
pub struct Admission {
    /// The owner's policy.
    pub policy: AdmissionPolicy,
    /// The hash of the admission token the request carried, if any.
    pub token: Option<AdmissionTokenHash>,
    /// The source keys of the request, the ones of the `Register` rate limiter: the
    /// slot share counts a native IPv6 source at its base prefix, `/48` and `/32`;
    /// `None` is the one shared key of requests with no IP source.
    pub source: Option<SourceKeys>,
    /// The node's time in milliseconds since the Unix epoch, the clock of the
    /// token expiry.
    pub now_ms: u64,
}

#[cfg(test)]
impl Admission {
    /// A request under `policy` that carries no token, from no source, at time
    /// zero.
    pub(crate) const fn under(policy: AdmissionPolicy) -> Self {
        Self {
            policy,
            token: None,
            source: None,
            now_ms: 0,
        }
    }
}
