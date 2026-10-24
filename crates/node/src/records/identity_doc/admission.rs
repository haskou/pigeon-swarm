// SPDX-License-Identifier: AGPL-3.0-only
//! Who may bring a new identity into a network through this node (spec §4.5,
//! ADR 0014 sections 2.4 and 2.7, card PS-371).
//!
//! A first `IdentityDoc` of an unknown account, submitted by a client, needs the
//! owner's "allow new identities", a free place under `max_identities`, and a
//! document that lists a network this node serves. **That gates only identities
//! that enter through this node**: a record that arrives by replication or by a
//! bridge goes through [`IdentityDocStore::publish`](super::IdentityDocStore::publish),
//! which applies none of this (ADR 0014 O6).
//!
//! The policy is a value, built from the validated node configuration. It
//! decides nothing about the store: the store asks it (`judge_document`) and
//! counts under its own write lock.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use pigeon_proto::identity_records::NetworkId;

/// Why the node does not take a first `IdentityDoc` that a client submitted.
/// None of them is an error of the node: the client is told, nothing is stored
/// and nothing is removed to make room (spec §4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionRefusal {
    /// `REGISTRATION_CLOSED`: the owner does not allow new identities.
    RegistrationClosed,
    /// The document lists none of the networks this node serves. The wire code
    /// is not fixed by ADR 0014 (the directory protocol card, PS-353, decides).
    NetworkNotListed,
    /// `QUOTA_EXCEEDED`: the node already holds `max_identities` identities
    /// that entered through it.
    QuotaExceeded,
}

/// The networks this node serves: at least one, so that a node which allows new
/// identities always has a network to admit them to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServedNetworks(BTreeSet<NetworkId>);

/// The served networks of an open node cannot be empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a node that allows new identities must serve at least one network")]
pub struct NoServedNetwork;

impl ServedNetworks {
    /// The set of `networks`, duplicates folded.
    ///
    /// # Errors
    /// [`NoServedNetwork`] for an empty list.
    pub fn new(networks: impl IntoIterator<Item = NetworkId>) -> Result<Self, NoServedNetwork> {
        let networks: BTreeSet<NetworkId> = networks.into_iter().collect();
        if networks.is_empty() {
            return Err(NoServedNetwork);
        }
        Ok(Self(networks))
    }

    /// Whether `listed` (the networks of a document) holds a served network.
    #[must_use]
    pub fn is_listed_in(&self, listed: &[NetworkId]) -> bool {
        listed.iter().any(|network| self.0.contains(network))
    }
}

/// Whether this node takes first documents that clients submit.
///
/// The default is [`IdentityAdmission::Closed`]: a node whose owner did not opt
/// in takes nobody (spec §4.5, ADR 0014 section 2.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum IdentityAdmission {
    /// No new identities (`allow_new_identities` is off).
    #[default]
    Closed,
    /// New identities are taken until the node holds `max_identities` that
    /// entered through it, if they list a served network.
    Open {
        /// Most identities that enter through this node (`max_identities`).
        max_identities: NonZeroU64,
        /// The networks this node serves.
        served_networks: ServedNetworks,
    },
}

impl IdentityAdmission {
    /// The cheap checks on a first document, before any signature work: the
    /// switch, then the networks the document lists. Returns the quota when the
    /// document may go on; the count is then checked against it by the caller,
    /// which reads it (before the lock) and again inside its write transaction.
    ///
    /// # Errors
    /// [`AdmissionRefusal::RegistrationClosed`] or
    /// [`AdmissionRefusal::NetworkNotListed`].
    pub(super) fn judge_document(
        &self,
        listed: &[NetworkId],
    ) -> Result<NonZeroU64, AdmissionRefusal> {
        match self {
            Self::Closed => Err(AdmissionRefusal::RegistrationClosed),
            Self::Open {
                served_networks, ..
            } if !served_networks.is_listed_in(listed) => Err(AdmissionRefusal::NetworkNotListed),
            Self::Open { max_identities, .. } => Ok(*max_identities),
        }
    }

    /// The quota of an open node; `None` when closed.
    pub(super) const fn max_identities(&self) -> Option<NonZeroU64> {
        match self {
            Self::Closed => None,
            Self::Open { max_identities, .. } => Some(*max_identities),
        }
    }
}

/// Whether `admitted` identities fill a quota of `max_identities`.
pub(super) const fn is_full(admitted: u64, max_identities: NonZeroU64) -> bool {
    admitted >= max_identities.get()
}
