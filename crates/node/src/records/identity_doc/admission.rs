// SPDX-License-Identifier: AGPL-3.0-only
//! Who may bring a new identity into a network through this node (spec §4.5,
//! ADR 0014 sections 2.4 and 2.7).
//!
//! A first `IdentityDoc` of an unknown account, submitted by a client, needs the
//! owner's "allow new identities", a free place under `max_identities`, and a
//! document that lists a network this node serves. An account that already holds
//! a place, by a username record, is not new: it needs the served network only.
//! A username record under a new key asks the same question (ADR 0030 section 2.3).
//! **That gates only identities that enter through this node**: a record that
//! arrives by replication or by a bridge goes through
//! [`IdentityDocStore::publish`](super::IdentityDocStore::publish), which applies
//! none of this (ADR 0014 O6).
//!
//! The policy is a value, built from the validated node configuration. The store
//! asks it (`judge_document`) and counts under its own write lock.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use pigeon_proto::identity_records::NetworkId;

/// Why the node does not take a first `IdentityDoc` that a client submitted.
/// None of them is an error of the node: the client is told, nothing is stored
/// and nothing is removed to make room (spec §4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionRefusal {
    /// `REGISTRATION_CLOSED`: the owner does not allow new identities, and the
    /// account holds no place or the node serves no network.
    RegistrationClosed,
    /// `NETWORK_NOT_LISTED`: the document lists none of the networks this node
    /// serves (ADR 0014 section 2.4).
    NetworkNotListed,
    /// `QUOTA_EXCEEDED`: the node already holds `max_identities` identities
    /// that entered through it.
    QuotaExceeded,
}

/// The networks this node serves: at least one, so that "no network" is never
/// read as "every network".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServedNetworks(BTreeSet<NetworkId>);

/// The set of served networks cannot be empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the list of served networks is empty")]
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
    /// No new identities (`allow_new_identities` is off) and no served network:
    /// closed for everybody, an account that holds a place included.
    #[default]
    Closed,
    /// No new identities; an account that holds a place can still store a first
    /// document or a username record under a new key, in these networks.
    ClosedServing {
        /// The networks this node serves.
        served_networks: ServedNetworks,
    },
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
    /// The cheap checks on a first document or on a username record under a new
    /// key, before any signature work: the switch, which an account that
    /// `holds_a_place` passes on a node with served networks, then the `listed`
    /// networks. Returns the quota that the caller checks its count against, or
    /// `None` when the record takes no new place.
    ///
    /// # Errors
    /// [`AdmissionRefusal::RegistrationClosed`] or
    /// [`AdmissionRefusal::NetworkNotListed`].
    pub(in crate::records) fn judge_document(
        &self,
        holds_a_place: bool,
        listed: &[NetworkId],
    ) -> Result<Option<NonZeroU64>, AdmissionRefusal> {
        let (served_networks, quota) = match self {
            Self::Open {
                served_networks,
                max_identities,
            } => (served_networks, (!holds_a_place).then_some(*max_identities)),
            Self::ClosedServing { served_networks } if holds_a_place => (served_networks, None),
            Self::ClosedServing { .. } | Self::Closed => {
                return Err(AdmissionRefusal::RegistrationClosed);
            }
        };
        if served_networks.is_listed_in(listed) {
            Ok(quota)
        } else {
            Err(AdmissionRefusal::NetworkNotListed)
        }
    }
}

/// Whether `admitted` identities fill a quota of `max_identities`.
pub(in crate::records) const fn is_full(admitted: u64, max_identities: NonZeroU64) -> bool {
    admitted >= max_identities.get()
}
