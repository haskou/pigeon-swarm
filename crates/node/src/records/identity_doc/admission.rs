// SPDX-License-Identifier: AGPL-3.0-only
//! Who may bring a new identity into a network through this node (spec §4.5,
//! ADR 0014 sections 2.4 and 2.7).
//!
//! A first `IdentityDoc` of an unknown account, submitted by a client, needs the
//! owner's "allow new identities", a free place under `max_identities`, and a
//! document that lists the network of the set of stores it is sent to (ADR 0038
//! section 2.2). An account that already holds a place, by a username record or
//! because the owner added it, is not new: it needs the listed network only.
//! A username record under a new key asks the same question (ADR 0030 section 2.3).
//! **That gates only identities that enter through this node**: a record that
//! arrives by replication or by a bridge goes through
//! [`IdentityDocStore::publish`](super::IdentityDocStore::publish), which applies
//! none of this (ADR 0014 O6).
//!
//! The policy is a value, built from the validated node configuration. The store
//! asks it (`judge_document`) and counts under its own write lock.

use std::num::NonZeroU64;

use pigeon_proto::identity_records::NetworkId;

/// Why the node does not take a first `IdentityDoc` that a client submitted.
/// None of them is an error of the node: the client is told, nothing is stored
/// and nothing is removed to make room (spec §4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionRefusal {
    /// `REGISTRATION_CLOSED`: the owner does not allow new identities, and the
    /// account holds no place.
    RegistrationClosed,
    /// `NETWORK_NOT_LISTED`: the document does not list the network it is sent
    /// to (ADR 0014 section 2.4).
    NetworkNotListed,
    /// `QUOTA_EXCEEDED`: the node already holds `max_identities` identities
    /// that entered through it.
    QuotaExceeded,
}

/// Whether a set of stores takes first documents that clients submit.
///
/// The default is [`IdentityAdmission::Closed`]: a node whose owner did not opt
/// in takes nobody (spec §4.5, ADR 0014 section 2.7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IdentityAdmission {
    /// No new identities (`allow_new_identities` is off). An account that holds
    /// a place can still store a first document or a username record under a new
    /// key.
    #[default]
    Closed,
    /// New identities are taken until the set holds `max_identities` that
    /// entered through it.
    Open {
        /// Most identities that enter through this node (`max_identities`).
        max_identities: NonZeroU64,
    },
}

/// The admission of one set of stores: its network and who may enter it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkAdmission {
    network: NetworkId,
    identities: IdentityAdmission,
}

impl NetworkAdmission {
    /// The admission of the set of `network`.
    #[must_use]
    pub const fn new(network: NetworkId, identities: IdentityAdmission) -> Self {
        Self {
            network,
            identities,
        }
    }

    /// The admission of the public set.
    #[must_use]
    pub fn public(identities: IdentityAdmission) -> Self {
        Self::new(NetworkId::public(), identities)
    }

    /// The network of the set.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// The cheap checks on a first document or on a username record under a new
    /// key, before any signature work: the switch, which an account that
    /// `holds_a_place` passes, then the `listed` networks. Returns the quota that
    /// the caller checks its count against, or `None` when the record takes no
    /// new place.
    ///
    /// # Errors
    /// [`AdmissionRefusal::RegistrationClosed`] or
    /// [`AdmissionRefusal::NetworkNotListed`].
    pub(in crate::records) fn judge_document(
        &self,
        holds_a_place: bool,
        listed: &[NetworkId],
    ) -> Result<Option<NonZeroU64>, AdmissionRefusal> {
        let quota = match self.identities {
            _ if holds_a_place => None,
            IdentityAdmission::Open { max_identities } => Some(max_identities),
            IdentityAdmission::Closed => return Err(AdmissionRefusal::RegistrationClosed),
        };
        if listed.contains(&self.network) {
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
