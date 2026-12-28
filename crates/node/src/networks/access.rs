// SPDX-License-Identifier: AGPL-3.0-only
//! What an account proof opens (ADR 0039 section 2.2): the set of the network of the
//! connection, for one request at a time. The proof says who asks. Whether he is a
//! member is asked again for every request, first of the memory, which refuses, and
//! then of the file, which admits.

use std::sync::Arc;

use pigeon_crypto::network_access_proof::ProvenDevice;

use super::floor::Floor;
use crate::records::members::Members;

/// Who answers a request, and which answers wait.
pub(crate) struct Route<S> {
    /// The service of the set.
    pub(crate) service: S,
    /// The floor of its answers.
    pub(crate) floor: Floor,
}

/// A device that the memory passed. The file still has to admit it.
#[derive(Clone)]
pub(crate) struct Candidate {
    members: Arc<Members>,
    device: ProvenDevice,
}

impl Candidate {
    pub(super) fn new(members: &Arc<Members>, device: &ProvenDevice) -> Self {
        Self {
            members: Arc::clone(members),
            device: *device,
        }
    }

    /// Ends when the device is no longer one of a member, as far as the memory knows.
    pub(crate) async fn gone(&self) {
        self.members.gone(&self.device).await;
    }
}

/// Who answers a request, once a candidate was looked up in the file.
pub(crate) struct Routed<S> {
    /// Who answers when nothing is granted.
    refused: Route<S>,
    /// The candidate, and the service of his network.
    member: Option<(Candidate, S)>,
}

/// Who answers, and who waits.
pub(crate) enum Settled<S> {
    /// This service. Its answers wait for the floor; those to a member do not.
    Answers(S, Option<Floor>),
    /// Nobody: the file could not be read, and the candidate is told so at the floor.
    Unread(Floor),
}

impl<S> From<Route<S>> for Routed<S> {
    fn from(refused: Route<S>) -> Self {
        Self {
            refused,
            member: None,
        }
    }
}

impl<S> Routed<S> {
    pub(super) fn of(refused: Route<S>, member: Option<(Candidate, S)>) -> Self {
        Self { refused, member }
    }

    /// The service that answers when nothing is granted.
    pub(crate) const fn refusing(&self) -> &S {
        &self.refused.service
    }

    /// The floor of a request that was not granted.
    pub(crate) const fn floor(&self) -> Floor {
        self.refused.floor
    }

    /// The candidate, when the memory passed one.
    pub(crate) fn candidate(&self) -> Option<Candidate> {
        self.member.as_ref().map(|(candidate, _)| candidate.clone())
    }

    /// Asks the file, when there is a candidate; without one no file is read. It
    /// blocks.
    pub(crate) fn settle(self) -> Settled<S> {
        let Route { service, floor } = self.refused;
        let Some((candidate, member)) = self.member else {
            return Settled::Answers(service, Some(floor));
        };
        match candidate.members.file_admits(&candidate.device) {
            Ok(true) => Settled::Answers(member, None),
            Ok(false) => Settled::Answers(service, Some(floor)),
            Err(_) => Settled::Unread(floor),
        }
    }
}
