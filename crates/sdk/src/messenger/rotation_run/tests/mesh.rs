// SPDX-License-Identifier: AGPL-3.0-only
//! The event log of the rotation tests: the shared in-memory network
//! (`crate::test_support::mesh`) logs what the nodes saw, and the queue double adds
//! `Queued`, so the ordering tests read one sequence.

use crate::test_support::mesh::MeshEvent;
pub(super) use crate::test_support::mesh::{Ask, Mesh as SharedMesh};

/// The network of a rotation test.
pub(super) type Mesh = SharedMesh<Event>;

/// One thing that happened, in order: what the ordering tests read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Event {
    /// A node accepted a registration at this version.
    Registered(u64),
    /// A directory request.
    Asked(Ask),
    /// An intro blob was sent to this account and device.
    IntroSent([u8; 32], u8),
    /// The queue took a batch of grant-only messages.
    Queued,
}

impl From<MeshEvent> for Event {
    fn from(event: MeshEvent) -> Self {
        match event {
            MeshEvent::Registered(version) => Self::Registered(version),
            MeshEvent::Asked(ask) => Self::Asked(ask),
            MeshEvent::IntroSent(account, device_id) => Self::IntroSent(account, device_id),
        }
    }
}
