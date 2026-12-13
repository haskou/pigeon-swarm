// SPDX-License-Identifier: AGPL-3.0-only
//! The ids a client offers for one protocol, and the version floor it applies (ADR 0012 section
//! 10.2, row V10; rules AG3 and AG5).
//!
//! The choice of a version is made by `libp2p` inside the authenticated connection: the client
//! proposes its ids newest first, and the node answers with the first one it serves. The floor
//! decides which ids are proposed at all: an id below it is never offered, so a node that serves
//! only such ids makes the request fail, and the failure names the protocol and the floor
//! ([`FloorRefusal`]). A refusal of the new version by a node is therefore a refusal of the dial
//! and not a silent step back to an old version.
//!
//! A release serves one id per protocol, so the offer of the mailbox and of the directory
//! protocol holds exactly that id ([`mailbox_offer`], [`directory_offer`]). A second id exists
//! only in test code.

use std::{error::Error, fmt, sync::Arc};

use libp2p::StreamProtocol;
use pigeon_net::{
    directory::codec::protocol as directory_protocol, mailbox_v1::protocol as mailbox_protocol,
};
use pigeon_proto::{directory, mailbox_v1};
use pigeon_sdk::protocol_floor::WireProtocol;

/// Why a dial refuses at the version floor.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FloorRefusal {
    /// This client speaks no version of the protocol at or above the floor.
    NoVersionAtFloor {
        /// The name of the protocol.
        protocol: &'static str,
        /// The floor.
        floor: u32,
    },
    /// The node serves no version of the protocol at or above the floor: it refused every id that
    /// was offered.
    NodeBelowFloor {
        /// The name of the protocol.
        protocol: &'static str,
        /// The floor.
        floor: u32,
    },
}

impl fmt::Display for FloorRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoVersionAtFloor { protocol, floor } => write!(
                formatter,
                "this client speaks no version of the {protocol} protocol at or above the floor \
                 {floor}"
            ),
            Self::NodeBelowFloor { protocol, floor } => write!(
                formatter,
                "the node serves no version of the {protocol} protocol at or above the floor \
                 {floor}"
            ),
        }
    }
}

impl Error for FloorRefusal {}

/// The ids offered for one protocol: the versions this client speaks that are at or above the
/// floor, newest first.
///
/// The offer is one pointer, shared by its clones, so that the futures that carry a connection
/// stay small.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolOffer {
    held: Arc<Held>,
}

#[derive(Debug, PartialEq, Eq)]
struct Held {
    protocol: &'static str,
    floor: u32,
    ids: Vec<StreamProtocol>,
}

impl ProtocolOffer {
    /// The offer of the `speaks` versions of the protocol called `protocol`, each with its libp2p
    /// id, above `floor`.
    ///
    /// # Errors
    /// [`FloorRefusal::NoVersionAtFloor`] when no version of `speaks` reaches the floor.
    pub fn new(
        protocol: &'static str,
        speaks: impl IntoIterator<Item = (u32, StreamProtocol)>,
        floor: u32,
    ) -> Result<Self, FloorRefusal> {
        let mut kept: Vec<_> = speaks
            .into_iter()
            .filter(|(version, _)| *version >= floor)
            .collect();
        kept.sort_by_key(|(version, _)| std::cmp::Reverse(*version));
        if kept.is_empty() {
            return Err(FloorRefusal::NoVersionAtFloor { protocol, floor });
        }
        Ok(Self {
            held: Arc::new(Held {
                protocol,
                floor,
                ids: kept.into_iter().map(|(_, id)| id).collect(),
            }),
        })
    }

    /// The ids to propose, newest first.
    #[must_use]
    pub fn ids(&self) -> &[StreamProtocol] {
        &self.held.ids
    }

    /// The refusal for a node that served none of the offered ids.
    pub(crate) fn node_below_floor(&self) -> FloorRefusal {
        FloorRefusal::NodeBelowFloor {
            protocol: self.held.protocol,
            floor: self.held.floor,
        }
    }
}

/// The offer of the mailbox protocol: the one id of this release, if `floor` allows it.
///
/// # Errors
/// [`FloorRefusal::NoVersionAtFloor`] when `floor` is above the version this release speaks.
pub fn mailbox_offer(floor: u32) -> Result<ProtocolOffer, FloorRefusal> {
    ProtocolOffer::new(
        WireProtocol::Mailbox.key(),
        [(mailbox_v1::PROTOCOL_VERSION, mailbox_protocol())],
        floor,
    )
}

/// The offer of the directory protocol: the one id of this release, if `floor` allows it.
///
/// # Errors
/// [`FloorRefusal::NoVersionAtFloor`] when `floor` is above the version this release speaks.
pub fn directory_offer(floor: u32) -> Result<ProtocolOffer, FloorRefusal> {
    ProtocolOffer::new(
        WireProtocol::Directory.key(),
        [(directory::PROTOCOL_VERSION, directory_protocol())],
        floor,
    )
}

#[cfg(test)]
mod tests;
