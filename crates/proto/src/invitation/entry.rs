// SPDX-License-Identifier: AGPL-3.0-only
//! One address entry of an invitation: a canonical binary multiaddr of exactly
//! one of four shapes, ending in the `/p2p/<id>` of the node it pins.
//!
//! The shapes are `/ip4|ip6/<a>/tcp/<port>/p2p/<id>` and
//! `/ip4|ip6/<a>/udp/<port>/quic-v1/p2p/<id>`, with the Ed25519 identity form
//! of the id. They are read as fixed byte layouts, so the canonical form (the
//! bytes a multiaddr library would write back) is the only form that passes:
//! a varint with a redundant continuation byte matches no layout. No DNS name,
//! `/dnsaddr`, `/p2p-circuit`, WebSocket or WebRTC component is in the grammar.

use super::{
    InvitationError,
    limits::P2P_PROTOCOL,
    peer_id::{PEER_ID_BYTES, ed25519_key_of_peer_id},
};
use crate::address_class::refused_class;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The code of `/ip4`.
const IP4_CODE: u8 = 0x04;
/// The code of `/ip6`.
const IP6_CODE: u8 = 0x29;
/// The code of `/tcp` (6).
const TCP_CODE: u8 = 0x06;
/// The code of `/udp` (273) as a minimal varint.
const UDP_CODE: [u8; 2] = [0x91, 0x02];
/// The code of `/quic-v1` (461) as a minimal varint.
const QUIC_V1_CODE: [u8; 2] = [0xcd, 0x03];

/// An address entry in canonical binary form, `/p2p/<id>` included. It is made
/// only by the invitation reader or by [`InvitationEntry::from_bytes`], which
/// runs the same checks, so every value has the shape and the address class
/// that the reader checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvitationEntry {
    bytes: Vec<u8>,
    /// The `PeerId` the entry ends in, read once with the entry.
    peer_id: [u8; PEER_ID_BYTES],
}

impl AsRef<[u8]> for InvitationEntry {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl InvitationEntry {
    /// Reads `bytes` as one entry.
    ///
    /// # Errors
    /// [`InvitationError::Malformed`] when it is not one of the four shapes, is
    /// not canonical, has port 0 or an address of the refused class.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvitationError> {
        Self::read(bytes).ok_or(InvitationError::Malformed)
    }

    /// The `PeerId` of the node the entry pins: the bytes after the `/p2p`
    /// code, the one value that the store keys a token by and the node dials
    /// against.
    #[must_use]
    pub const fn peer_id_bytes(&self) -> &[u8; PEER_ID_BYTES] {
        &self.peer_id
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let (address, after_address) = read_address(bytes)?;
        let (port, peer) = read_transport(after_address)?;
        let peer_id = peer.strip_prefix(&P2P_PROTOCOL)?;
        ed25519_key_of_peer_id(peer_id)?;
        if refused_class(address, port).is_some() {
            return None;
        }
        Some(Self {
            bytes: bytes.to_vec(),
            peer_id: peer_id.try_into().ok()?,
        })
    }
}

/// The address at the start of `bytes` and what follows it.
fn read_address(bytes: &[u8]) -> Option<(IpAddr, &[u8])> {
    let (&code, rest) = bytes.split_first()?;
    match code {
        IP4_CODE => {
            let (octets, rest) = rest.split_first_chunk::<4>()?;
            Some((IpAddr::V4(Ipv4Addr::from(*octets)), rest))
        }
        IP6_CODE => {
            let (octets, rest) = rest.split_first_chunk::<16>()?;
            Some((IpAddr::V6(Ipv6Addr::from(*octets)), rest))
        }
        _ => None,
    }
}

/// The port of the `/tcp/<port>` or `/udp/<port>/quic-v1` at the start of
/// `bytes` and what follows it.
fn read_transport(bytes: &[u8]) -> Option<(u16, &[u8])> {
    if let Some(rest) = bytes.strip_prefix(&[TCP_CODE]) {
        let (port, rest) = rest.split_first_chunk::<2>()?;
        return Some((u16::from_be_bytes(*port), rest));
    }
    let rest = bytes.strip_prefix(&UDP_CODE)?;
    let (port, rest) = rest.split_first_chunk::<2>()?;
    let rest = rest.strip_prefix(&QUIC_V1_CODE)?;
    Some((u16::from_be_bytes(*port), rest))
}
