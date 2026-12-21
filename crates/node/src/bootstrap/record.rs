// SPDX-License-Identifier: AGPL-3.0-only
//! The signed peer record of an Identify message, read as the one proof of
//! which addresses a peer says it has (ADR 0010 O4).
//!
//! The library keeps the unsigned listen addresses when a record is absent or
//! invalid and does not compare the key of the message with the peer of the
//! connection, so neither fact can be taken from `Info` as it stands: this
//! function requires the record, re-verifies its signature and requires the
//! key of the message, the signer of the record and the authenticated peer of
//! the connection to be one `PeerId`.

use libp2p::{PeerId, core::PeerRecord, identify};

/// Why an Identify message does not vouch for the peer of its connection. No
/// variant holds a byte of the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordRefusal {
    /// The message carries no signed peer record, or the library dropped an
    /// invalid one.
    Missing,
    /// The envelope is not a peer record with a valid signature.
    Invalid,
    /// The public key of the message is not the key that authenticated the
    /// connection.
    KeyIsNotThePeer,
    /// The record is of another peer than the connection's.
    OfAnotherPeer,
}

/// The signed peer record in `info`, when it vouches for `peer`, the peer
/// whose handshake authenticated the connection `info` arrived on.
///
/// # Errors
/// [`RecordRefusal`] naming the first fact that does not hold.
pub fn verified_peer_record(
    peer: PeerId,
    info: &identify::Info,
) -> Result<PeerRecord, RecordRefusal> {
    if info.public_key.to_peer_id() != peer {
        return Err(RecordRefusal::KeyIsNotThePeer);
    }
    let envelope = info
        .signed_peer_record
        .clone()
        .ok_or(RecordRefusal::Missing)?;
    let record = PeerRecord::from_signed_envelope(envelope).map_err(|_| RecordRefusal::Invalid)?;
    if record.peer_id() != peer {
        return Err(RecordRefusal::OfAnotherPeer);
    }
    Ok(record)
}

#[cfg(test)]
mod tests;
