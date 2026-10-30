// SPDX-License-Identifier: AGPL-3.0-only
//! The publication of a linked device's bundle and one-time prekeys, kept so
//! that a stop in the middle can be finished (card PS-817; ADR 0025 section
//! 2.8.5, "publish its bundle"; ADR 0014 sections 2.5 and 2.6).
//!
//! # Why the signed bytes are kept
//!
//! `XEdDSA` signatures are randomized, so a bundle signed again at version 1 has
//! other bytes and the node answers `STALE`; only the **same bytes** are
//! answered as applied (`Identical`, the node's `settle_against_floor`). A
//! batch is answered as applied only for the same sequence and body, signed
//! for the same node. The private halves of the prekeys are sealed in the
//! profile ([`Profile::keep_private_prekeys`]) and the public halves cannot be
//! rebuilt from them. So the exact signed bytes and the peer id of the node
//! they are signed for are written to this record **before** anything is sent,
//! and a retry sends them again.
//!
//! # The four states
//!
//! The record is written first, the private prekeys second, the first request
//! third, and the record is deleted when the node took both messages. So
//! [`Profile::publication_state`] reads:
//!
//! | record | private prekeys held | meaning |
//! |---|---|---|
//! | no | no | nothing was started: [`PublicationState::Fresh`] |
//! | yes | no | the stop came before the keys were kept, so **nothing was sent**: the record is stale and is replaced ([`PublicationState::Fresh`]) |
//! | yes | yes | the keys are kept and a request may have left: [`PublicationState::Interrupted`], send the same bytes again |
//! | no | yes | the node took both messages: [`PublicationState::Published`] |
//!
//! The record holds public data only (a signed bundle, a signed batch, the
//! peer id and the address of the node). A copy that is edited cannot be
//! accepted by a node: both messages are verified there under the device key.
//!
//! # The address of the node
//!
//! The batch is signed for one node only (ADR 0014 section 2.6), so a retry
//! can only go to that node. The record keeps the address the first call
//! connected to, and a retry at another node is refused with it
//! ([`PublishKeysError::PendingForAnotherNode`](crate::new_device_draft::PublishKeysError::PendingForAnotherNode)),
//! so a client that restarted and picked another node learns where to go.
//!
//! # Layout
//!
//! `u8 format (1) || u8 len(peer id) || peer id || u16 BE len(address) ||
//! address (UTF-8) || u32 BE len(bundle) || bundle || batch`, with the bundle
//! and the batch in their canonical wire encodings. The peer id is 1 to 255
//! bytes and the address 1 to [`MAX_NODE_ADDRESS_BYTES`] bytes of text. Any
//! other shape, and any record that does not re-encode to exactly the stored
//! bytes, is [`ProfileError::PendingPublicationMalformed`] and is never read
//! as "no record".

use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};
use pigeon_store::private_prekeys;

use super::{Profile, ProfileError};

/// The name of the record in the database.
const RECORD_NAME: &str = "publication.pending.v1";

/// The layout version byte.
const FORMAT: u8 = 1;

/// The longest node address the record keeps. A node address is a multiaddr
/// that fits 255 bytes in binary form (`linking_code`, `MAX_ADDRESS_BYTES`);
/// no textual multiaddr of such a value is longer than twice that, so 512
/// bytes bound the record without refusing any address a node can be dialed at.
pub(crate) const MAX_NODE_ADDRESS_BYTES: usize = 512;

/// The signed bundle and batch of a publication that was started, and the node
/// the batch is signed for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingPublication {
    node_peer_id: Vec<u8>,
    node_address: String,
    bundle: DeviceBundle,
    batch: PrekeyBatch,
}

/// Where a profile stands on the publication of its bundle.
#[derive(Debug)]
pub(crate) enum PublicationState {
    /// Nothing was sent: make the bundle and the batch.
    Fresh,
    /// The keys are kept and a request may have left: send these again.
    /// Boxed: the two signed messages are over 500 bytes.
    Interrupted(Box<PendingPublication>),
    /// The node took both messages.
    Published,
}

impl PendingPublication {
    /// The publication of `bundle` and `batch`, the batch signed for the node
    /// with `node_peer_id`, which was reached at `node_address`.
    pub(crate) const fn new(
        node_peer_id: Vec<u8>,
        node_address: String,
        bundle: DeviceBundle,
        batch: PrekeyBatch,
    ) -> Self {
        Self {
            node_peer_id,
            node_address,
            bundle,
            batch,
        }
    }

    /// The address the node the batch is signed for was reached at.
    pub(crate) fn node_address(&self) -> &str {
        &self.node_address
    }

    /// The peer id of the node the batch is signed for.
    pub(crate) fn node_peer_id(&self) -> &[u8] {
        &self.node_peer_id
    }

    /// Hands out the signed messages to send.
    pub(crate) fn into_messages(self) -> (DeviceBundle, PrekeyBatch) {
        (self.bundle, self.batch)
    }

    fn encode(&self) -> Result<Vec<u8>, ProfileError> {
        let peer_id_len = u8::try_from(self.node_peer_id.len())
            .map_err(|_| ProfileError::PendingPublicationMalformed)?;
        let address = self.node_address.as_bytes();
        let address_len = u16::try_from(address.len())
            .ok()
            .filter(|_| (1..=MAX_NODE_ADDRESS_BYTES).contains(&address.len()))
            .ok_or(ProfileError::PendingPublicationMalformed)?;
        let bundle = self
            .bundle
            .encode()
            .map_err(|_| ProfileError::PendingPublicationMalformed)?;
        let bundle_len =
            u32::try_from(bundle.len()).map_err(|_| ProfileError::PendingPublicationMalformed)?;
        let batch = self
            .batch
            .encode()
            .map_err(|_| ProfileError::PendingPublicationMalformed)?;
        let mut record = vec![FORMAT, peer_id_len];
        record.extend_from_slice(&self.node_peer_id);
        record.extend_from_slice(&address_len.to_be_bytes());
        record.extend_from_slice(address);
        record.extend_from_slice(&bundle_len.to_be_bytes());
        record.extend_from_slice(&bundle);
        record.extend_from_slice(&batch);
        Ok(record)
    }

    fn decode(record: &[u8]) -> Result<Self, ProfileError> {
        let malformed = || ProfileError::PendingPublicationMalformed;
        let (&format, rest) = record.split_first().ok_or_else(malformed)?;
        let (&peer_id_len, rest) = rest.split_first().ok_or_else(malformed)?;
        if format != FORMAT || peer_id_len == 0 {
            return Err(malformed());
        }
        let (node_peer_id, rest) = rest
            .split_at_checked(usize::from(peer_id_len))
            .ok_or_else(malformed)?;
        let (address_len, rest) = rest.split_first_chunk::<2>().ok_or_else(malformed)?;
        let address_len = usize::from(u16::from_be_bytes(*address_len));
        if !(1..=MAX_NODE_ADDRESS_BYTES).contains(&address_len) {
            return Err(malformed());
        }
        let (node_address, rest) = rest.split_at_checked(address_len).ok_or_else(malformed)?;
        let node_address = core::str::from_utf8(node_address).map_err(|_| malformed())?;
        let (bundle_len, rest) = rest.split_first_chunk::<4>().ok_or_else(malformed)?;
        let bundle_len =
            usize::try_from(u32::from_be_bytes(*bundle_len)).map_err(|_| malformed())?;
        let (bundle, batch) = rest.split_at_checked(bundle_len).ok_or_else(malformed)?;
        let pending = Self {
            node_peer_id: node_peer_id.to_vec(),
            node_address: node_address.to_owned(),
            bundle: DeviceBundle::decode(bundle).map_err(|_| malformed())?,
            batch: PrekeyBatch::decode(batch).map_err(|_| malformed())?,
        };
        // Canonical form: the record is exactly what `encode` writes, so one
        // publication has one stored encoding.
        if pending.encode()? == record {
            Ok(pending)
        } else {
            Err(malformed())
        }
    }
}

impl Profile {
    /// Where this profile stands on the publication of its bundle (the table
    /// of the module documentation).
    ///
    /// # Errors
    /// [`ProfileError::PendingPublicationMalformed`] for a record that is not
    /// exactly what [`Profile::keep_pending_publication`] writes;
    /// [`ProfileError::Store`] when the record or the held prekeys cannot be
    /// read.
    pub(crate) fn publication_state(&self) -> Result<PublicationState, ProfileError> {
        let record = self.database.get(RECORD_NAME)?;
        let held = private_prekeys::load(
            &self.database,
            &self.root_key,
            self.device.registration_id(),
            self.device_id,
        )?
        .is_some();
        match (record, held) {
            (None, false) => Ok(PublicationState::Fresh),
            (None, true) => Ok(PublicationState::Published),
            (Some(record), held) => {
                let pending = PendingPublication::decode(&record)?;
                Ok(if held {
                    PublicationState::Interrupted(Box::new(pending))
                } else {
                    PublicationState::Fresh
                })
            }
        }
    }

    /// Writes `pending`, replacing a stale record. Call it **before** the
    /// private prekeys are kept and before any request leaves.
    ///
    /// # Errors
    /// [`ProfileError::PendingPublicationMalformed`] for messages that cannot
    /// be encoded; [`ProfileError::Store`] when the write fails.
    pub(crate) fn keep_pending_publication(
        &self,
        pending: &PendingPublication,
    ) -> Result<(), ProfileError> {
        self.database.put(RECORD_NAME, &pending.encode()?)?;
        Ok(())
    }

    /// Deletes the record: the node took both messages.
    ///
    /// # Errors
    /// [`ProfileError::Store`] when the delete fails; the record then stays and
    /// the next publication sends the same bytes again, which the node answers
    /// as applied.
    pub(crate) fn finish_publication(&self) -> Result<(), ProfileError> {
        self.database.delete(RECORD_NAME)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
