// SPDX-License-Identifier: AGPL-3.0-only
//! The stored form of a started publication: [`PendingPublication`], the record
//! `publication.pending.v1` that holds it, and its strict reader.
//!
//! Layout: `u8 format (1) || u8 len(peer id) || peer id || u16 BE len(address)
//! || address (UTF-8) || u32 BE len(bundle) || bundle || batch`, with the
//! bundle and batch in their canonical wire encodings; the peer id is 1 to 255
//! bytes and the address 1 to [`MAX_NODE_ADDRESS_TEXT_BYTES`] bytes of text. Any
//! other shape, and any record that does not re-encode to exactly the stored
//! bytes, is [`ProfileError::StoredRecordMalformed`], never "no record". The
//! structure is read by `pigeon_core::record` ([`read_fields`]), then the
//! values are checked ([`PendingPublication::parse`]), then the canonical gate
//! runs ([`PendingPublication::require_canonical`]); each layer refuses on its
//! own, so a test shows each fires without the other covering for it.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter, require_canonical};
use pigeon_proto::challenge::node_peer_id_length_prefix;
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};

use crate::profile::{ProfileError, StoredRecord};

/// The layout version byte.
pub(super) const FORMAT: u8 = 1;

/// The longest node address the record keeps, in bytes of text. A node address is a multiaddr of
/// at most 255 bytes in binary form
/// ([`MAX_NODE_ADDRESS_BYTES`](crate::node_address::MAX_NODE_ADDRESS_BYTES)); its text can be
/// several times longer, because the name of a protocol is one or two bytes there. The addresses
/// that a client dials (a name or an IP address, a TCP port or a UDP port with QUIC, and the
/// `/p2p` id) take less than 300 bytes of text, so this bound refuses none of them. A longer text
/// is refused before the record is written.
pub(crate) const MAX_NODE_ADDRESS_TEXT_BYTES: usize = 512;

/// The signed bundle and batch of a publication that was started, and the node
/// the batch is signed for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingPublication {
    pub(super) node_peer_id: Vec<u8>,
    pub(super) node_address: String,
    pub(super) bundle: DeviceBundle,
    pub(super) batch: PrekeyBatch,
}

/// The fields of a record as slices of it, before any value is checked or
/// decoded.
struct Fields<'a> {
    node_peer_id: &'a [u8],
    node_address: &'a [u8],
    bundle: &'a [u8],
    batch: &'a [u8],
}

/// The structure of a record: the format byte, the three length-prefixed
/// fields and the batch that runs to the end.
fn read_fields(record: &[u8]) -> Result<Fields<'_>, LayoutError> {
    let mut reader = RecordReader::open(record, FORMAT)?;
    let node_peer_id = reader.prefixed_u8()?;
    let node_address = reader.prefixed_u16()?;
    let bundle = reader.prefixed_u32()?;
    Ok(Fields {
        node_peer_id,
        node_address,
        bundle,
        batch: reader.rest(),
    })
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

    /// The signed bundle and batch, as they were kept.
    pub(crate) const fn messages(&self) -> (&DeviceBundle, &PrekeyBatch) {
        (&self.bundle, &self.batch)
    }

    /// Hands out the signed messages, for a test that compares them with what a
    /// node received. The sender reads them in place (`send_publication`).
    #[cfg(test)]
    pub(crate) fn into_messages(self) -> (DeviceBundle, PrekeyBatch) {
        (self.bundle, self.batch)
    }

    /// The stored bytes. A peer id of 1 to 255 bytes and an address of 1 to
    /// [`MAX_NODE_ADDRESS_TEXT_BYTES`] bytes, as `parse` requires: a record written
    /// here is one that is read back.
    pub(super) fn encode(&self) -> Result<Vec<u8>, ProfileError> {
        let malformed = || StoredRecord::PendingPublication.malformed();
        let address = self.node_address.as_bytes();
        if node_peer_id_length_prefix(&self.node_peer_id).is_none()
            || !(1..=MAX_NODE_ADDRESS_TEXT_BYTES).contains(&address.len())
        {
            return Err(malformed());
        }
        let bundle = self.bundle.encode().map_err(|_| malformed())?;
        let batch = self.batch.encode().map_err(|_| malformed())?;
        let refusing = StoredRecord::PendingPublication.refusing();
        let mut record = RecordWriter::new(FORMAT);
        record
            .put_prefixed_u8(&self.node_peer_id)
            .map_err(&refusing)?;
        record.put_prefixed_u16(address).map_err(&refusing)?;
        record.put_prefixed_u32(&bundle).map_err(&refusing)?;
        record.put(&batch);
        Ok(record.finish())
    }

    /// Reads a stored record: the structure and the values ([`Self::parse`]),
    /// then the canonical-form gate ([`Self::require_canonical`]).
    pub(super) fn decode(record: &[u8]) -> Result<Self, ProfileError> {
        let pending = Self::parse(record)?;
        Self::require_canonical(&pending, record)?;
        Ok(pending)
    }

    /// Reads the structure of a record and the rules of its values: a peer id
    /// of 1 to 255 bytes, an address of 1 to [`MAX_NODE_ADDRESS_TEXT_BYTES`] bytes of
    /// UTF-8 (checked before the address is copied), the bundle and the batch
    /// as messages. It does not re-encode: [`Self::require_canonical`] does.
    pub(super) fn parse(record: &[u8]) -> Result<Self, ProfileError> {
        let malformed = || StoredRecord::PendingPublication.malformed();
        let fields = read_fields(record).map_err(StoredRecord::PendingPublication.refusing())?;
        if node_peer_id_length_prefix(fields.node_peer_id).is_none()
            || !(1..=MAX_NODE_ADDRESS_TEXT_BYTES).contains(&fields.node_address.len())
        {
            return Err(malformed());
        }
        let node_address = core::str::from_utf8(fields.node_address).map_err(|_| malformed())?;
        Ok(Self {
            node_peer_id: fields.node_peer_id.to_vec(),
            node_address: node_address.to_owned(),
            bundle: DeviceBundle::decode(fields.bundle).map_err(|_| malformed())?,
            batch: PrekeyBatch::decode(fields.batch).map_err(|_| malformed())?,
        })
    }

    /// Canonical form: `record` is exactly what [`Self::encode`] writes for
    /// `pending`, so one publication has one stored encoding.
    pub(super) fn require_canonical(pending: &Self, record: &[u8]) -> Result<(), ProfileError> {
        require_canonical(record, &pending.encode()?)
            .map_err(StoredRecord::PendingPublication.refusing())
    }
}
