// SPDX-License-Identifier: AGPL-3.0-only
//! A batch of one-time prekeys (`PublishPrekeysRequest`, ADR 0014 §2.2,
//! §2.6 rule 3): its validated values, the bytes the device key signs and its
//! protobuf form.
//!
//! The signed layout (ADR 0014 §2.6; ADR 0001 §2.3 \[A14\]), integers big-endian:
//!
//! ```text
//! "pigeon.prekey-batch.v1" || u8 len(node_peer_id) || node_peer_id
//! || account_id (32) || u8 device_id || u64 sequence || u8 count
//! || count x (u32 id || public_key (33))
//! ```
//!
//! The node peer id is not in the request: the node puts its own in, so a
//! batch signed for one node never verifies at another (ADR 0014 §2.9). The
//! one variable part has a length prefix and the list a count, so the message
//! parses without its total length.

use prost::Message as _;

use super::error::{DirectoryEncodingError, DirectoryField};
use super::limits::{
    CURVE_PUBLIC_KEY_BYTES, MAX_NODE_PEER_ID_BYTES, MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
    MAX_PUBLISH_PREKEYS_REQUEST_BYTES, SIGNATURE_BYTES,
};
use super::prekey_count::check_one_time_prekey_count;
use super::{PREKEY_BATCH_DOMAIN, decode_canonical, device_id_from_wire, exact, wire};
use crate::identity_records::ACCOUNT_ID_BYTES;

/// One one-time prekey: libsignal's id and the 33-byte key. Unsigned by the
/// identity (ADR 0011 §2.6, bundle list, point 3); the batch signature covers it. Public
/// data; `pigeon-crypto` checks the key form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OneTimePrekey {
    /// libsignal's prekey id, drawn at random by the device (ADR 0014 §2.6 rule 4).
    pub id: u32,
    /// The serialized Curve25519 key.
    pub public_key: [u8; CURVE_PUBLIC_KEY_BYTES],
}

impl OneTimePrekey {
    /// The protobuf message.
    #[must_use]
    pub fn to_wire(&self) -> wire::OneTimePrekey {
        wire::OneTimePrekey {
            id: self.id,
            public_key: self.public_key.to_vec(),
        }
    }

    /// The values of a decoded protobuf message (for example the one-time
    /// prekey of a `FetchBundleResponse`).
    ///
    /// # Errors
    ///
    /// [`DirectoryEncodingError::FieldLength`] unless the key is 33 bytes.
    pub fn from_wire(message: &wire::OneTimePrekey) -> Result<Self, DirectoryEncodingError> {
        Ok(Self {
            id: message.id,
            public_key: exact(&message.public_key, DirectoryField::OneTimePrekeyPublicKey)?,
        })
    }
}

/// The validated values of a `PublishPrekeysRequest`. Public data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrekeyBatch {
    /// The account (32 bytes).
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The device id, in `1..=127`.
    pub device_id: u8,
    /// Strictly increasing per (account, device id), per node (ADR 0014 §2.9).
    pub sequence: u64,
    /// 0 to [`MAX_ONE_TIME_PREKEYS_PER_PUBLISH`] keys; zero is a status query.
    pub one_time_prekeys: Vec<OneTimePrekey>,
    /// The device key's `XEdDSA` signature over [`PrekeyBatch::signed_message`].
    pub signature: [u8; SIGNATURE_BYTES],
}

impl PrekeyBatch {
    /// `domain || layout` (module documentation) for the node `node_peer_id`:
    /// the exact bytes the device key signs, rebuilt from the values (ADR 0011
    /// §2.1). Validates first.
    ///
    /// # Errors
    ///
    /// [`DirectoryEncodingError::FieldLength`] for a node peer id that is empty
    /// or longer than [`MAX_NODE_PEER_ID_BYTES`]; otherwise the first rule the
    /// values break.
    pub fn signed_message(&self, node_peer_id: &[u8]) -> Result<Vec<u8>, DirectoryEncodingError> {
        self.validate()?;
        let peer_id_length = u8::try_from(node_peer_id.len())
            .ok()
            .filter(|length| *length > 0)
            .ok_or(DirectoryEncodingError::FieldLength {
                field: DirectoryField::NodePeerId,
                len: node_peer_id.len(),
            })?;
        let count = u8::try_from(self.one_time_prekeys.len()).map_err(|_| {
            DirectoryEncodingError::TooManyPrekeys {
                count: self.one_time_prekeys.len(),
                max: MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
            }
        })?;
        let mut message = Vec::with_capacity(
            PREKEY_BATCH_DOMAIN.len()
                + 1
                + MAX_NODE_PEER_ID_BYTES
                + ACCOUNT_ID_BYTES
                + 10
                + self.one_time_prekeys.len() * (4 + CURVE_PUBLIC_KEY_BYTES),
        );
        message.extend_from_slice(PREKEY_BATCH_DOMAIN);
        message.push(peer_id_length);
        message.extend_from_slice(node_peer_id);
        message.extend_from_slice(&self.account_id);
        message.push(self.device_id);
        message.extend_from_slice(&self.sequence.to_be_bytes());
        message.push(count);
        for prekey in &self.one_time_prekeys {
            message.extend_from_slice(&prekey.id.to_be_bytes());
            message.extend_from_slice(&prekey.public_key);
        }
        Ok(message)
    }

    /// Checks the rules the types do not hold: the device id range and the
    /// number of keys.
    ///
    /// # Errors
    ///
    /// The first rule the values break.
    pub fn validate(&self) -> Result<(), DirectoryEncodingError> {
        device_id_from_wire(u32::from(self.device_id))?;
        check_prekey_count(self.one_time_prekeys.len())
    }

    /// Encodes after validating.
    ///
    /// # Errors
    ///
    /// The first structural rule the values break.
    pub fn encode(&self) -> Result<Vec<u8>, DirectoryEncodingError> {
        Ok(self.to_wire()?.encode_to_vec())
    }

    /// Counts the `one_time_prekeys` entries of `body` and refuses the first
    /// entry past [`MAX_ONE_TIME_PREKEYS_PER_PUBLISH`], before protobuf reads
    /// anything.
    ///
    /// `body` is the contents of a `publish_prekeys` field, not the envelope
    /// around it: the caller takes it out with
    /// [`crate::one_body::one_body_contents`]. The invariant this exists for:
    /// **call it on untrusted bytes before `prost` decodes them.** protobuf
    /// collects every entry of the repeated field before
    /// [`PrekeyBatch::from_wire`] counts them, and an empty entry is two bytes
    /// on the wire but a whole [`OneTimePrekey`] in memory, so a capped body of
    /// empty entries would make protobuf allocate about 4 000 items. The walk
    /// stops at cap + 1 whatever follows it, so no later field is read.
    ///
    /// Fields in any order pass here; the canonical re-encode check after
    /// protobuf refuses an order the encoder never writes. [`PrekeyBatch::decode`]
    /// runs this walk itself; a decoder of an envelope that carries the body
    /// (`DirectoryRequest` in `pigeon-net`) must run it before its own
    /// `prost` call.
    ///
    /// # Errors
    /// [`DirectoryEncodingError::TooManyPrekeys`] with the count at the
    /// refusal (cap + 1); [`DirectoryEncodingError::NotCanonical`] for a tag
    /// that is not a field of the request or a padded length varint;
    /// [`DirectoryEncodingError::Malformed`] for a varint that does not end or
    /// does not fit 64 bits, or a field that runs past the body.
    pub fn check_publish_prekeys_entry_count(body: &[u8]) -> Result<(), DirectoryEncodingError> {
        check_one_time_prekey_count(body)
    }

    /// Decodes an untrusted `PublishPrekeysRequest`: size cap
    /// ([`MAX_PUBLISH_PREKEYS_REQUEST_BYTES`]) before protobuf, then the
    /// one-time prekey count walked from the bytes, then protobuf and the
    /// fields, then the canonical re-encode check.
    ///
    /// # Errors
    ///
    /// The first check that fails.
    pub fn decode(bytes: &[u8]) -> Result<Self, DirectoryEncodingError> {
        decode_canonical(
            bytes,
            MAX_PUBLISH_PREKEYS_REQUEST_BYTES,
            |bytes| {
                check_one_time_prekey_count(bytes)?;
                let message = wire::PublishPrekeysRequest::decode(bytes)
                    .map_err(|_| DirectoryEncodingError::Malformed)?;
                Self::from_wire(&message)
            },
            |batch| batch.to_wire().map(|message| message.encode_to_vec()),
        )
    }

    /// The protobuf message, after validating.
    ///
    /// # Errors
    ///
    /// The first structural rule the values break.
    pub fn to_wire(&self) -> Result<wire::PublishPrekeysRequest, DirectoryEncodingError> {
        self.validate()?;
        Ok(wire::PublishPrekeysRequest {
            account_id: self.account_id.to_vec(),
            device_id: u32::from(self.device_id),
            sequence: self.sequence,
            one_time_prekeys: self
                .one_time_prekeys
                .iter()
                .map(OneTimePrekey::to_wire)
                .collect(),
            signature: self.signature.to_vec(),
        })
    }

    /// The values of a decoded protobuf message. The device id is checked as
    /// received, before it is narrowed (ADR 0014 §2.5 step 2), and the key
    /// count before any key is read.
    ///
    /// # Errors
    ///
    /// The first field that breaks a rule.
    pub fn from_wire(
        message: &wire::PublishPrekeysRequest,
    ) -> Result<Self, DirectoryEncodingError> {
        let device_id = device_id_from_wire(message.device_id)?;
        check_prekey_count(message.one_time_prekeys.len())?;
        let one_time_prekeys = message
            .one_time_prekeys
            .iter()
            .map(OneTimePrekey::from_wire)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            account_id: exact(&message.account_id, DirectoryField::AccountId)?,
            device_id,
            sequence: message.sequence,
            one_time_prekeys,
            signature: exact(&message.signature, DirectoryField::Signature)?,
        })
    }
}

/// At most [`MAX_ONE_TIME_PREKEYS_PER_PUBLISH`] keys in one batch.
const fn check_prekey_count(count: usize) -> Result<(), DirectoryEncodingError> {
    if count > MAX_ONE_TIME_PREKEYS_PER_PUBLISH {
        return Err(DirectoryEncodingError::TooManyPrekeys {
            count,
            max: MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
        });
    }
    Ok(())
}
