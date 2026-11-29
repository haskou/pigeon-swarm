// SPDX-License-Identifier: AGPL-3.0-only
//! The publication of a linked device's bundle and one-time prekeys, kept so
//! that a stop in the middle can be finished (ADR 0025 section 2.8.5, "publish
//! its bundle"; ADR 0014 sections 2.5 and 2.6).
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
//! # Who writes the record, and who sends it
//!
//! Two paths keep and send a publication: the linking tail
//! (`new_device_draft::publish`) and the recovery (`recovery::publication`).
//! Both write through
//! [`Profile::keep_publication`] (the record, then the private prekeys, in that
//! order) and send through [`send_publication`] (the removed-device refusal, the
//! bundle, the batch, then the deletion of the record), so each rule exists
//! once.
//!
//! # The address of the node
//!
//! The batch is signed for one node only (ADR 0014 section 2.6), so a retry
//! can only go to that node. The record keeps the address the first call
//! connected to, and a retry at another node is refused with it
//! ([`PublishKeysError::PendingForAnotherNode`](crate::new_device_draft::PublishKeysError::PendingForAnotherNode)),
//! so a client that restarted and picked another node learns where to go, and
//! from when that other node gets a batch of its own (the next section but one).
//!
//! # A resend that is answered `STALE`
//!
//! Signatures are randomized, so the same bytes are answered as applied; but a
//! node that purged the bundle of this key (it was displaced and came back) keeps
//! only its floor and answers the same bytes `STALE`. The `exits` module signs
//! the kept public content again above that floor, inside a window, and the
//! `signed_floor` module keeps the highest bundle version and batch sequence the
//! device signed (`publication.signed.v1`), raised in the transaction that keeps
//! the signed bytes.
//!
//! # A node that never returns
//!
//! A call at another node is refused, and the first such refusal is stored
//! (`first_refusal`, `publication.first_refusal.v1`). From 24 hours after it, a
//! call at another node signs a fresh batch for that node and keeps the bundle
//! bytes (exit O1, the `exits` module). The one-time keys of a batch that a move
//! or a re-sign replaced stay held until 30 days after the new batch is
//! published, and are then wiped when the profile opens (`retired`,
//! `publication.retired.v1`). [`Profile::publication_status`] shows the state.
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
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_crypto::{
    clock::Clock, device::DeviceId, local_protection::RootKey, prekeys::PrivatePrekeys,
    registration_id::RegistrationId,
};
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};
use pigeon_store::{
    database::Database,
    error::{PrekeyError, StoreError},
    private_prekeys,
};

use super::{Profile, ProfileError, wall_clock::unix_seconds};
use crate::error::SdkError;

mod custody;
mod exits;
mod first_refusal;
mod new_batch;
mod refill;
mod retired;
mod rotation;
mod send;
mod signed_floor;
mod status;

pub(crate) use exits::{DeviceNotListed, ForAnotherNode, Reached, kept_for_this_node};
pub(crate) use refill::Attempt;
#[cfg(test)]
pub(crate) use refill::{RefillError, take_settled_calls};
pub(crate) use rotation::RotationError;
pub(crate) use send::send_publication;
use signed_floor::{SignedFloor, StoredFloor};
pub use status::PublicationStatus;

/// The name of the record in the database. Crate-visible so that a test can
/// damage the record by its name.
pub(crate) const RECORD_NAME: &str = "publication.pending.v1";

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

    /// The peer id of the node the batch is signed for, for a test that states
    /// where a publication goes (the O1 decision reads the field in place).
    #[cfg(test)]
    pub(crate) fn node_peer_id(&self) -> &[u8] {
        &self.node_peer_id
    }

    /// Hands out the signed messages, for a test that compares them with what a
    /// node received. The sender reads them in place (`send_publication`).
    #[cfg(test)]
    pub(crate) fn into_messages(self) -> (DeviceBundle, PrekeyBatch) {
        (self.bundle, self.batch)
    }

    fn encode(&self) -> Result<Vec<u8>, ProfileError> {
        // 1 to 255 bytes, as `decode` requires: a record written here must be
        // one that is read back.
        let peer_id_len = u8::try_from(self.node_peer_id.len())
            .ok()
            .filter(|length| *length != 0)
            .ok_or(ProfileError::PendingPublicationMalformed)?;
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

    /// Reads a stored record: the structure first ([`Self::parse`]), then the
    /// canonical-form gate ([`Self::require_canonical`]). Each layer refuses
    /// with [`ProfileError::PendingPublicationMalformed`] on its own, so a test
    /// can show that each one fires without the other covering for it.
    fn decode(record: &[u8]) -> Result<Self, ProfileError> {
        let pending = Self::parse(record)?;
        Self::require_canonical(&pending, record)?;
        Ok(pending)
    }

    /// Reads the structure of a record: the format byte, a peer id of 1 to 255
    /// bytes, an address of 1 to [`MAX_NODE_ADDRESS_BYTES`] bytes of UTF-8
    /// (checked before the address is copied), the bundle length and the two
    /// inner messages. It does not re-encode: [`Self::require_canonical`] does.
    fn parse(record: &[u8]) -> Result<Self, ProfileError> {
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
        Ok(Self {
            node_peer_id: node_peer_id.to_vec(),
            node_address: node_address.to_owned(),
            bundle: DeviceBundle::decode(bundle).map_err(|_| malformed())?,
            batch: PrekeyBatch::decode(batch).map_err(|_| malformed())?,
        })
    }

    /// Canonical form: `record` is exactly what [`Self::encode`] writes for
    /// `pending`, so one publication has one stored encoding.
    fn require_canonical(pending: &Self, record: &[u8]) -> Result<(), ProfileError> {
        if pending.encode()? == record {
            Ok(())
        } else {
            Err(ProfileError::PendingPublicationMalformed)
        }
    }
}

impl Profile {
    /// Where this profile stands on the publication of its bundle (the table
    /// of the module documentation).
    ///
    /// # Errors
    /// [`ProfileError::PendingPublicationMalformed`] for a record that is not
    /// exactly what [`Profile::keep_publication`] writes;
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

    /// Keeps a publication before its first request: the record of `pending`,
    /// then the sealed `private_prekeys`, in this order (the table of the module
    /// documentation). If the record cannot be written nothing is kept. If the
    /// keys cannot be kept the record stays: with no set held it reads as stale,
    /// because nothing was sent ([`PublicationState::Fresh`]); beside a set held
    /// already it reads as [`PublicationState::Interrupted`] with that earlier
    /// set, so a caller keeps a publication only while no set is held. The only
    /// call the linking tail and the recovery use to keep a publication.
    ///
    /// `E` is the caller's own error type, so each path keeps the variants it had.
    ///
    /// # Errors
    /// [`ProfileError::PendingPublicationMalformed`] for messages that cannot
    /// be encoded, [`ProfileError::Store`] when the record cannot be written;
    /// [`PrekeyError::PrivatePrekeysAlreadyHeld`] when a set is held and
    /// [`StoreError::Sqlite`] when the keys write fails, the record staying in
    /// each case. The seal's refusal ([`StoreError::Protection`]: more than the
    /// cap, a repeated id) cannot come from a set of the public builders of
    /// `pigeon_crypto::prekeys`, which refuse such a set.
    pub(crate) fn keep_publication<E>(
        &self,
        pending: &PendingPublication,
        private_prekeys: &PrivatePrekeys,
    ) -> Result<(), E>
    where
        E: From<ProfileError> + From<StoreError>,
    {
        self.write_pending_publication(pending)?;
        // The keys and their ledger entry are one transaction, so a set that is
        // already held refuses the keep and leaves the ledger as it was.
        self.keep_first_keys(private_prekeys, &pending.node_peer_id, &pending.batch)?;
        Ok(())
    }

    /// Writes `pending`, replacing a stale record, raises the signed counter
    /// (`publication.signed.v1`) to what `pending` holds and clears the first
    /// refusal of another node, in one transaction: a signed value is never kept
    /// above the counter. The record half of
    /// [`Profile::keep_publication`], the only caller: no product path writes
    /// the record without the keys that go with it.
    ///
    /// # Errors
    /// [`ProfileError::PendingPublicationMalformed`] for messages that cannot
    /// be encoded; [`ProfileError::SignedFloorMalformed`] for a damaged counter;
    /// [`ProfileError::PublicationChanged`] when another write won;
    /// [`ProfileError::Store`] when the write fails.
    fn write_pending_publication(&self, pending: &PendingPublication) -> Result<(), ProfileError> {
        let record = pending.encode()?;
        let stored_record = self.database.get(RECORD_NAME)?;
        let floor = StoredFloor::read(self, SignedFloor::NOTHING)?;
        self.database
            .transaction(|transaction| {
                let written = match &stored_record {
                    Some(old) => transaction.replace_if(RECORD_NAME, old, &record)?,
                    None => transaction.put_if_absent(RECORD_NAME, &record)?,
                };
                if !written {
                    return Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged));
                }
                // A new record never inherits the timer of the one it replaces.
                first_refusal::clear_in(transaction)?;
                floor.raise_in(transaction, SignedFloor::of(pending))
            })
            .map_err(exits::publication_changed)
    }

    /// Writes the record alone, to stand for a stop between the two writes of
    /// [`Profile::keep_publication`]. Tests only: product code keeps a
    /// publication through `keep_publication`.
    ///
    /// # Errors
    /// The errors of the record write.
    #[cfg(test)]
    pub(crate) fn keep_pending_publication(
        &self,
        pending: &PendingPublication,
    ) -> Result<(), ProfileError> {
        self.write_pending_publication(pending)
    }

    /// The stored bytes of the publication record, for a test that compares the
    /// state before and after a call.
    ///
    /// # Errors
    /// [`ProfileError::Store`] when the record cannot be read.
    #[cfg(test)]
    pub(crate) fn stored_publication_record(&self) -> Result<Option<Vec<u8>>, ProfileError> {
        Ok(self.database.get(RECORD_NAME)?.map(|bytes| bytes.to_vec()))
    }

    /// The stored bytes of the signed counter (`publication.signed.v1`), for a
    /// test that states its layout and compares the state before and after a call.
    ///
    /// # Errors
    /// [`ProfileError::Store`] when the record cannot be read.
    #[cfg(test)]
    pub(crate) fn stored_signed_floor_record(&self) -> Result<Option<Vec<u8>>, ProfileError> {
        Ok(self
            .database
            .get(signed_floor::SIGNED_FLOOR_RECORD_NAME)?
            .map(|bytes| bytes.to_vec()))
    }
}

/// The Unix seconds of `clock` as the stamp of a record of this module (the
/// finish of a publication, the first refusal of a move).
///
/// # Errors
/// [`SdkError::ClockUnusable`] for a time before or at 1970: the stamp 0 means
/// "not yet published" (`retired`), so no record of this module is ever written
/// at that time. The refusal of 0 is this function's, not that of
/// [`unix_seconds`].
fn stamp_seconds(clock: &dyn Clock) -> Result<u64, SdkError> {
    unix_seconds(clock)
        .ok()
        .filter(|seconds| *seconds != 0)
        .ok_or(SdkError::ClockUnusable)
}

/// Wipes the retired one-time prekeys whose 30 days have passed at the time of
/// `clock` (`retired`). Called by `Profile::settle_prekey_custody`, after the
/// open's reads and refills; every held id was made a used id when the profile
/// opened, so a wiped id is never drawn again.
///
/// # Errors
/// [`ProfileError::RetiredPrekeysMalformed`] for a damaged list,
/// [`ProfileError::PublicationChanged`] for a set or list changed meanwhile, and
/// the errors of opening and writing the sealed set: the open fails, nothing is
/// wiped.
pub(super) fn wipe_retired_prekeys(
    database: &Database,
    (root_key, registration_id, device_id): (&RootKey, RegistrationId, DeviceId),
    clock: &dyn Clock,
) -> Result<(), ProfileError> {
    retired::wipe_due(
        database,
        &retired::WipedDevice {
            root_key,
            registration_id,
            device_id,
        },
        clock,
    )
}

#[cfg(test)]
mod tests;
