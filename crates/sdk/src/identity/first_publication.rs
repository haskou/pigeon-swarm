// SPDX-License-Identifier: AGPL-3.0-only
//! The first publication of an identity: its records are signed and kept first, then a connection
//! carries them (ADR 0014 section 2.4).
//!
//! Signing and sealing a batch of one-time prekeys takes seconds on a slow device, and a node
//! drops a connection whose handshake outlasts its handshake timeout. So [`prepare`] builds,
//! signs and keeps every record before the connection that sends them exists, and [`send`] only
//! sends what `prepare` kept. A first connection that is closed at once proves, before anything
//! is signed, that the node is reachable and is the peer its address names: the witness of the
//! creation is spent only for a node that answered. The batch is signed for that peer id.
//!
//! [`prepare`]: DeviceIdentity::prepare_first_publication
//! [`send`]: DeviceIdentity::send_first_publication

use pigeon_core::registration::{DrawnPrekeys, FIRST_VERSION, FirstRecords, network_ids};
use pigeon_crypto::clock::Clock;
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch, RecordKind};

use super::{AccountCreation, DeviceIdentity, PublishRequest, Published, custody_failure};
use crate::{
    directory::{DirectoryClient, FetchKind},
    error::{SdkError, TransportError},
    port::{DirectoryConnector, DirectoryNode},
    profile::{Profile, StoredNode},
};

/// A node whose connection proves another peer id than the one its address names.
#[derive(Debug, thiserror::Error)]
#[error("the node proved another peer id than its address names")]
struct NodeIsNotTheAddressedPeer;

/// What a first publication sends: public records and the signed batch, all already kept by the
/// profile. The private prekeys are not in it: the profile holds their sealed copy.
struct PreparedPublication {
    account_id: [u8; 32],
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
    device_bundle: DeviceBundle,
    batch: PrekeyBatch,
}

impl DeviceIdentity {
    /// Opens a connection to the node of `request.node_address` and closes it, then signs and
    /// keeps the first records, then connects again and sends them (`send_first_publication`).
    /// Nothing is signed while a connection is open, and a node that cannot be reached or is not
    /// the peer of its address costs nothing: the identity can publish at another node.
    ///
    /// # Errors
    /// [`SdkError`] when the address is not a node address, the node cannot be reached, proves
    /// another peer id than its address, refuses a record, or does not serve the records back.
    /// For what is signed and kept between the two connections:
    /// [`SdkError::FirstRecordsAlreadySigned`] when this identity holds no
    /// creation witness (a recovered identity, or a publication that already
    /// took it), before anything is signed or sent; [`SdkError::OwnDeviceRemoved`] when the
    /// profile marks this device removed, before an id is claimed;
    /// [`SdkError::Core`] if a record cannot be built, [`SdkError::Store`] if
    /// the profile cannot give or take the used prekey ids, cannot keep the
    /// private prekeys, already holds a set (`PrivatePrekeysAlreadyHeld`) or
    /// would go above the cap of held one-time prekeys (`HeldPrekeysOverCap`),
    /// or already holds own records that these would fork or go back from
    /// (`OwnRecordsNotNewer`) or that another handle wrote in between
    /// (`OwnRecordsChanged`), [`SdkError::OwnRecordInvalid`] if a record just
    /// signed does not verify for the account before it is stored,
    /// [`SdkError::Transport`] if the node refuses or fails,
    /// [`SdkError::NotServedBack`] if a record read back differs from the one
    /// published.
    pub async fn publish<C: DirectoryConnector>(
        &mut self,
        connector: &C,
        request: &PublishRequest,
        clock: &dyn Clock,
    ) -> Result<Published, SdkError> {
        let node =
            StoredNode::from_text(&request.node_address).ok_or(TransportError::InvalidAddress)?;
        drop(connect_to_peer(connector, &request.node_address, &node).await?);
        let prepared =
            self.prepare_first_publication(request, &node.peer_id().to_bytes(), clock)?;
        let mut directory = connect_to_peer(connector, &request.node_address, &node).await?;
        let published = self
            .send_first_publication(&mut directory, prepared)
            .await?;
        self.profile.remember_node(&request.node_address);
        Ok(published)
    }

    /// Publishes the first `IdentityDoc`, `DeviceList`, bundle and one-time
    /// prekeys through `directory`, then reads the two records back. Tests only: it signs for the
    /// peer id of a connection that is already open, which the product path
    /// ([`publish`](Self::publish): probe, sign, connect) never does.
    ///
    /// # Errors
    /// As [`publish`](Self::publish), without the connection that probes the node first.
    #[cfg(test)]
    pub async fn publish_through<N: DirectoryNode>(
        &mut self,
        directory: &mut DirectoryClient<N>,
        request: &PublishRequest,
        clock: &dyn Clock,
    ) -> Result<Published, SdkError> {
        let prepared = self.prepare_first_publication(request, &directory.node_peer_id(), clock)?;
        self.send_first_publication(directory, prepared).await
    }

    /// The refusals of the room and of a spent creation witness, then the drawing of the
    /// one-time prekeys of the first batch, which records their ids in one store transaction (it
    /// needs no node). The profile refuses a removed device before it claims an id (ADR 0027
    /// section 2.4); this holds no second copy of that refusal.
    fn draw_first_prekeys(&self, request: &PublishRequest) -> Result<DrawnPrekeys, SdkError> {
        // Before an id is drawn, so a publication refused by the cap burns none.
        let room = self
            .profile
            .check_room_for_publication(request.one_time_prekeys)?;
        if self.creation.is_none() {
            return Err(SdkError::FirstRecordsAlreadySigned);
        }
        self.profile.draw_first_prekeys(room)
    }

    /// Signs the first records and a batch for the node `node_peer_id`, and keeps them and the
    /// private prekeys in the profile. Sends nothing.
    ///
    /// # Errors
    /// The refusals of [`publish`](Self::publish) that come before the first request.
    fn prepare_first_publication(
        &mut self,
        request: &PublishRequest,
        node_peer_id: &[u8],
        clock: &dyn Clock,
    ) -> Result<PreparedPublication, SdkError> {
        let networks = network_ids(&request.networks)?;
        let drawn = self.draw_first_prekeys(request)?;
        // The one product call of `first_records`: the first list has
        // one device and no tombstone, so a second path that signed it could
        // pass a fork of the own records for a first publication. The witness
        // of the creation is taken only now, after every refusal that signs
        // nothing, and signs once. The keep below refuses a profile that
        // already holds own records (`OwnRecordsNotNewer`).
        let signer = self.profile.permitted_signer()?;
        let witness = self
            .creation
            .take()
            .ok_or(SdkError::FirstRecordsAlreadySigned)?;
        let first = signer.first_records(&self.account, networks, clock, witness);
        let account_creation = AccountCreation(());
        let FirstRecords {
            identity_doc,
            device_list,
            device_bundle,
            mut private_prekeys,
        } = first?;
        // The ids of the batch were recorded when the keys were drawn, before
        // the batch is sent: an id recorded and never sent costs one of 2^24
        // values, an id sent and not recorded could be drawn again after a
        // sender was served it (ADR 0014 section 2.6 rule 4).
        let batch = Profile::signed_drawn_first_batch(
            self.profile.permitted_signer()?,
            drawn,
            &mut private_prekeys,
            node_peer_id,
            FIRST_VERSION,
        )?;
        let account = self.account.account_id()?;
        // Sealed and stored before the first byte leaves: a publication whose
        // private keys are not kept would publish keys nobody can use. The
        // ledger entry of the batch goes in the same transaction.
        self.profile
            .keep_first_keys(&private_prekeys, node_peer_id, &batch)
            .map_err(custody_failure)?;
        // The profile holds the sealed copy: this one is wiped before the first
        // request, so none waits in memory for an answer.
        drop(private_prekeys);
        // The exact signed bytes are stored too: signatures are
        // randomized, so records signed again at this version would be a fork
        // that every receiver reports. What is handed out later is read back
        // from the profile, never signed again.
        self.profile.keep_created_records(
            &account,
            &identity_doc,
            &device_list,
            &account_creation,
        )?;
        Ok(PreparedPublication {
            account_id: *account.as_bytes(),
            identity_doc,
            device_list,
            device_bundle,
            batch,
        })
    }

    /// Sends what `prepared` holds in the order of ADR 0014 section 2.4 and reads the two
    /// records back.
    ///
    /// # Errors
    /// [`SdkError::Transport`] if the node refuses or fails,
    /// [`SdkError::NotServedBack`] if a record read back differs from the one published.
    async fn send_first_publication<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        prepared: PreparedPublication,
    ) -> Result<Published, SdkError> {
        let PreparedPublication {
            account_id,
            identity_doc,
            device_list,
            device_bundle,
            batch,
        } = prepared;
        // The order of ADR 0014 section 2.4: the bundle and the prekeys are
        // accepted only after a `DeviceList` that lists the device. One
        // refusal per send (ADR 0027 section 2.4).
        let permit = self.profile.refuse_sending_when_removed()?;
        directory
            .publish_record_proto(RecordKind::IdentityDoc, identity_doc.clone(), permit)
            .await?;
        let permit = self.profile.refuse_sending_when_removed()?;
        directory
            .publish_record_proto(RecordKind::DeviceList, device_list.clone(), permit)
            .await?;
        let permit = self.profile.refuse_sending_when_removed()?;
        directory.publish_bundle(device_bundle, permit).await?;
        let permit = self.profile.refuse_sending_when_removed()?;
        let receipt = directory.publish_prekeys(batch.clone(), permit).await?;
        self.profile
            .confirm_published_batch(&directory.node_peer_id(), &batch, receipt)
            .map_err(custody_failure)?;

        // The read-back compares and takes no bytes out: the first list was
        // just kept, so nothing is observed from it.
        if directory
            .fetch_record(FetchKind::IdentityDoc, account_id)
            .await?
            != identity_doc
            || !directory
                .fetch_device_list(account_id)
                .await?
                .is(&device_list)
        {
            return Err(SdkError::NotServedBack);
        }
        Ok(Published {
            account_id,
            one_time_prekeys_stored: receipt.stored,
            one_time_prekeys_rejected: receipt.rejected,
        })
    }
}

/// Connects to `node` and refuses a connection that proves another peer id than its address
/// names: the one check of the peer, for the probe and for the connection that sends.
async fn connect_to_peer<C: DirectoryConnector>(
    connector: &C,
    address: &str,
    node: &StoredNode,
) -> Result<DirectoryClient<C::Node>, SdkError> {
    let connection = connector.connect_directory(address).await?;
    if connection.node_peer_id() != node.peer_id().to_bytes() {
        return Err(TransportError::connect(NodeIsNotTheAddressedPeer).into());
    }
    Ok(DirectoryClient::new(connection))
}
