// SPDX-License-Identifier: AGPL-3.0-only
//! The first publication of an identity: its records are signed and kept first, then a connection
//! carries them (ADR 0014 section 2.4).
//!
//! Signing and sealing a batch of one-time prekeys takes seconds on a slow device, and a node
//! drops a connection whose handshake outlasts its handshake timeout. So [`publish`] proves the
//! node with a connection that it closes, then builds, signs and keeps every record in one
//! transaction ([`keep_first_records`]), and only then dials the connection that sends. A first connection
//! that is closed at once proves, before anything is signed, that the node is reachable and is
//! the peer its address names: the witness of the creation is spent only for a node that
//! answered. The batch is signed for that peer id. What leaves is read back from the profile
//! ([`send_kept_first_records`]), the one sender of the first send and of the resend.
//!
//! [`publish`]: DeviceIdentity::publish
//! [`keep_first_records`]: DeviceIdentity::keep_first_records

use pigeon_core::registration::{DrawnPrekeys, FIRST_VERSION, FirstRecords, network_ids};
use pigeon_crypto::clock::Clock;
use pigeon_proto::directory::RecordKind;

use super::{
    AccountCreation, DeviceIdentity, PublishRequest, Published,
    kept_first_records::KeptFirstRecords,
};
use crate::{
    directory::{DirectoryClient, FetchKind},
    error::{SdkError, TransportError},
    linking_code::check_node_address,
    node_address::check_addressed_peer,
    port::{DirectoryConnector, DirectoryNode, NetworkEntry},
    profile::{
        Profile,
        pending_publication::{FirstKeep, PendingPublication},
    },
    registration::{first_identity_doc_failure, first_publication_failure},
};

impl DeviceIdentity {
    /// Opens a connection to the node of `request.node_address` and closes it, then signs and
    /// keeps the first records, then connects again and sends the kept records.
    /// Nothing is signed while a connection is open, and a node that cannot be reached or is not
    /// the peer of its address costs nothing: the identity can publish at another node.
    ///
    /// # Errors
    /// [`SdkError`] when the address is not a node address, the node cannot be reached, proves
    /// another peer id than its address, refuses a record, or does not serve the records back.
    /// [`SdkError::RegistrationClosed`] when the node takes no new account, and
    /// [`SdkError::AccountLimitReached`] when it says it takes no more accounts now (the kept
    /// records stay unconfirmed in both).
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
        let peer_id = addressed_peer_id(&request.node_address)?;
        drop(connect_to_peer(connector, &request.node_address, &peer_id).await?);
        self.keep_first_records(request, &peer_id, clock)?;
        let kept = KeptFirstRecords::load(&self.profile, &request.node_address)?;
        let mut directory = connect_to_peer(connector, &request.node_address, &peer_id).await?;
        let published = send_kept_first_records(&self.profile, &mut directory, kept, clock).await?;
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
        let peer_id = directory.node_peer_id();
        self.keep_first_records(request, &peer_id, clock)?;
        let kept = KeptFirstRecords::load_for_peer(&self.profile, &peer_id)?;
        send_kept_first_records(&self.profile, directory, kept, clock).await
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

    /// Signs the first records and a batch for the node `node_peer_id`, and keeps them, the
    /// private prekeys and the batch in the profile in one transaction. Sends nothing.
    ///
    /// # Errors
    /// The refusals of [`publish`](Self::publish) that come before the first request.
    fn keep_first_records(
        &mut self,
        request: &PublishRequest,
        node_peer_id: &[u8],
        clock: &dyn Clock,
    ) -> Result<(), SdkError> {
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
        let pending = PendingPublication::new(
            node_peer_id.to_vec(),
            request.node_address.clone(),
            device_bundle,
            batch,
        );
        // Everything is sealed and stored in one transaction before the first byte leaves: a
        // publication whose private keys are not kept would publish keys nobody can use, and a
        // stop leaves all of it or none. The exact signed bytes are kept too: signatures are
        // randomized, so records signed again at this version would be a fork that every
        // receiver reports. What is sent is read back from the profile, never signed again.
        self.profile.keep_first_publication(
            &FirstKeep {
                account_id: &account,
                identity_doc: &identity_doc,
                device_list: &device_list,
                pending: &pending,
                private_prekeys: &private_prekeys,
            },
            &account_creation,
        )
        // The profile holds the sealed copy: this one is wiped when the function returns, before
        // the connection that sends is dialled, so none waits in memory for an answer.
    }
}

/// Sends the first records the profile kept to `directory`, in the order of ADR 0014 section
/// 2.4, and reads the two records back. The one sender of a first publication: the first send
/// and the resend both call it. Nothing is signed here, whatever the node answers. Only after
/// the read-back is the batch confirmed and the publication finished.
///
/// # Errors
/// [`SdkError::RegistrationClosed`] when the node takes no new account and
/// [`SdkError::AccountLimitReached`] when it says it takes no more accounts now (the kept records
/// stay unconfirmed in both), [`SdkError::Transport`] if the node refuses for another reason or
/// fails, [`SdkError::NotServedBack`] if a record read back differs from the one published,
/// [`SdkError::OwnDeviceRemoved`] for a removed device, the errors of finishing the publication.
pub(super) async fn send_kept_first_records<N: DirectoryNode>(
    profile: &Profile,
    directory: &mut DirectoryClient<N>,
    kept: KeptFirstRecords,
    clock: &dyn Clock,
) -> Result<Published, SdkError> {
    let KeptFirstRecords {
        account_id,
        identity_doc,
        device_list,
        bundle,
        batch,
        node_peer_id,
    } = kept;
    // The order of ADR 0014 section 2.4: the bundle and the prekeys are accepted only after a
    // `DeviceList` that lists the device. One refusal per send (ADR 0027 section 2.4).
    let permit = profile.refuse_sending_when_removed()?;
    directory
        .publish_record_proto(RecordKind::IdentityDoc, identity_doc.clone(), permit)
        .await
        .map_err(first_identity_doc_failure)?;
    let permit = profile.refuse_sending_when_removed()?;
    directory
        .publish_record_proto(RecordKind::DeviceList, device_list.clone(), permit)
        .await
        .map_err(first_publication_failure)?;
    let permit = profile.refuse_sending_when_removed()?;
    directory
        .publish_bundle(bundle, permit)
        .await
        .map_err(first_publication_failure)?;
    let permit = profile.refuse_sending_when_removed()?;
    let receipt = directory
        .publish_prekeys(batch.clone(), permit)
        .await
        .map_err(first_publication_failure)?;

    // The read-back compares and takes no bytes out: the first list was just kept, so nothing
    // is observed from it.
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
    profile.finish_first_publication(&node_peer_id, &batch, receipt, clock)?;
    Ok(Published {
        account_id,
        one_time_prekeys_stored: receipt.stored,
        one_time_prekeys_rejected: receipt.rejected,
    })
}

/// The peer id a node address ends in: the one place the address of a first publication is
/// parsed, for the first send and the resend.
///
/// # Errors
/// [`TransportError::InvalidAddress`] when `address` is not a node address.
pub(super) fn addressed_peer_id(address: &str) -> Result<Vec<u8>, TransportError> {
    let (_, peer_id) = check_node_address(address).map_err(|_| TransportError::InvalidAddress)?;
    Ok(peer_id.to_bytes())
}

/// Connects to `address` and refuses a connection that proves another peer id than `peer_id`, the
/// one its address names: the one check of the peer, for the probe and for the connection that
/// sends.
pub(super) async fn connect_to_peer<C: DirectoryConnector>(
    connector: &C,
    address: &str,
    peer_id: &[u8],
) -> Result<DirectoryClient<C::Node>, SdkError> {
    // No list names this device yet, so it proves no account and names the public network.
    let connection = connector
        .connect_directory(NetworkEntry::public(), address)
        .await?;
    check_addressed_peer(&connection.node_peer_id(), peer_id).map_err(TransportError::connect)?;
    Ok(DirectoryClient::new(connection))
}
