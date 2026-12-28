// SPDX-License-Identifier: AGPL-3.0-only
//! Typed calls of `/pigeon/directory/0` over a [`DirectoryNode`] connection
//! (ADR 0014 section 2.2): publish an identity record, a device bundle or a
//! batch of one-time prekeys, fetch a record, and fetch a device bundle.
//!
//! The client is the only way to a node's directory: [`DirectoryNode::request`]
//! takes a [`ViaClient`], which only [`DirectoryClient`] makes, so the
//! publications go through the calls here, which take a [`SendPermit`] (ADR
//! 0027 section 2.4), and a `DeviceList` is fetched only as a
//! [`ServedDeviceList`] (ADR 0027 section 2.2).
//!
//! A refusal of the node (`ErrorResponse`) becomes
//! [`TransportError::DirectoryRefused`]; an answer of the wrong kind becomes
//! [`TransportError::UnexpectedResponse`]. The client reads no key and checks
//! no signature: the records are signed by `pigeon-core` before they get here,
//! and the node verifies them (ADR 0014 section 2.5). [`account_at_node`] is
//! no call of the client: it opens a connection of its own, asks one node for
//! the `IdentityDoc` of an account and verifies what it is served.

use std::marker::PhantomData;

use pigeon_proto::directory::{DeviceBundle, OneTimePrekey, PrekeyBatch};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_proto::identity_records::NetworkId;

use crate::identifiers::RecordKind as SdkRecordKind;
use crate::{
    error::TransportError,
    mailbox_vault::SendPermit,
    port::{DirectoryConnector, DirectoryNode},
    profile::capability::NetworkEntry,
};

mod account_at_node;
pub(crate) mod claim;
mod handles;
pub(crate) mod if_held;
mod own_account;
mod served_list;

pub use account_at_node::{AccountAtNode, account_at_node};
pub use handles::NetworkDirectory;
pub use own_account::OwnAccount;
pub use served_list::{ObservedOwnList, ServedDeviceList};

/// The records [`DirectoryClient::fetch_record`] reads. A `DeviceList` is not
/// one of them: it is fetched by [`DirectoryClient::fetch_device_list`], as a
/// [`ServedDeviceList`] whose bytes leave only by its exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FetchKind {
    /// The `IdentityDoc` of an account.
    IdentityDoc,
    /// The `Profile` record of an account.
    Profile,
}

impl FetchKind {
    /// The kind of record that the request names.
    const fn record_kind(self) -> RecordKind {
        match self {
            Self::IdentityDoc => RecordKind::IdentityDoc,
            Self::Profile => RecordKind::Profile,
        }
    }
}

/// The proof that a directory request comes from a [`DirectoryClient`]: the
/// one argument of [`DirectoryNode::request`] that no other code can make, so
/// no hand-built `PublishRecord` or `FetchRecord` reaches a node past the typed
/// calls and their permits (ADR 0027 section 2.2). A double of the node
/// forwards the one it got.
pub struct ViaClient {
    /// Private: only [`DirectoryClient`] makes the value.
    client: PhantomData<()>,
}

impl ViaClient {
    /// A value for a unit test that drives a double of the node directly. It
    /// does not exist outside the tests of this crate.
    #[cfg(test)]
    pub(crate) const fn for_test() -> Self {
        Self {
            client: PhantomData,
        }
    }
}

/// What the node reports about a batch of one-time prekeys it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PrekeyReceipt {
    /// Keys now in the pool of the device on this node.
    pub(crate) stored: u32,
    /// Keys of the batch that the node did not add.
    pub(crate) rejected: u32,
}

/// What `FetchBundle` gave: the stored bundle and, only if the node handed one
/// out, a one-time prekey. Neither is verified here: `crate::peer` checks both
/// against the signed records of the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FetchedBundle {
    /// The static part of the device bundle, as the node stored it.
    pub(crate) bundle: DeviceBundle,
    /// The one-time prekey the node handed out and removed from its pool, or
    /// `None` (every reason for none looks the same, ADR 0014 section 2.11).
    pub(crate) one_time_prekey: Option<OneTimePrekey>,
}

/// The directory of one node, reached through `N`.
pub struct DirectoryClient<N: DirectoryNode> {
    node: N,
    asking: Asking,
    /// The network of the connection, when the code that opened it named one: the own list that
    /// the node takes or serves says what that network knows (ADR 0025 section 10).
    network: Option<NetworkId>,
}

/// What a call does with the request that a dropped call left out.
#[derive(Clone, Copy)]
enum Asking {
    /// Nothing is left out: every call asks anew.
    Anew,
    /// A call with an equal request goes on with it.
    GoesOn,
}

impl<N: DirectoryNode> DirectoryClient<N> {
    /// Wraps an open connection whose network is not told: what its node takes or serves ends no
    /// wait of a network for a revocation ([`DirectoryClient::connect`] tells it).
    pub const fn new(node: N) -> Self {
        Self {
            node,
            asking: Asking::Anew,
            network: None,
        }
    }

    /// Connects to the directory of the node at `address` in the network of `entry`, and tells the
    /// client that network.
    ///
    /// # Errors
    /// [`TransportError`] when the connection cannot be opened there.
    pub async fn connect<C: DirectoryConnector<Node = N>>(
        connector: &C,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> Result<Self, TransportError> {
        let network = entry.network().as_proto().clone();
        let node = connector.connect_directory(entry, address).await?;
        Ok(Self {
            node,
            asking: Asking::Anew,
            network: Some(network),
        })
    }

    /// The client of a receiver, whose calls are dropped at the end of each window of the
    /// program: an equal request goes on with the one that was left out
    /// ([`DirectoryNode::request_on`]).
    pub(crate) fn for_receiver(mut self) -> Self {
        self.asking = Asking::GoesOn;
        self
    }

    /// The network of the connection, when the code that opened it told it.
    pub(crate) const fn network(&self) -> Option<&NetworkId> {
        self.network.as_ref()
    }

    /// Whether the connection is over for good ([`DirectoryNode::is_spent`]).
    pub(crate) fn connection_is_spent(&self) -> bool {
        self.node.is_spent()
    }

    /// Forgets the request that a dropped call left out.
    pub(crate) fn forget_left_out(&mut self) {
        self.node.forget_request();
    }

    /// The connection, for a test that inspects what it received.
    #[cfg(test)]
    pub(crate) fn into_node(self) -> N {
        self.node
    }

    /// The connection, borrowed: a test that counts the requests a send made
    /// and goes on using the directory.
    #[cfg(test)]
    pub(crate) const fn node(&self) -> &N {
        &self.node
    }

    /// The connection, borrowed mutably: a test that changes what a double of
    /// the node serves between two requests.
    #[cfg(test)]
    pub(crate) const fn node_mut(&mut self) -> &mut N {
        &mut self.node
    }

    /// The bytes of the peer id of the node, as the handshake proved it: the
    /// id a prekey batch is signed for.
    pub fn node_peer_id(&self) -> Vec<u8> {
        self.node.node_peer_id()
    }

    /// Sends `request`; an `ErrorResponse` becomes an error. The one place a
    /// [`ViaClient`] is made.
    async fn send(
        &mut self,
        request: DirectoryRequest,
    ) -> Result<DirectoryResponse, TransportError> {
        let via = ViaClient {
            client: PhantomData,
        };
        let answered = match self.asking {
            Asking::Anew => self.node.request(request, &via).await?,
            Asking::GoesOn => self.node.request_on(request, &via).await?,
        };
        match answered {
            DirectoryResponse::Error { code, current } => {
                Err(TransportError::DirectoryRefused { code, current })
            }
            response => Ok(response),
        }
    }

    /// Publishes a signed `IdentityDoc`, `DeviceList` or `Profile`; returns the
    /// version the node now stores. `_permit`, the removed-state refusal of
    /// this device (ADR 0027 section 2.4), is spent by this one publication.
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it.
    pub(crate) async fn publish_record_proto(
        &mut self,
        kind: RecordKind,
        record: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> Result<u64, TransportError> {
        match self
            .send(DirectoryRequest::PublishRecord { kind, record })
            .await?
        {
            DirectoryResponse::PublishRecord { version } => Ok(version),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    /// Publishes a signed `IdentityDoc`, `DeviceList` or `Profile`; returns the
    /// version the node now stores. `permit`, the removed-state refusal of this
    /// device (ADR 0027 section 2.4), is spent by this one publication.
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it.
    pub async fn publish_record(
        &mut self,
        kind: SdkRecordKind,
        record: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> Result<u64, TransportError> {
        self.publish_record_proto(kind.to_proto(), record, permit)
            .await
    }

    /// Fetches the stored bytes of the record of `kind` of `account_id`.
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it (for
    /// example `NotFound`).
    pub async fn fetch_record(
        &mut self,
        kind: FetchKind,
        account_id: [u8; 32],
    ) -> Result<Vec<u8>, TransportError> {
        self.fetch_stored(kind.record_kind(), account_id).await
    }

    /// Fetches the `DeviceList` of `account_id` as the node serves it. Its
    /// bytes leave the [`ServedDeviceList`] only by an exit that names whose
    /// list it is, and an own list only through the observation step (ADR 0027
    /// section 2.2).
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it (for
    /// example `NotFound`).
    pub async fn fetch_device_list(
        &mut self,
        account_id: [u8; 32],
    ) -> Result<ServedDeviceList, TransportError> {
        let bytes = self
            .fetch_stored(RecordKind::DeviceList, account_id)
            .await?;
        Ok(ServedDeviceList::served(
            account_id,
            bytes,
            self.network.clone(),
        ))
    }

    /// The stored bytes of the record of `kind` of `account_id`.
    async fn fetch_stored(
        &mut self,
        kind: RecordKind,
        account_id: [u8; 32],
    ) -> Result<Vec<u8>, TransportError> {
        match self
            .send(DirectoryRequest::FetchRecord { kind, account_id })
            .await?
        {
            DirectoryResponse::FetchRecord { record } => Ok(record),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    /// Publishes a signed device bundle; returns the version the node now
    /// stores. `_permit` is spent by this one publication.
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it.
    pub(crate) async fn publish_bundle(
        &mut self,
        bundle: DeviceBundle,
        _permit: SendPermit<'_>,
    ) -> Result<u64, TransportError> {
        match self
            .send(DirectoryRequest::PublishBundle(Box::new(bundle)))
            .await?
        {
            DirectoryResponse::PublishBundle { version } => Ok(version),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    /// Fetches the bundle of `device_id` of `account_id` and **consumes** one
    /// of its one-time prekeys on the node (ADR 0014 sections 2.6 and 2.7): a
    /// second call hands out another key, and a key that is fetched and not
    /// used is lost. Call it only when a session with that device is about to
    /// start, and not to look at a contact.
    ///
    /// The answer is unverified. Check the signed records first, the
    /// `IdentityDoc` with `VerifiedIdentityDoc::verify` and the `DeviceList`
    /// under its keys with `VerifiedDeviceList::verify`, and fetch the bundle
    /// last, for the device the list names as active, then check it with
    /// `VerifiedDeviceBundle::verify` (all in `pigeon-crypto`): a record that
    /// fails then costs no prekey. For a contact, resolve through
    /// `Profile::accept_contact` or the send path of the profile, which run the
    /// contact rules and mark an identity change (spec section 3.2,
    /// "Verification"); these steps alone mark nothing.
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it (for
    /// example `NotFound` or `Invalid`).
    pub(crate) async fn fetch_bundle(
        &mut self,
        account_id: [u8; 32],
        device_id: u8,
    ) -> Result<FetchedBundle, TransportError> {
        match self
            .send(DirectoryRequest::FetchBundle {
                account_id,
                device_id,
            })
            .await?
        {
            DirectoryResponse::FetchBundle {
                bundle,
                one_time_prekey,
            } => Ok(FetchedBundle {
                bundle: *bundle,
                one_time_prekey,
            }),
            _ => Err(TransportError::UnexpectedResponse),
        }
    }

    /// Publishes a signed batch of one-time prekeys for this node. `_permit` is
    /// spent by this one publication.
    ///
    /// # Errors
    /// [`TransportError`] when the request fails or the node refuses it.
    pub(crate) async fn publish_prekeys(
        &mut self,
        batch: PrekeyBatch,
        _permit: SendPermit<'_>,
    ) -> Result<PrekeyReceipt, TransportError> {
        match self
            .send(DirectoryRequest::PublishPrekeys(Box::new(batch)))
            .await?
        {
            DirectoryResponse::PublishPrekeys { stored, rejected } => {
                Ok(PrekeyReceipt { stored, rejected })
            }
            _ => Err(TransportError::UnexpectedResponse),
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_proto::directory::ErrorCode;

    use super::*;
    use crate::scripted::ScriptedNode;

    #[tokio::test]
    async fn a_published_record_reports_the_stored_version() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::PublishRecord { version: 3 }]);
        let mut client = DirectoryClient::new(node);
        let version = client
            .publish_record_proto(
                RecordKind::IdentityDoc,
                vec![1, 2, 3],
                SendPermit::for_test(),
            )
            .await
            .unwrap();
        assert_eq!(version, 3);
        assert_eq!(
            client.into_node().requests,
            vec![DirectoryRequest::PublishRecord {
                kind: RecordKind::IdentityDoc,
                record: vec![1, 2, 3],
            }]
        );
    }

    #[tokio::test]
    async fn a_record_of_the_sdk_kind_is_published_as_the_same_wire_kind_and_reports_the_version() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::PublishRecord { version: 5 }]);
        let mut client = DirectoryClient::new(node);
        let version = client
            .publish_record(
                SdkRecordKind::DeviceList,
                vec![4, 5],
                SendPermit::for_test(),
            )
            .await
            .unwrap();
        assert_eq!(version, 5);
        assert_eq!(
            client.into_node().requests,
            vec![DirectoryRequest::PublishRecord {
                kind: RecordKind::DeviceList,
                record: vec![4, 5],
            }]
        );
    }

    #[tokio::test]
    async fn a_refusal_of_the_node_is_an_error_that_names_the_code() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::error(
            ErrorCode::RegistrationClosed,
        )]);
        let mut client = DirectoryClient::new(node);
        let error = client
            .publish_record_proto(RecordKind::IdentityDoc, vec![1], SendPermit::for_test())
            .await
            .unwrap_err();
        assert_eq!(
            error,
            TransportError::DirectoryRefused {
                code: ErrorCode::RegistrationClosed,
                current: None
            }
        );
    }

    #[tokio::test]
    async fn a_stale_refusal_carries_the_floor_of_the_node() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::stale(4)]);
        let mut client = DirectoryClient::new(node);
        let error = client
            .publish_record_proto(RecordKind::DeviceList, vec![1], SendPermit::for_test())
            .await
            .unwrap_err();
        assert_eq!(
            error,
            TransportError::DirectoryRefused {
                code: ErrorCode::Stale,
                current: Some(4)
            }
        );
    }

    #[tokio::test]
    async fn an_answer_of_the_wrong_kind_is_unexpected() {
        let node =
            ScriptedNode::answering(vec![DirectoryResponse::FetchRecord { record: vec![9] }]);
        let mut client = DirectoryClient::new(node);
        let error = client
            .publish_record_proto(RecordKind::IdentityDoc, vec![1], SendPermit::for_test())
            .await
            .unwrap_err();
        assert_eq!(error, TransportError::UnexpectedResponse);
    }

    #[tokio::test]
    async fn a_fetched_record_is_returned_as_the_node_stored_it() {
        let node =
            ScriptedNode::answering(vec![DirectoryResponse::FetchRecord { record: vec![5, 6] }]);
        let mut client = DirectoryClient::new(node);
        let record = client
            .fetch_record(FetchKind::IdentityDoc, [8; 32])
            .await
            .unwrap();
        assert_eq!(record, vec![5, 6]);
        assert_eq!(
            client.into_node().requests,
            vec![DirectoryRequest::FetchRecord {
                kind: RecordKind::IdentityDoc,
                account_id: [8; 32],
            }]
        );
    }

    #[tokio::test]
    async fn a_fetched_device_list_is_served_as_the_node_stored_it_for_the_asked_account() {
        let node =
            ScriptedNode::answering(vec![DirectoryResponse::FetchRecord { record: vec![5, 6] }]);
        let mut client = DirectoryClient::new(node);
        let served = client.fetch_device_list([8; 32]).await.unwrap();
        assert!(served.is(&[5, 6]));
        assert_eq!(
            client.into_node().requests,
            vec![DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                account_id: [8; 32],
            }]
        );
    }

    fn stored_bundle() -> DeviceBundle {
        use pigeon_proto::directory::{KyberPrekey, SignedPrekey};
        let mut kyber_key = Box::new([0_u8; pigeon_proto::directory::limits::KYBER_PREKEY_BYTES]);
        kyber_key[0] = 0x0A;
        DeviceBundle {
            account_id: [3; 32],
            device_id: 2,
            version: 5,
            registration_id: 9,
            identity_public_key: [4; 33],
            device_auth_public_key: [5; 33],
            signed_prekey: SignedPrekey {
                id: 1,
                public_key: [6; 33],
                signature: [7; 64],
            },
            kyber_prekey: KyberPrekey {
                id: 2,
                public_key: kyber_key,
                signature: [8; 64],
            },
            signature: [9; 64],
        }
    }

    #[tokio::test]
    async fn a_fetched_bundle_is_returned_with_its_one_time_prekey_for_the_asked_device() {
        let one_time = OneTimePrekey {
            id: 11,
            public_key: [2; 33],
        };
        let node = ScriptedNode::answering(vec![DirectoryResponse::FetchBundle {
            bundle: Box::new(stored_bundle()),
            one_time_prekey: Some(one_time),
        }]);
        let mut client = DirectoryClient::new(node);
        let fetched = client.fetch_bundle([3; 32], 2).await.unwrap();
        assert_eq!(fetched.bundle, stored_bundle());
        assert_eq!(fetched.one_time_prekey, Some(one_time));
        assert_eq!(
            client.into_node().requests,
            vec![DirectoryRequest::FetchBundle {
                account_id: [3; 32],
                device_id: 2,
            }]
        );
    }

    #[tokio::test]
    async fn a_fetched_bundle_may_come_without_a_one_time_prekey() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::FetchBundle {
            bundle: Box::new(stored_bundle()),
            one_time_prekey: None,
        }]);
        let fetched = DirectoryClient::new(node)
            .fetch_bundle([3; 32], 2)
            .await
            .unwrap();
        assert_eq!(fetched.one_time_prekey, None);
    }

    #[tokio::test]
    async fn a_missing_bundle_is_a_refusal_that_names_not_found() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::error(ErrorCode::NotFound)]);
        let error = DirectoryClient::new(node)
            .fetch_bundle([3; 32], 2)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            TransportError::DirectoryRefused {
                code: ErrorCode::NotFound,
                current: None
            }
        );
    }

    #[tokio::test]
    async fn an_answer_of_the_wrong_kind_to_a_bundle_request_is_unexpected() {
        let node = ScriptedNode::answering(vec![DirectoryResponse::PublishBundle { version: 1 }]);
        let error = DirectoryClient::new(node)
            .fetch_bundle([3; 32], 2)
            .await
            .unwrap_err();
        assert_eq!(error, TransportError::UnexpectedResponse);
    }

    #[tokio::test]
    async fn the_client_names_the_node_peer_id_of_its_connection() {
        let client = DirectoryClient::new(ScriptedNode::answering(Vec::new()));
        assert_eq!(client.node_peer_id(), b"scripted node".to_vec());
    }
}
