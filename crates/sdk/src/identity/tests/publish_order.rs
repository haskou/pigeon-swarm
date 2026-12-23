// SPDX-License-Identifier: AGPL-3.0-only
//! The order of a first publication: a probe connection proves the node first, every record is
//! signed and kept after it is closed, so a slow build never holds an idle connection and a node
//! that is lost or is not the peer of its address costs nothing.

use std::sync::{Arc, Mutex};

use super::{DeviceIdentity, TestClock, created_identity, node_at, reopened_profile_at};
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
    prekey_batch::VerifiedPrekeyBatch,
};
use pigeon_proto::directory::{
    DirectoryRequest, DirectoryResponse, ErrorCode as DirectoryErrorCode,
};
use pigeon_store::error::{PrekeyError, StoreError};

use crate::{
    directory::DirectoryClient,
    error::{SdkError, StoreCause, TransportError},
    node_address::ConnectFailure,
    scripted::{Dial, ProvingDirectory, ScriptedDirectories, ScriptedNode},
    test_support::seed::publish_request,
};

fn request_at(index: u8, one_time_prekeys: usize) -> crate::PublishRequest {
    crate::PublishRequest {
        node_address: node_at(index),
        ..publish_request(one_time_prekeys)
    }
}

/// Everything a refused publication must leave untouched: no record, no drawn id, no node and
/// the witness of the creation, so the identity can publish again.
fn assert_nothing_spent(identity: &DeviceIdentity) {
    assert!(identity.published_records().unwrap().is_none());
    assert_eq!(identity.profile.used_prekey_ids().unwrap().len(), 0);
    assert_eq!(identity.profile.stored_node().unwrap(), None);
    assert!(identity.creation.is_some(), "the witness is kept");
    assert!(identity.can_sign_first_records());
}

/// What the profile file held when a connection was opened, read through a second handle of the
/// file: how many connections were open, the ids drawn and whether records were kept.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    connections_open: usize,
    ids_used: usize,
    records_kept: bool,
}

/// An observer that reads the profile file at every connection, through a second handle, and
/// records what it held in `observed`.
fn connection_observer(
    database: std::path::PathBuf,
    seed: String,
    account: AccountId,
    observed: Arc<Mutex<Vec<Seen>>>,
) -> impl Fn(usize) + Send + Sync + 'static {
    move |connections_open| {
        let profile = reopened_profile_at(&database, &seed).unwrap();
        observed.lock().unwrap().push(Seen {
            connections_open,
            ids_used: profile.used_prekey_ids().unwrap().len(),
            records_kept: profile
                .published_records_crypto(&account)
                .unwrap()
                .is_some(),
        });
    }
}

/// The order of the work against the connections: the probe sees nothing drawn and nothing kept,
/// is closed before the records are built, and the connection that sends opens after the ids are
/// claimed and the records kept, with no other connection open.
#[tokio::test]
async fn nothing_is_drawn_signed_or_kept_while_a_connection_is_open() {
    let mut created = created_identity();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let watching = ScriptedDirectories::honest().observed_by(connection_observer(
        created.database_path(),
        created.seed.clone(),
        created.identity.account.account_id().unwrap(),
        Arc::clone(&observed),
    ));

    created
        .identity
        .publish(&watching, &request_at(1, 3), &TestClock)
        .await
        .unwrap();

    assert_eq!(
        *observed.lock().unwrap(),
        [
            Seen {
                connections_open: 0,
                ids_used: 0,
                records_kept: false
            },
            Seen {
                connections_open: 0,
                ids_used: 3,
                records_kept: true
            },
        ],
        "the probe is closed before the work, and the work is done before the second connection"
    );
    assert_eq!(watching.open_connections(), 0);
}

/// A node that was not reached costs nothing: the same identity publishes at another node.
#[tokio::test]
async fn a_node_that_cannot_be_reached_costs_nothing_and_the_identity_publishes_elsewhere() {
    let mut created = created_identity();

    let refused = created
        .identity
        .publish(
            &ScriptedDirectories::new(&[Dial::TimesOut]),
            &request_at(1, 3),
            &TestClock,
        )
        .await;

    assert!(matches!(
        refused,
        Err(SdkError::Transport(TransportError::TimedOut))
    ));
    assert_nothing_spent(&created.identity);
    let published = created
        .identity
        .publish(
            &ScriptedDirectories::honest(),
            &request_at(2, 3),
            &TestClock,
        )
        .await
        .unwrap();
    assert_eq!(published.one_time_prekeys_stored, 3);
}

/// A node that is reached by the probe and lost before the records are sent: the records are
/// signed and kept, and the witness is spent (the state of an interrupted first publication).
#[tokio::test]
async fn a_node_lost_between_the_two_connections_leaves_the_records_kept_and_the_witness_spent() {
    let mut created = created_identity();
    let flaky = ScriptedDirectories::new(&[Dial::Proves, Dial::TimesOut]);

    let refused = created
        .identity
        .publish(&flaky, &request_at(1, 3), &TestClock)
        .await;

    assert!(matches!(
        refused,
        Err(SdkError::Transport(TransportError::TimedOut))
    ));
    assert_eq!(flaky.connections(), 2);
    assert!(created.identity.published_records().unwrap().is_some());
    assert_eq!(created.identity.profile.used_prekey_ids().unwrap().len(), 3);
    assert!(created.identity.creation.is_none(), "the witness is spent");
    assert!(!created.identity.can_sign_first_records());
    assert_eq!(created.identity.profile.stored_node().unwrap(), None);
}

/// A node that refuses the `IdentityDoc` still came after the signature: the records are kept and
/// the witness is spent, so no second publication of this identity can succeed.
#[tokio::test]
async fn a_node_that_refuses_the_identity_doc_leaves_the_witness_spent() {
    let mut created = created_identity();
    let refusing =
        ScriptedNode::answering(vec![DirectoryResponse::error(DirectoryErrorCode::Stale)]);
    let mut directory = DirectoryClient::new(refusing);

    let refused = created
        .identity
        .publish_through(&mut directory, &publish_request(3), &TestClock)
        .await;

    assert!(matches!(refused, Err(SdkError::Transport(_))));
    assert!(created.identity.creation.is_none(), "the witness is spent");
    assert!(!created.identity.can_sign_first_records());
    let again = created
        .identity
        .publish(
            &ScriptedDirectories::honest(),
            &request_at(2, 3),
            &TestClock,
        )
        .await;
    // No second publish of this identity can succeed, at any node.
    assert!(matches!(
        again,
        Err(SdkError::Store(StoreCause(StoreError::Prekey(
            PrekeyError::PrivatePrekeysAlreadyHeld
        ))))
    ));
}

#[tokio::test]
async fn a_node_address_that_names_no_peer_signs_and_keeps_nothing() {
    let mut created = created_identity();
    let request = crate::PublishRequest {
        node_address: "/ip4/10.0.0.1/tcp/4001".to_owned(),
        ..publish_request(3)
    };

    let published = created
        .identity
        .publish(&ScriptedDirectories::honest(), &request, &TestClock)
        .await;

    assert!(matches!(
        published,
        Err(SdkError::Transport(TransportError::InvalidAddress))
    ));
    assert_nothing_spent(&created.identity);
}

/// The state that a refused publication carries: `None` unless it is a connect failure that the
/// adapter or the SDK told apart.
fn connect_state<T>(published: Result<T, SdkError>) -> Option<ConnectFailure> {
    if let Err(SdkError::Transport(error)) = published {
        ConnectFailure::of(&error)
    } else {
        None
    }
}

#[tokio::test]
async fn a_node_that_proves_another_peer_than_its_address_gets_no_request_and_costs_nothing() {
    let mut created = created_identity();
    let impostor = ScriptedDirectories::new(&[Dial::ProvesAnother]);

    let published = created
        .identity
        .publish(&impostor, &request_at(1, 3), &TestClock)
        .await;

    assert_eq!(
        connect_state(published),
        Some(ConnectFailure::NodeIdChanged)
    );
    assert_eq!(impostor.requests(), 0, "no request left");
    assert_nothing_spent(&created.identity);
}

/// The connection that sends proves the peer id of the address again: a node that passes the probe
/// and is replaced by another on the second dial gets no request. The records are kept and the
/// witness is spent, as for a node lost between the two connections.
#[tokio::test]
async fn a_node_that_proves_another_peer_on_the_second_connection_gets_no_request() {
    let mut created = created_identity();
    let connector = ScriptedDirectories::new(&[Dial::Proves, Dial::ProvesAnother]);

    let published = created
        .identity
        .publish(&connector, &request_at(1, 3), &TestClock)
        .await;

    assert_eq!(
        connect_state(published),
        Some(ConnectFailure::NodeIdChanged)
    );
    assert_eq!(connector.connections(), 2);
    assert_eq!(connector.requests(), 0, "no request left");
    assert!(created.identity.published_records().unwrap().is_some());
    assert_eq!(created.identity.profile.used_prekey_ids().unwrap().len(), 3);
    assert!(created.identity.creation.is_none(), "the witness is spent");
    assert_eq!(created.identity.profile.stored_node().unwrap(), None);
}

/// The batch of a publication through a node is signed for the peer id that node proves.
#[tokio::test]
async fn publish_through_signs_the_batch_for_the_peer_id_of_its_connection() {
    let mut created = created_identity();
    let mut directory =
        DirectoryClient::new(ProvingDirectory::proving(b"the connected node".to_vec()));

    created
        .identity
        .publish_through(&mut directory, &publish_request(3), &TestClock)
        .await
        .unwrap();

    let node = directory.into_node();
    let [
        DirectoryRequest::PublishRecord { record: doc, .. },
        DirectoryRequest::PublishRecord { record: list, .. },
        ..,
        DirectoryRequest::PublishPrekeys(batch),
        _,
        _,
    ] = node.inner.requests.as_slice()
    else {
        panic!("unexpected requests: {:?}", node.inner.requests);
    };
    let account_id = created.identity.account.account_id().unwrap();
    let doc = VerifiedIdentityDoc::verify(doc, &account_id, None, None).unwrap();
    let list = VerifiedDeviceList::verify(list, doc.keys(), None).unwrap();
    let device = list.active_device(DeviceId::new(1).unwrap()).unwrap();
    assert!(VerifiedPrekeyBatch::verify_signature(batch, b"the connected node", &device).is_ok());
    assert!(VerifiedPrekeyBatch::verify_signature(batch, b"another node", &device).is_err());
}
