// SPDX-License-Identifier: AGPL-3.0-only
//! What a connection sends to enter a private network, and what it does when that fails or the
//! connection is lost (ADR 0021 section 2.14, ADR 0038 section 2.1, ADR 0039 section 2.1). The
//! node is a scripted one, for the real one says nothing about what it was sent; the profiles,
//! the keys and the proofs are real.
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "the helpers of this test module are not test functions, and a set-up that fails must stop the test"
)]

use std::{pin::pin, time::Duration};

use libp2p::futures::future::{Either, select};
use pigeon_crypto::{
    account::ACCOUNT_ID_LEN, clock::timeout, network_access_proof::AccessConnection,
};
use pigeon_libp2p_client::directory_node::Libp2pDirectoryNode;
use pigeon_platform::{clock::SystemClock, timer::TokioTimer};
use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;
use pigeon_sdk::{
    NetworkId,
    directory::{DirectoryClient, FetchKind},
    error::TransportError,
    port::{
        DirectoryConnector as _, DirectoryNode as _, IntroNode as _, LinkingConnector as _,
        NodeConnector as _, OwnMailboxNode as _,
    },
};

use self::node::{Did, LIMIT, PrivateNode, Script};
use crate::support::{TestProfile, connector, networks};

mod access_list;
mod node;

fn private() -> ProtoNetworkId {
    ProtoNetworkId::new(b"n1".to_vec()).unwrap()
}

fn named() -> NetworkId {
    NetworkId::new(b"n1".to_vec()).unwrap()
}

/// The longest that a node which answers everything makes a client wait for the entry of its
/// connection, once the node holds the first request of it.
const ENTRY: Duration = Duration::from_secs(2);

/// Waits for `connecting`, which must end long before the limit of the client itself (30 s).
async fn soon<T>(connecting: impl Future<Output = T>) -> T {
    timeout(&TokioTimer, LIMIT, connecting)
        .await
        .expect("the connection is still waiting for its entry")
}

/// A connection of `kind` to `address` in the private network; it is dropped with the answer.
async fn connect(kind: Kind, profile: &TestProfile, address: &str) -> Result<(), TransportError> {
    let entry = || profile.network_entry(&named()).unwrap();
    let connector = connector();
    match kind {
        Kind::Own => connector.connect_own(&named(), address).await.map(drop),
        Kind::Linking => connector.connect_linking(&named(), address).await.map(drop),
        Kind::Outbound => connector.connect_outbound(entry(), address).await.map(drop),
        Kind::Directory => connector
            .connect_directory(entry(), address)
            .await
            .map(drop),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Own,
    Linking,
    Outbound,
    Directory,
}

const KINDS: [Kind; 4] = [Kind::Own, Kind::Linking, Kind::Outbound, Kind::Directory];

impl Kind {
    /// Whether the connection names the account.
    fn proves(self) -> bool {
        matches!(self, Self::Outbound | Self::Directory)
    }
}

/// The directory of `address` in the private network, on a connection that proved the account.
async fn directory(profile: &TestProfile, address: &str) -> DirectoryClient<Libp2pDirectoryNode> {
    let entry = profile.network_entry(&named()).unwrap();
    let node = soon(connector().connect_directory(entry, address)).await;
    DirectoryClient::new(node.unwrap())
}

async fn ask(
    directory: &mut DirectoryClient<Libp2pDirectoryNode>,
) -> Result<Vec<u8>, TransportError> {
    let kind = FetchKind::IdentityDoc;
    directory.fetch_record(kind, [7; ACCOUNT_ID_LEN]).await
}

#[tokio::test]
async fn a_connection_opens_its_network_first_and_only_a_named_one_proves_the_account() {
    let profile = TestProfile::new();
    let signer = profile.network_entry(&named()).unwrap().into_signer();
    let account = *signer.unwrap().account_id().as_bytes();
    for kind in KINDS {
        let node = PrivateNode::start(Script::Answers).await;

        let connecting = pin!(connect(kind, &profile, node.address()));
        let opened = pin!(node.until_done(1));
        let connected = match select(connecting, opened).await {
            Either::Left((connected, _)) => connected,
            Either::Right(((), connecting)) => timeout(&TokioTimer, ENTRY, connecting)
                .await
                .unwrap_or_else(|_| panic!("{kind:?} does not take the answer of the node")),
        };
        connected.unwrap();

        node.until_done(if kind.proves() { 4 } else { 2 }).await;
        let mut log = node.log();
        assert_eq!(log.pop().map(|(_, did)| did), Some(Did::Close), "{kind:?}");
        assert_eq!(log[0].1, Did::Open(private()), "{kind:?}");
        if !kind.proves() {
            assert_eq!(log.len(), 1, "{kind:?} names no account");
            continue;
        }
        assert_eq!(log.len(), 3, "{kind:?}");
        assert_eq!(log[1].1, Did::AskAccessChallenge(account), "{kind:?}");
        let (client, Did::Prove(proof)) = &log[2] else {
            panic!("{kind:?}: a proof was due: {log:?}");
        };
        assert_eq!(proof.nonce, PrivateNode::nonce());
        let connection = AccessConnection {
            network_id: &private(),
            node_peer_id: &node.peer().to_bytes(),
            client_peer_id: &client.to_bytes(),
        };
        let proven = connection.verify(proof).unwrap();
        assert_eq!(*proven.account_id(), account);
    }
}

#[tokio::test]
async fn a_connection_to_the_public_network_begins_with_its_first_request() {
    let node = PrivateNode::start(Script::Answers).await;
    let mailbox = TestProfile::new()
        .create_mailbox_for_test(&networks::network(), &SystemClock)
        .unwrap();

    let mut own = crate::support::connect_own(node.address()).await.unwrap();
    assert!(own.fetch(mailbox.mailbox_key()).await.is_err());
    let directory = crate::support::connect_directory(node.address()).await;
    let mut directory = DirectoryClient::new(directory.unwrap());
    assert!(ask(&mut directory).await.is_err());

    let done = node.done();
    assert!(done.len() >= 2);
    assert!(done.iter().all(|did| *did == Did::Ask), "{done:?}");
}

/// The clock of the client is moved past its limit once the node holds the request, so the test
/// does not wait for it.
#[tokio::test]
async fn a_connection_whose_network_gets_no_answer_is_closed_with_nothing_more_sent() {
    let profile = TestProfile::new();
    for kind in KINDS {
        let node = PrivateNode::start(Script::IsSilent).await;
        let past_the_limit = async {
            node.until_done(1).await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(31)).await;
            tokio::time::resume();
        };

        let (connected, ()) = tokio::join!(connect(kind, &profile, node.address()), past_the_limit);

        assert!(
            matches!(connected, Err(TransportError::TimedOut)),
            "{kind:?}: {connected:?}"
        );
        node.until_done(2).await;
        assert_eq!(node.done(), [Did::Open(private()), Did::Close], "{kind:?}");
    }
}

#[tokio::test]
async fn a_connection_whose_network_or_proof_is_refused_is_closed_with_nothing_more_sent() {
    let profile = TestProfile::new();
    for (script, kinds, sent) in [
        (Script::RefusesTheNetwork, &KINDS[..], 1),
        (Script::RefusesTheProof, &KINDS[2..], 3),
    ] {
        for kind in kinds {
            let node = PrivateNode::start(script).await;

            let connected = soon(connect(*kind, &profile, node.address())).await;

            assert!(connected.is_err(), "{script:?}, {kind:?}");
            node.until_done(sent + 1).await;
            let done = node.done();
            assert_eq!(done.len(), sent + 1, "{script:?}, {kind:?}: {done:?}");
            assert!(!done.contains(&Did::Ask));
            assert_eq!(done.last(), Some(&Did::Close));
        }
    }
}

/// The address names a node that is not the one that answers there.
#[tokio::test]
async fn another_node_at_the_address_gets_neither_the_network_nor_a_proof() {
    let profile = TestProfile::new();
    let (there, expected) = (
        PrivateNode::start(Script::Answers).await,
        PrivateNode::start(Script::Answers).await,
    );
    let (place, _) = there.address().split_once("/p2p/").unwrap();
    let address = format!("{place}/p2p/{}", expected.peer());
    crate::support::type_node(&address);
    for kind in KINDS {
        let connected = soon(connect(kind, &profile, &address)).await;

        assert!(connected.is_err(), "{kind:?}");
    }
    // The first thing that a client sent would be in the log before this one.
    soon(connect(Kind::Own, &profile, there.address()))
        .await
        .unwrap();
    there.until_done(2).await;
    let sent: Vec<Did> = there
        .done()
        .into_iter()
        .filter(|did| *did != Did::Close)
        .collect();
    assert_eq!(sent, [Did::Open(private())]);
    assert_eq!(expected.done(), []);
}

#[tokio::test]
async fn a_lost_connection_that_names_no_account_opens_its_network_again_before_a_request() {
    let node = PrivateNode::start(Script::Answers).await;
    let profile = TestProfile::new();
    let mailbox = profile
        .create_mailbox_for_test(&networks::network(), &SystemClock)
        .unwrap();
    let mut own = soon(connector().connect_own(&named(), node.address()))
        .await
        .unwrap();
    node.close_connections().await;

    let refused = soon(own.fetch(mailbox.mailbox_key())).await;

    assert!(
        matches!(refused, Err(TransportError::Rejected(_))),
        "{refused:?}"
    );
    let log = node.log();
    assert_eq!(log[0].1, Did::Open(private()));
    assert_eq!(log[1], (log[0].0, Did::Close));
    assert_eq!(log[2].1, Did::Open(private()), "the network again");
    assert_ne!(log[2].0, log[0].0, "with a new identity");
    assert!(log.len() > 3);
    for asked in &log[3..] {
        assert_eq!(*asked, (log[2].0, Did::Ask));
    }
}

#[tokio::test]
async fn a_lost_connection_that_proved_the_account_dials_no_more_and_the_next_one_proves_it_anew() {
    let node = PrivateNode::start(Script::Answers).await;
    let profile = TestProfile::new();
    let entry = profile.network_entry(&named()).unwrap();
    let reader = soon(connector().connect_directory(entry, node.address()))
        .await
        .unwrap();
    let entry = profile.network_entry(&named()).unwrap();
    let outbound = soon(connector().connect_outbound(entry, node.address()))
        .await
        .unwrap();
    assert!(!outbound.is_spent() && !reader.is_spent());
    node.close_connections().await;
    node.until_done(8).await;

    assert!(outbound.is_spent() && reader.is_spent());
    let mut lost = DirectoryClient::new(reader);
    for _ in 0..2 {
        assert!(ask(&mut lost).await.is_err());
    }
    assert_eq!(node.done().len(), 8, "no dial and no request");

    let mut next = directory(&profile, node.address()).await;
    assert!(matches!(
        ask(&mut next).await,
        Err(TransportError::DirectoryRefused { .. })
    ));
    let log = node.log();
    let client = log[8].0;
    assert!(
        log[..8].iter().all(|(other, _)| *other != client),
        "a new identity"
    );
    let proofs: Vec<&Did> = log
        .iter()
        .map(|(_, did)| did)
        .filter(|did| matches!(did, Did::Prove(_)))
        .collect();
    assert_eq!(proofs.len(), 3);
    assert_ne!(proofs[2], proofs[0], "a proof of its own");
    assert_eq!(log.last(), Some(&(client, Did::Ask)));
}

#[tokio::test]
async fn a_request_that_is_out_when_a_proven_connection_is_lost_is_not_sent_again() {
    let node = PrivateNode::start(Script::ClosesOnARequest).await;
    let profile = TestProfile::new();
    let mut directory = directory(&profile, node.address()).await;

    let lost = ask(&mut directory).await;

    assert!(lost.is_err());
    assert!(ask(&mut directory).await.is_err());
    node.until_done(5).await;
    let done = node.done();
    assert_eq!(done.len(), 5, "{done:?}");
    assert_eq!(done[3..], [Did::Ask, Did::Close]);
}
