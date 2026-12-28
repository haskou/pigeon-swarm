// SPDX-License-Identifier: AGPL-3.0-only
//! The intro nodes of a card are asked at the same time (threat model section 2.1): no request
//! waits for the end of another and none is cut short, so an author who runs two nodes of a card
//! cannot tell from the time between their requests if the client asked a third one in between.
//! What the add returns is decided in the order of the card, whichever node answers first.

use std::time::Duration;

use pigeon_crypto::clock::timeout;
use pigeon_platform::timer::TokioTimer;
use tokio::{sync::Notify, task::yield_now};

use super::{kept_nodes::Known, *};
use crate::messaging_target::KeptNodesChange;

/// How long an add may take before the test takes it for one that never ends.
const NEVER: Duration = Duration::from_secs(5);

/// A mesh whose node at `held` answers no dial until the node at `after` was dialled, and then
/// only at a later poll, when the whole request at `after` has ended.
struct Late {
    mesh: Mesh,
    held: String,
    after: String,
    dialled: Notify,
}

impl Late {
    fn new(mesh: &Mesh, held: u8, after: u8) -> Self {
        Self {
            mesh: mesh.clone(),
            held: address(held),
            after: address(after),
            dialled: Notify::new(),
        }
    }
}

impl DirectoryConnector for Late {
    type Node = <Mesh as DirectoryConnector>::Node;

    async fn connect_directory(
        &self,
        entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<Self::Node, TransportError> {
        if address == self.after {
            self.dialled.notify_one();
        }
        if address == self.held {
            self.dialled.notified().await;
            yield_now().await;
        }
        self.mesh.connect_directory(entry, address).await
    }
}

impl NodeConnector for Late {
    type Own = <Mesh as NodeConnector>::Own;
    type Outbound = <Mesh as NodeConnector>::Outbound;

    async fn connect_own(
        &self,
        network: &crate::NetworkId,
        address: &str,
    ) -> Result<Self::Own, TransportError> {
        self.mesh.connect_own(network, address).await
    }

    async fn connect_outbound(
        &self,
        entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<Self::Outbound, TransportError> {
        self.mesh.connect_outbound(entry, address).await
    }
}

/// The add of `card` over `late`, which must end.
async fn added(scene: &Scene, late: Late, card: &ContactCard) -> Result<AddedContact, SdkError> {
    let messenger = Messenger::new(late, &scene.profile, Arc::new(SystemClock)).unwrap();
    timeout(
        &TokioTimer,
        NEVER,
        messenger.add_contact(&crate::NetworkId::public(), card),
    )
    .await
    .expect("the add ends: no node waits for the answer of another")
}

/// The addresses of the nodes `indexes`.
fn addresses(indexes: &[u8]) -> Vec<String> {
    indexes.iter().map(|index| address(*index)).collect()
}

/// Bob's card with the mailbox node 1 and the intro nodes 2, 3 and 4.
fn card_of(account: &AccountId) -> ContactCard {
    ContactCard::new_crypto(account, &addresses(&[1, 2, 3, 4])).unwrap()
}

/// The nodes that were asked for a device list, the last request of an add, in the order asked.
fn asked_for_a_list(mesh: &Mesh) -> Vec<String> {
    mesh.asks()
        .into_iter()
        .filter_map(|(address, ask)| matches!(ask, Ask::List(_)).then_some(address))
        .collect()
}

#[tokio::test]
async fn the_first_node_of_a_card_may_answer_after_the_last_one_was_asked() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    let mesh: Mesh = Mesh::default();
    for index in [2, 4] {
        serve(&mesh, &address(index), &bob.account_id(), &bob.served);
    }
    mesh.silence(&address(3));

    let added = added(&scene, Late::new(&mesh, 2, 4), &card_of(&bob.account_id()))
        .await
        .unwrap();

    assert_eq!(added.kept_nodes(), KeptNodesChange::Stored);
    assert_eq!(
        kept_nodes::target(&scene, &bob),
        kept_nodes::at_kept(&[2, 4]),
        "in the order of the card, not of the answers"
    );
}

#[tokio::test]
async fn an_answer_or_a_failure_of_one_node_cuts_no_other_one_short() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    let mesh: Mesh = Mesh::default();
    for index in [2, 4] {
        serve(&mesh, &address(index), &bob.account_id(), &bob.served);
    }
    mesh.silence(&address(3));

    added(&scene, Late::new(&mesh, 4, 2), &card_of(&bob.account_id()))
        .await
        .unwrap();

    assert_eq!(asked_for_a_list(&mesh), addresses(&[2, 4]));
}

#[tokio::test]
async fn a_card_of_this_own_account_is_refused_after_every_node_was_asked() {
    let scene = device_of_an_account();
    let own_account = scene.account_id();
    let own_records = Served {
        identity_doc: scene.identity_doc(),
        device_list: scene.list(1, &scene.first_devices()),
    };
    let mesh: Mesh = Mesh::default();
    for index in [3, 4] {
        serve(&mesh, &address(index), &own_account, &own_records);
    }

    let refused = added(&scene, Late::new(&mesh, 4, 3), &card_of(&own_account)).await;

    assert_eq!(
        refused.err(),
        Some(SdkError::OwnListAsContactList),
        "before the refusal of node 2, which holds no record"
    );
    assert_eq!(asked_for_a_list(&mesh), addresses(&[3, 4]));
}

#[tokio::test]
async fn the_error_of_an_add_that_no_node_answers_is_the_first_one_in_the_order_of_the_card() {
    let scene = device_of_an_account();
    let (bob, carol) = (Peer::new(BOB_SEED), Peer::new(CAROL_SEED));
    let mesh: Mesh = Mesh::default();
    mesh.silence(&address(2));
    serve(&mesh, &address(3), &bob.account_id(), &carol.served(1));

    let refused = added(&scene, Late::new(&mesh, 3, 4), &card_of(&bob.account_id())).await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)))
        ),
        "not the silence of node 2, nor the refusal of node 4, which came first: {:?}",
        refused.err()
    );
    nothing_stored(&scene, &[&bob, &carol]);
}
