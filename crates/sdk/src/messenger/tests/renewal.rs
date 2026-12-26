// SPDX-License-Identifier: AGPL-3.0-only
//! A receiver whose connections that proved the account are lost (ADR 0021 section 2.14): it opens
//! another one for the next request that needs it, in the same network and with a proof of its own,
//! and a removed device opens none.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use pigeon_crypto::clock::timeout;
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, PrekeyBatch};

use crate::{
    error::SdkError,
    faulty::{Connection, FaultPlan, Faulty, Op, Rule},
    identifiers::NetworkId,
    messenger::{
        Messenger, Receiver,
        rotation_run::tests::scene::{NAMED_NODE, Scene, two_node_roles},
    },
    port::NodeConnector,
    profile::pending_publication::{is_marked_resent, plant_published_node, retired_ids},
    test_support::mesh::{Dialled, Join, Mesh, NODE_PEER_ID},
};

const PRIVATE: &[u8] = b"n1";

fn named(network: &[u8]) -> NetworkId {
    NetworkId::new(network.to_vec()).unwrap()
}

/// A connection to the class N node in the private network that proves the account.
fn proven(dialled: Dialled) -> Join {
    Join {
        dialled,
        network: named(PRIVATE),
        proves: true,
        address: NAMED_NODE.to_owned(),
    }
}

type Inbox<'scene> =
    Receiver<'scene, <Mesh as NodeConnector>::Own, <Mesh as NodeConnector>::Outbound>;

/// The inbox in the private network.
async fn inbox_of<'scene>(messenger: &Messenger<'scene, Mesh>) -> Inbox<'scene> {
    messenger
        .publish_inbox(&named(PRIVATE), &two_node_roles())
        .await
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_lost_connection_of_the_intro_queue_is_opened_again_once_with_a_proof_of_its_own() {
    let scene = Scene::new(PRIVATE, &[]);
    let messenger = scene.messenger();
    let mut inbox = inbox_of(&messenger).await;
    assert!(inbox.poll().await.unwrap().is_none());
    scene.mesh.forget_joins();
    scene.mesh.lose_proven_connections();

    for _ in 0..3 {
        assert!(inbox.poll().await.unwrap().is_none());
    }

    assert_eq!(scene.mesh.joins(), [proven(Dialled::Outbound)]);
}

#[tokio::test(start_paused = true)]
async fn a_lost_directory_connection_is_opened_again_for_the_next_work_only() {
    let scene = Scene::new(PRIVATE, &[]);
    let messenger = scene.messenger();
    let mut inbox = inbox_of(&messenger).await;
    for _ in 0..3 {
        assert!(inbox.poll().await.unwrap().is_none());
    }
    scene.mesh.lose_proven_connections();
    assert!(inbox.poll().await.unwrap().is_none());
    scene.mesh.forget_joins();
    assert!(inbox.poll().await.unwrap().is_none());
    assert_eq!(scene.mesh.joins(), [], "no work asks for the directory");

    // The prekey step is due once a day.
    scene.advance(Duration::from_hours(25));
    for _ in 0..3 {
        assert!(inbox.poll().await.unwrap().is_none());
    }

    assert_eq!(scene.mesh.joins(), [proven(Dialled::Directory)]);
}

#[tokio::test(start_paused = true)]
async fn a_removed_device_opens_no_lost_connection_again() {
    let mut scene = Scene::new(PRIVATE, &[]);
    let removal = scene.sign_the_removal_of_this_device();
    let messenger = scene.messenger();
    let mut inbox = inbox_of(&messenger).await;
    assert!(inbox.poll().await.unwrap().is_none());
    scene.mesh.forget_joins();
    scene.mesh.lose_proven_connections();
    scene.observe_own_list(&removal);

    let mut refused = 0;
    for _ in 0..3 {
        if let Err(SdkError::OwnDeviceRemoved) = inbox.poll().await {
            refused += 1;
        }
    }

    assert!(refused > 0, "the queue is not read");
    assert_eq!(scene.mesh.joins(), []);
}

/// The proof of the dial was asked for before the removal, so the dial must not go on after it.
#[tokio::test(start_paused = true)]
async fn a_dial_that_is_out_when_the_device_is_removed_is_not_waited_for() {
    let mut scene = Scene::new(PRIVATE, &[]);
    let removal = scene.sign_the_removal_of_this_device();
    let plan = FaultPlan::default();
    let connector = Faulty::new(scene.mesh.clone(), plan.clone());
    let clock = Arc::new(scene.clock.clone());
    let messenger = Messenger::new(connector, &scene.profile, clock).unwrap();
    let mut inbox = messenger
        .publish_inbox(&named(PRIVATE), &two_node_roles())
        .await
        .unwrap();
    assert!(inbox.poll().await.unwrap().is_none());
    scene.mesh.lose_proven_connections();
    let dial = Op::Connect(Connection::Outbound);
    plan.begin([Rule::on(dial).delays()]);
    let window = Duration::from_secs(2);
    for _ in 0..3 {
        let _ = timeout(&TokioTimer, window, inbox.poll()).await;
    }
    assert_eq!(plan.calls(dial), 1, "the windows go on with one dial");

    scene.observe_own_list(&removal);
    let mut refused = 0;
    for _ in 0..3 {
        let read = timeout(&TokioTimer, window, inbox.poll()).await;
        if matches!(read, Ok(Err(SdkError::OwnDeviceRemoved))) {
            refused += 1;
        }
    }

    assert!(refused > 0, "the read is refused and waits for no dial");
    assert_eq!(plan.calls(dial), 1);
}

/// The use of the network ends while the directory connection is opened again for the prekey step of
/// the day: the new connection carries no request.
#[tokio::test(start_paused = true)]
async fn a_dial_during_which_the_use_ends_is_followed_by_no_request() {
    let scene = Scene::new(PRIVATE, &[]);
    plant_published_node(&scene.profile, 10);
    let plan = FaultPlan::default();
    let connector = Faulty::new(scene.mesh.clone(), plan.clone());
    let clock = Arc::new(scene.clock.clone());
    let messenger = Messenger::new(connector, &scene.profile, clock).unwrap();
    let mut inbox = messenger
        .publish_inbox(&named(PRIVATE), &two_node_roles())
        .await
        .unwrap();
    for _ in 0..3 {
        assert!(inbox.poll().await.unwrap().is_none());
    }
    scene.mesh.lose_proven_connections();
    assert!(inbox.poll().await.unwrap().is_none());
    let dial = Op::Connect(Connection::Directory);
    let other_handle = Mutex::new(scene.second_handle());
    plan.begin([Rule::on(dial).runs(Arc::new(move || {
        let other_handle = other_handle.lock().unwrap();
        other_handle.end_network(&named(PRIVATE), false).unwrap();
    }))]);
    // The prekey step is due once a day.
    scene.advance(Duration::from_hours(25));

    let mut refused = 0;
    for _ in 0..3 {
        if let Err(SdkError::NetworkNotInUse) = inbox.poll().await {
            refused += 1;
        }
    }

    assert!(refused > 0, "the receiver is over");
    assert_eq!(plan.calls(dial), 1);
    let requests = plan.requests();
    assert!(requests.is_empty(), "{requests:?}");
}

/// The connections that an open of the inbox makes, in order.
#[tokio::test(start_paused = true)]
async fn an_open_during_which_the_use_ends_dials_no_further_connection() {
    let dials = [Connection::Own, Connection::Outbound, Connection::Directory].map(Op::Connect);
    for (last, expected) in [(dials[0], [1, 0, 0]), (dials[1], [1, 1, 0])] {
        let scene = Scene::new(PRIVATE, &[]);
        let other_handle = Mutex::new(scene.second_handle());
        let plan = FaultPlan::new([Rule::on(last).call(1).runs(Arc::new(move || {
            let other_handle = other_handle.lock().unwrap();
            other_handle.end_network(&named(PRIVATE), false).unwrap();
        }))]);
        let connector = Faulty::new(scene.mesh.clone(), plan.clone());
        let clock = Arc::new(scene.clock.clone());
        let messenger = Messenger::new(connector, &scene.profile, clock).unwrap();

        let opened = messenger
            .publish_inbox(&named(PRIVATE), &two_node_roles())
            .await;

        assert_eq!(dials.map(|dial| plan.calls(dial)), expected, "{last:?}");
        assert!(
            matches!(opened.err(), None | Some(SdkError::NetworkNotInUse)),
            "{last:?}"
        );
    }
}

/// The batches of one-time prekeys that the nodes were sent, in order.
fn batches(plan: &FaultPlan) -> Vec<PrekeyBatch> {
    let requests = plan.requests().into_iter();
    requests
        .filter_map(|request| match request {
            DirectoryRequest::PublishPrekeys(batch) => Some(*batch),
            _ => None,
        })
        .collect()
}

fn ids_of(batch: &PrekeyBatch) -> Vec<u32> {
    batch.one_time_prekeys.iter().map(|key| key.id).collect()
}

/// The node may hold the keys of a batch whose answer the lost connection took with it, so a
/// refusal of the same batch on the next connection must not free one of them.
async fn a_batch_that_is_out_at_a_loss_is_offered_once(refusal: DirectoryResponse) {
    let scene = Scene::new(PRIVATE, &[]);
    plant_published_node(&scene.profile, 10);
    let plan = FaultPlan::default();
    let connector = Faulty::new(scene.mesh.clone(), plan.clone());
    let clock = Arc::new(scene.clock.clone());
    let messenger = Messenger::new(connector, &scene.profile, clock).unwrap();
    let mut inbox = messenger
        .publish_inbox(&named(PRIVATE), &two_node_roles())
        .await
        .unwrap();
    // The answer to the first batch never comes, nor does the first one on the next connection: the
    // time between them is where the mark is read.
    let publishes = || Rule::on(Op::PublishPrekeys);
    plan.begin([
        publishes().call(1).delays(),
        publishes().call(2).delays(),
        publishes().call(3).answers(refusal),
    ]);
    let resent = || is_marked_resent(&scene.profile, NODE_PEER_ID);
    for _ in 0..4 {
        if plan.calls(Op::PublishPrekeys) == 0 {
            assert!(inbox.poll().await.unwrap().is_none());
        }
    }
    assert_eq!(plan.calls(Op::PublishPrekeys), 1);
    assert_eq!(resent(), Some(false), "it is out for the first time");

    scene.mesh.lose_proven_connections();
    assert!(inbox.poll().await.unwrap().is_none());

    assert_eq!(plan.calls(Op::PublishPrekeys), 2);
    assert_eq!(
        resent(),
        Some(true),
        "marked before its bytes leave a second time"
    );

    scene.advance(Duration::from_hours(25));
    assert!(inbox.poll().await.unwrap().is_none());

    let sent = batches(&plan);
    assert_eq!(sent[1], sent[0], "the same bytes");
    assert_eq!(sent[2], sent[0], "the same bytes");
    let lost = ids_of(&sent[0]);
    let retired = retired_ids(&scene.profile);
    assert!(!lost.is_empty() && lost.iter().all(|id| retired.contains(id)));

    // The retired keys take the room of new ones until they are wiped.
    for _ in 0..4 {
        scene.advance(Duration::from_hours(24 * 20));
        assert!(inbox.poll().await.unwrap().is_none());
    }
    let offered: Vec<u32> = batches(&plan)[3..].iter().flat_map(ids_of).collect();
    assert!(!offered.is_empty() && offered.iter().all(|id| !lost.contains(id)));
}

#[tokio::test(start_paused = true)]
async fn a_batch_that_was_out_at_a_loss_and_is_refused_on_the_next_connection_offers_no_key_again()
{
    let refusal = DirectoryResponse::error(ErrorCode::QuotaExceeded);
    a_batch_that_is_out_at_a_loss_is_offered_once(refusal).await;
}

#[tokio::test(start_paused = true)]
async fn a_batch_that_was_out_at_a_loss_and_is_stale_on_the_next_connection_offers_no_key_again() {
    a_batch_that_is_out_at_a_loss_is_offered_once(DirectoryResponse::stale(1)).await;
}
