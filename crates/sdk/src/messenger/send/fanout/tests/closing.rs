// SPDX-License-Identifier: AGPL-3.0-only
//! The run over the accounts at a close of the handle: it gives the thread back between two
//! accounts and asks no node once the close was requested.

use super::{SEED_B, SEED_C, SEED_D, Scene, two_node_roles};
use crate::{
    closing::tests::{already_requested, counted_after_each_poll},
    identifiers::NetworkId as SdkNetworkId,
    profile::test_mailboxes::register_at_the_test_node,
};

/// Three accounts to tell, of one device each.
fn three_accounts() -> Scene {
    let scene = Scene::new(&[(SEED_B, 1), (SEED_C, 1), (SEED_D, 1)]);
    register_at_the_test_node(&scene.profile, &scene.network);
    scene
}

#[tokio::test]
async fn the_run_over_the_accounts_gives_the_thread_back_between_two_accounts() {
    let scene = three_accounts();
    let network = SdkNetworkId::from_proto(scene.network.clone());
    let (messenger, roles) = (scene.messenger(), two_node_roles());

    let counts = counted_after_each_poll(messenger.fan_out_grants(&network, &roles), || {
        scene.mesh.stored_intros().len()
    });

    assert_eq!(counts, [1, 2, 3]);
    let left = scene.profile.pending_fanouts().unwrap().records;
    assert_eq!(left.len(), 0);
}

#[tokio::test]
async fn a_run_that_a_close_ended_asks_no_node_and_the_next_open_tells_each_account_once() {
    let scene = three_accounts();
    let network = SdkNetworkId::from_proto(scene.network.clone());
    let roles = two_node_roles();

    let closed = scene.messenger().ending_at(already_requested());
    let ended = closed.fan_out_grants(&network, &roles).await.unwrap();

    assert_eq!((ended.sent(), ended.pending()), (0, 3));
    assert_eq!(scene.mesh.intro_attempts(), 0);
    assert_eq!(scene.mesh.asks().len(), 0);

    let next = scene.messenger().fan_out_grants(&network, &roles).await;

    assert_eq!(next.unwrap().sent(), 3);
    assert_eq!(scene.mesh.intro_attempts(), 3);
}
