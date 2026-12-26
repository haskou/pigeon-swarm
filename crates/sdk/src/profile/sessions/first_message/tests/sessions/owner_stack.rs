// SPDX-License-Identifier: AGPL-3.0-only
//! A deep command of the owned handle on the small stack that the owner thread has in the tests of
//! this crate: a send that queues an acknowledgement, seals its text behind it and hands both to the
//! node. A command that no longer fits ends this test with a stack overflow of the thread
//! `pigeon-sdk-owner`. The node is the mesh double; the keys, sessions and records are real.

use super::{
    outbox_paths::keep_grant_of,
    outbox_resend::{card_at, node_address, scene},
    synthesized_target::handle_of,
    *,
};
use crate::{
    NodeRoles, handle::OutgoingText, identifiers::AccountId as SdkAccountId, messenger::Delivery,
};

/// The mailbox of the grant [`keep_grant_of`] keeps.
const BOB_MAILBOX: [u8; 32] = [7; 32];

#[tokio::test]
async fn a_send_behind_a_queued_acknowledgement_fits_the_small_stack_of_these_tests() {
    let (alice, bob, node) = scene(false).await;
    let mesh = node.mesh.clone();
    let handle = handle_of(&alice, node).await;
    let network = SdkNetworkId::from_proto(public());
    let roles = NodeRoles::choose(&[node_address(5), node_address(2)]).unwrap();
    let receiver = handle.publish_inbox(&network, &roles).await.unwrap();
    handle
        .confirm_senders(&crate::NetworkId::public(), &card_at(&bob, 2))
        .await
        .unwrap();
    keep_grant_of(&alice, &bob);
    let account = SdkAccountId::from_crypto(bob.account_id());
    let target = handle.target_of_contact(&account, &roles).await.unwrap();
    let text = |bytes: &[u8]| OutgoingText::new(bytes.to_vec()).unwrap();
    handle
        .send(receiver, &target, &network, text(b"first"))
        .await
        .unwrap();
    alice.profile.plant_owed_id_for_a_test(
        &bob.account_id(),
        &pigeon_core::outbox::MessageId::from_bytes([3; 16]),
        bob.remote().device_id(),
    );

    let sent = handle
        .send(receiver, &target, &network, text(b"second"))
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Put)]), "{sent:?}");
    let [first, acknowledgement, second] = &mesh.stored_in(BOB_MAILBOX)[..] else {
        panic!("the first text, the acknowledgement and the second text are put");
    };
    assert_eq!(open(&bob, first).unwrap().as_slice(), b"first");
    assert!(
        matches!(*open(&bob, acknowledgement).unwrap(), Received::Control),
        "the acknowledgement went ahead of the text"
    );
    assert_eq!(open(&bob, second).unwrap().as_slice(), b"second");
    handle.close().await.unwrap();
}
