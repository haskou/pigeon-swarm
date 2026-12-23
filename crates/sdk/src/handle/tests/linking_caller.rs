// SPDX-License-Identifier: AGPL-3.0-only
//! The caller of a linking command who leaves (ADR 0028 section 2.9, "Linking" and "Caller
//! cancels"): an offer nobody can name ends, and the account is not sent after the caller left
//! or a close arrived.

use super::{
    fixture::{Home, network, no_deletions, roles, until, within},
    link_scene::LinkScene,
    net::Script,
};
use crate::{
    handle::{
        HandleError, LinkConfirmation,
        command::Reply,
        delivery::Returned,
        interrupts::{Interrupts, Recheck},
        lifecycle::lifecycle,
        wire::Slot,
    },
    messenger::MIN_RECEIVE_POLL_INTERVAL,
};

/// The owner thread has run `link_offer` once the answer to a command queued after it arrives.
#[tokio::test]
async fn an_offer_whose_answer_nobody_read_ends_and_frees_the_slot() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        let unread = scene.handle.link_offer(scene.code_text());
        scene.handle.linking_status().await.unwrap();

        drop(unread);

        let next = scene.handle.link_offer(scene.code_text()).await;
        assert!(
            next.is_ok(),
            "the offer nobody could name no longer fills the slot: {next:?}"
        );
    }))
    .await;
}

#[tokio::test]
async fn an_offer_whose_caller_left_before_the_answer_leaves_no_live_offer() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;

        drop(scene.handle.link_offer(scene.code_text()));

        let next = scene.handle.link_offer(scene.code_text()).await;
        assert!(next.is_ok(), "the slot is free: {next:?}");
    }))
    .await;
}

#[tokio::test]
async fn a_late_return_of_an_old_offer_does_not_touch_the_live_one() {
    Box::pin(within(async {
        let mut scene = LinkScene::ready().await;
        let old = scene.handle.link_offer(scene.code_text()).await.unwrap();
        scene.handle.cancel_linking().await.unwrap();
        let live = scene.offer_another().await;

        scene
            .handle
            .returns
            .send(Returned::UnnamedOffer(Slot::new(old.offer())))
            .unwrap();

        scene
            .handle
            .link_confirm(live.offer(), LinkConfirmation::DisplayedMatch)
            .await
            .expect("the live offer is as it was");
    }))
    .await;
}

/// A send queued behind a long read, whose caller leaves while it waits, puts nothing: the read is
/// cut when its own caller leaves, and the send then finds nobody to answer.
#[tokio::test]
async fn a_queued_send_whose_caller_left_puts_nothing_and_ends_the_offer() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        let receiver = scene
            .handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        let offer = scene.confirmed_offer().await;
        scene.script.hold_fetches();
        let receive = scene.handle.receive(
            receiver,
            crate::handle::MAX_RECEIVE_WAIT,
            MIN_RECEIVE_POLL_INTERVAL,
        );
        until(|| Script::count(&scene.script.fetches) == 1).await;
        let send = scene.handle.link_send(offer, LinkScene::password());

        drop(send);
        drop(receive);
        scene.handle.linking_status().await.unwrap();

        assert_eq!(scene.node.reserved(), 0, "no ticket was asked for");
        assert_eq!(scene.node.put_blobs(), Vec::<Vec<u8>>::new());
        let again = scene.handle.link_send(offer, LinkScene::password()).await;
        assert!(matches!(again, Err(HandleError::UnknownOffer)), "{again:?}");
        scene
            .handle
            .link_offer(scene.code_text())
            .await
            .expect("the slot is free");
    }))
    .await;
}

#[test]
fn a_reply_knows_when_its_caller_is_gone() {
    let (reply, answer) = crate::handle::command::Reply::<()>::channel();
    assert!(!reply.caller_gone());

    drop(answer);

    assert!(reply.caller_gone());
}

#[test]
fn shutdown_is_requested_by_the_request_and_by_the_last_handle_going() {
    let (shared, shutdown, _end) = lifecycle();
    assert!(!shutdown.is_requested());
    shared.request_shutdown();
    assert!(shutdown.is_requested());

    let (shared, shutdown, _end) = lifecycle();
    drop(shared);
    assert!(shutdown.is_requested());
}

#[test]
fn a_command_is_cut_by_a_request_to_shut_down_or_by_a_departed_caller_and_by_nothing_else() {
    let home = Home::new();
    let profile = (home.opener())().unwrap();
    let cut = |shutdown_requested: bool, caller_left: bool| {
        let (shared, shutdown, _end) = lifecycle();
        let interrupts = Interrupts {
            recheck: Recheck::stopped(),
            shutdown,
            deletions: no_deletions(&profile),
        };
        let (reply, answer) = Reply::<()>::channel();
        if shutdown_requested {
            shared.request_shutdown();
        }
        if caller_left {
            drop(answer);
        }
        let cut = interrupts.is_cut(&reply);
        drop(shared);
        cut
    };

    assert!(!cut(false, false), "nobody left and no close came");
    assert!(cut(true, false), "a close alone cuts the command");
    assert!(cut(false, true), "a departed caller alone cuts it");
    assert!(cut(true, true));
}
