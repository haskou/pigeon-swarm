// SPDX-License-Identifier: AGPL-3.0-only
//! The five linking commands through the handle, on a real existing device and a real new device
//! with a scripted node between them (ADR 0028 section 2.9, "Linking"): the order of the flow, the
//! one live offer and its id, the gate, and what each refusal leaves behind.

use std::time::Duration;

use super::{
    fixture::{roles, split_roles, within},
    link_scene::{Device, LinkScene, is_gate_refusal},
    net::Script,
};
use crate::{
    error::SdkError,
    handle::{CheckCodeText, HandleError, LinkConfirmation},
    linking::{LinkingError, SendError},
    test_support::seed::permanent_key,
};

fn in_progress(error: &HandleError) -> bool {
    matches!(
        error,
        HandleError::Sdk(SdkError::Linking(LinkingError::LinkingInProgress))
    )
}

#[tokio::test]
async fn an_offer_shows_the_check_code_of_the_bundle_and_dials_the_node_once() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;

        let started = scene.handle.link_offer(scene.code_text()).await.unwrap();

        assert_eq!(
            started.check_code().to_display_text(),
            scene.shown_check_code()
        );
        assert_eq!(Script::count(&scene.script.linking_connects), 1);
    }))
    .await;
}

#[tokio::test]
async fn a_second_offer_while_one_is_live_is_refused_before_any_node_is_dialled() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        scene.handle.link_offer(scene.code_text()).await.unwrap();

        let refused = scene
            .handle
            .link_offer(scene.code_text())
            .await
            .unwrap_err();

        assert!(in_progress(&refused), "{refused:?}");
        assert_eq!(
            Script::count(&scene.script.linking_connects),
            1,
            "the refusal dialled nothing"
        );
    }))
    .await;
}

#[tokio::test]
async fn an_offer_that_ended_frees_the_slot_for_the_next() {
    Box::pin(within(async {
        let mut scene = LinkScene::ready().await;
        let first = scene.handle.link_offer(scene.code_text()).await.unwrap();
        scene.handle.cancel_linking().await.unwrap();

        let second = scene.offer_another().await;

        assert_ne!(first.offer(), second.offer(), "an id is never used twice");
    }))
    .await;
}

#[tokio::test]
async fn a_stale_id_is_unknown_and_touches_nothing_of_the_live_offer() {
    Box::pin(within(async {
        let mut scene = LinkScene::ready().await;
        let stale = scene.handle.link_offer(scene.code_text()).await.unwrap();
        scene.handle.cancel_linking().await.unwrap();
        let live = scene.offer_another().await;

        let confirm = scene
            .handle
            .link_confirm(stale.offer(), LinkConfirmation::DisplayedMatch)
            .await;
        // A wrong password: were the gate run before the id was compared, it would answer `Gate`.
        let send = scene
            .handle
            .link_send(stale.offer(), LinkScene::wrong_password())
            .await;

        assert!(matches!(confirm, Err(HandleError::UnknownOffer)));
        assert!(matches!(send, Err(HandleError::UnknownOffer)));
        scene
            .handle
            .link_confirm(live.offer(), LinkConfirmation::DisplayedMatch)
            .await
            .expect("the live offer is as it was: not confirmed, not taken");
    }))
    .await;
}

#[tokio::test]
async fn a_typed_check_code_that_is_not_the_offers_ends_the_offer() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        let started = scene.handle.link_offer(scene.code_text()).await.unwrap();
        let wrong = CheckCodeText::new("0000 0000 0000 0000".to_owned()).unwrap();

        let mismatch = scene
            .handle
            .link_confirm(started.offer(), LinkConfirmation::Typed(wrong))
            .await;
        let after = scene
            .handle
            .link_confirm(started.offer(), LinkConfirmation::DisplayedMatch)
            .await;

        assert!(
            matches!(
                mismatch,
                Err(HandleError::Sdk(SdkError::Linking(
                    LinkingError::CheckCodeMismatch
                )))
            ),
            "{mismatch:?}"
        );
        assert!(matches!(after, Err(HandleError::UnknownOffer)));
    }))
    .await;
}

#[tokio::test]
async fn the_check_code_typed_as_the_new_device_shows_it_confirms_the_offer() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        let started = scene.handle.link_offer(scene.code_text()).await.unwrap();
        let typed = CheckCodeText::new(scene.shown_check_code().to_lowercase()).unwrap();

        scene
            .handle
            .link_confirm(started.offer(), LinkConfirmation::Typed(typed))
            .await
            .unwrap();
        let again = scene
            .handle
            .link_confirm(started.offer(), LinkConfirmation::DisplayedMatch)
            .await;

        assert!(matches!(again, Err(HandleError::AlreadyConfirmed)));
    }))
    .await;
}

#[tokio::test]
async fn a_send_before_the_yes_to_the_check_code_runs_no_gate_and_keeps_the_offer() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        let started = scene.handle.link_offer(scene.code_text()).await.unwrap();

        // With a wrong password: a gate run would answer `Gate`, so `NotConfirmed` is no key
        // derivation.
        let sent = scene
            .handle
            .link_send(started.offer(), LinkScene::wrong_password())
            .await;

        assert!(matches!(sent, Err(HandleError::NotConfirmed)), "{sent:?}");
        assert_eq!(scene.node.reserved(), 0, "nothing was sent");
        scene
            .handle
            .link_confirm(started.offer(), LinkConfirmation::DisplayedMatch)
            .await
            .expect("the offer is still live");
    }))
    .await;
}

#[tokio::test]
async fn a_refused_gate_ends_the_offer_and_gives_no_second_try() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        let offer = scene.confirmed_offer().await;

        let refused = scene
            .handle
            .link_send(offer, LinkScene::wrong_password())
            .await
            .unwrap_err();
        let again = scene.handle.link_send(offer, LinkScene::password()).await;

        assert!(is_gate_refusal(&refused), "{refused:?}");
        assert!(matches!(again, Err(HandleError::UnknownOffer)), "{again:?}");
        assert_eq!(scene.node.reserved(), 0, "nothing was sent");
        scene
            .handle
            .link_offer(scene.code_text())
            .await
            .expect("the slot is free for a new offer");
    }))
    .await;
}

#[tokio::test]
async fn a_confirmed_offer_with_the_right_password_sends_one_provisioning() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        let offer = scene.confirmed_offer().await;

        let receipt = scene
            .handle
            .link_send(offer, LinkScene::password())
            .await
            .unwrap();

        assert_eq!(receipt.grants_total, 1, "the own grant of the one mailbox");
        assert_eq!(scene.node.reserved(), 1);
        assert_eq!(scene.node.put_blobs().len(), 1);
    }))
    .await;
}

#[tokio::test]
async fn a_removed_device_sends_nothing_and_its_offer_is_over() {
    Box::pin(within(async {
        let scene = LinkScene::of(Device::Removed, Duration::ZERO).await;
        let offer = scene.confirmed_offer().await;

        let refused = scene.handle.link_send(offer, LinkScene::password()).await;
        let again = scene.handle.link_send(offer, LinkScene::password()).await;

        assert!(
            matches!(refused, Err(HandleError::Send(SendError::OwnDeviceRemoved))),
            "{refused:?}"
        );
        assert!(matches!(again, Err(HandleError::UnknownOffer)));
        assert_eq!(scene.node.reserved(), 0, "nothing reached the node");
        assert_eq!(scene.node.put_blobs(), Vec::<Vec<u8>>::new());
    }))
    .await;
}

#[tokio::test]
async fn an_expired_code_is_an_sdk_error_and_leaves_the_slot_free() {
    Box::pin(within(async {
        let scene = LinkScene::of(Device::Ready, Duration::from_secs(3600)).await;

        let first = scene
            .handle
            .link_offer(scene.code_text())
            .await
            .unwrap_err();
        let second = scene
            .handle
            .link_offer(scene.code_text())
            .await
            .unwrap_err();

        for refused in [&first, &second] {
            assert!(
                matches!(
                    refused,
                    HandleError::Sdk(SdkError::Linking(LinkingError::BundleTooOld))
                ),
                "{refused:?}"
            );
        }
    }))
    .await;
}

#[tokio::test]
async fn the_yes_to_the_account_number_and_step_four_carry_the_id_that_was_sent() {
    Box::pin(within(async {
        let mut scene = LinkScene::ready().await;
        let first = scene.confirmed_offer().await;
        scene
            .handle
            .link_send(first, LinkScene::password())
            .await
            .unwrap();
        scene.handle.cancel_linking().await.unwrap();
        let second = scene.offer_another().await.offer();

        // The late commands of the offer that was cancelled meet the next linking.
        let late_yes = scene.handle.link_confirm_account_number(first).await;
        let late_apply = scene.handle.link_apply_reply(first, &roles()).await;
        // The next offer was not sent: it has no account number to confirm.
        let early_yes = scene.handle.link_confirm_account_number(second).await;

        assert!(matches!(late_yes, Err(HandleError::UnknownOffer)));
        assert!(matches!(late_apply, Err(HandleError::UnknownOffer)));
        assert!(matches!(early_yes, Err(HandleError::UnknownOffer)));
        assert_eq!(
            Script::count(&scene.script.directory_connects),
            0,
            "nothing was dialled"
        );
    }))
    .await;
}

#[tokio::test]
async fn the_account_number_is_confirmed_for_the_sent_offer_and_step_four_lists_the_new_device() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        let offer = scene.confirmed_offer().await;
        scene
            .handle
            .link_send(offer, LinkScene::password())
            .await
            .unwrap();
        // No reply yet and no yes: nothing is applied and nothing is dialled.
        let none = scene
            .handle
            .link_apply_reply(offer, &roles())
            .await
            .unwrap();
        let key = permanent_key();
        scene.hold_the_reply_of(&key).await;
        let unconfirmed = scene
            .handle
            .link_apply_reply(offer, &roles())
            .await
            .unwrap();
        assert_eq!(Script::count(&scene.script.directory_connects), 0);

        let confirmed = scene
            .handle
            .link_confirm_account_number(offer)
            .await
            .unwrap();
        let linked = scene
            .handle
            .link_apply_reply(offer, &roles())
            .await
            .unwrap()
            .expect("the new device is listed");

        assert_eq!((none, unconfirmed), (None, None));
        assert!(confirmed);
        assert_eq!(linked.device_id().get(), 2, "the lowest free device id");
        assert_eq!(linked.list_version(), 2);
        assert_eq!(linked.device_key().to_crypto(), key, "the key of the reply");
        assert_eq!(Script::count(&scene.script.directory_connects), 1);
        let over = scene.handle.link_confirm_account_number(offer).await;
        assert!(
            matches!(over, Err(HandleError::UnknownOffer)),
            "the linking ended with the listing: {over:?}"
        );
    }))
    .await;
}

/// Directory requests are class N: with two nodes the account must reach the named node and never
/// the node that keeps the own mailbox.
#[tokio::test]
async fn step_four_dials_the_named_node_and_never_the_node_of_the_own_mailbox() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        let offer = scene.confirmed_offer().await;
        scene
            .handle
            .link_send(offer, LinkScene::password())
            .await
            .unwrap();
        scene.hold_the_reply_of(&permanent_key()).await;
        scene
            .handle
            .link_confirm_account_number(offer)
            .await
            .unwrap();
        let roles = split_roles();

        scene
            .handle
            .link_apply_reply(offer, &roles)
            .await
            .unwrap()
            .expect("the new device is listed");

        assert_eq!(
            scene.script.dialled_at("directory"),
            vec![roles.named().to_owned()]
        );
        assert_eq!(scene.script.dialled_at("own"), Vec::<String>::new());
    }))
    .await;
}

#[tokio::test]
async fn a_linking_that_ended_behind_the_handle_gives_false_and_frees_the_slot() {
    Box::pin(within(async {
        let mut scene = LinkScene::ready().await;
        let offer = scene.confirmed_offer().await;
        scene
            .handle
            .link_send(offer, LinkScene::password())
            .await
            .unwrap();
        // The linking ends by its own deadline, or another way the handle did not see.
        scene.state.lock().await.cancel_pending();

        let confirmed = scene
            .handle
            .link_confirm_account_number(offer)
            .await
            .unwrap();
        let again = scene.handle.link_confirm_account_number(offer).await;
        let next = scene.offer_another().await;

        assert!(!confirmed, "there is no linking left to confirm");
        assert!(
            matches!(again, Err(HandleError::UnknownOffer)),
            "the sent offer is forgotten: {again:?}"
        );
        assert_ne!(next.offer(), offer);
    }))
    .await;
}

#[tokio::test]
async fn step_four_on_a_linking_that_ended_behind_the_handle_gives_none_and_frees_the_slot() {
    Box::pin(within(async {
        let mut scene = LinkScene::ready().await;
        let offer = scene.confirmed_offer().await;
        scene
            .handle
            .link_send(offer, LinkScene::password())
            .await
            .unwrap();
        scene.state.lock().await.cancel_pending();

        let applied = scene
            .handle
            .link_apply_reply(offer, &roles())
            .await
            .unwrap();
        let again = scene.handle.link_apply_reply(offer, &roles()).await;
        scene.offer_another().await;

        assert_eq!(applied, None);
        assert!(matches!(again, Err(HandleError::UnknownOffer)), "{again:?}");
        assert_eq!(Script::count(&scene.script.directory_connects), 0);
    }))
    .await;
}

#[tokio::test]
async fn an_offer_id_of_another_handle_names_no_offer() {
    Box::pin(within(async {
        let (mine, theirs) = (LinkScene::ready().await, LinkScene::ready().await);
        let my_offer = mine.confirmed_offer().await;
        let their_offer = theirs.confirmed_offer().await;

        let confirm = mine
            .handle
            .link_confirm(their_offer, LinkConfirmation::DisplayedMatch)
            .await;
        let send = mine
            .handle
            .link_send(their_offer, LinkScene::password())
            .await;
        let number = mine.handle.link_confirm_account_number(their_offer).await;
        let apply = mine.handle.link_apply_reply(their_offer, &roles()).await;

        assert!(matches!(confirm, Err(HandleError::UnknownOffer)));
        assert!(matches!(send, Err(HandleError::UnknownOffer)));
        assert!(matches!(number, Err(HandleError::UnknownOffer)));
        assert!(matches!(apply, Err(HandleError::UnknownOffer)));
        assert_eq!(mine.node.reserved(), 0, "nothing was sent for a foreign id");
        mine.handle
            .link_send(my_offer, LinkScene::password())
            .await
            .expect("its own offer is still live and still works");
    }))
    .await;
}
