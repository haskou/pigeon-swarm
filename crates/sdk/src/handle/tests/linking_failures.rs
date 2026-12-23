// SPDX-License-Identifier: AGPL-3.0-only
//! What a failed send or a refused step four leaves behind in the handle (ADR 0028 section 2.9,
//! "Linking"): the offer is over after a failed send, and the sent linking stays named after a
//! step four that failed for lack of a node.

use super::{
    fixture::{roles, within},
    link_scene::LinkScene,
    net::Script,
};
use crate::{
    error::{SdkError, TransportError},
    handle::HandleError,
    linking::{LinkingError, StepFourError},
    test_support::seed::{device_id, permanent_key},
};

#[tokio::test]
async fn a_put_that_fails_in_transport_is_a_send_error_and_frees_the_slot_and_the_linking() {
    Box::pin(within(async {
        let mut scene = LinkScene::ready().await;
        let offer = scene.confirmed_offer().await;
        scene.node.refuse_puts_with(vec![TransportError::TimedOut]);

        let failed = scene.handle.link_send(offer, LinkScene::password()).await;

        assert!(matches!(failed, Err(HandleError::Send(_))), "{failed:?}");
        assert!(scene.handle.linking_status().await.unwrap().is_none());
        let again = scene.handle.link_send(offer, LinkScene::password()).await;
        assert!(matches!(again, Err(HandleError::UnknownOffer)), "{again:?}");
        // The code is spent (a put that failed may have stored the blob, E7), the slot is free.
        let spent = scene.handle.link_offer(scene.code_text()).await;
        assert!(
            matches!(
                spent,
                Err(HandleError::Sdk(SdkError::Linking(
                    LinkingError::AlreadyProvisioned
                )))
            ),
            "{spent:?}"
        );
        scene.offer_another().await;
    }))
    .await;
}

#[tokio::test]
async fn step_four_that_could_not_reach_the_directory_keeps_the_linking_named_and_a_second_call_lists_the_device()
 {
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
        scene.script.refuse_directory();

        let refused = scene.handle.link_apply_reply(offer, &roles()).await;

        assert!(
            matches!(refused, Err(HandleError::Sdk(SdkError::Transport(_)))),
            "{refused:?}"
        );
        assert_eq!(Script::count(&scene.script.directory_connects), 1);
        scene.script.serve_list(scene.existing.device_list.clone());
        let linked = scene
            .handle
            .link_apply_reply(offer, &roles())
            .await
            .unwrap()
            .expect("the same linking is listed by the second call");
        assert_eq!(linked.device_id().get(), 2);
    }))
    .await;
}

#[tokio::test]
async fn step_four_that_the_listing_refuses_keeps_the_linking_and_a_good_list_completes_it() {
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
        let mut spoiled = scene.existing.device_list.clone();
        let last = spoiled.len() - 1;
        spoiled[last] ^= 1;
        scene.script.serve_list(spoiled);

        let first = scene.handle.link_apply_reply(offer, &roles()).await;
        let second = scene.handle.link_apply_reply(offer, &roles()).await;

        for refused in [&first, &second] {
            assert!(
                matches!(refused, Err(HandleError::StepFour(_))),
                "{refused:?}"
            );
        }
        assert!(
            scene.handle.linking_status().await.unwrap().is_some(),
            "a list the directory answered but the device refuses leaves the linking pending, as the library does"
        );
        scene.script.serve_list(scene.existing.device_list.clone());
        let linked = scene
            .handle
            .link_apply_reply(offer, &roles())
            .await
            .unwrap()
            .expect("the same linking, named by the same offer, is listed by a good list");
        assert_eq!(linked.device_id().get(), 2);
    }))
    .await;
}

#[tokio::test]
async fn step_four_that_ends_the_linking_clears_the_offer_and_frees_the_slot() {
    Box::pin(within(async {
        let mut scene = LinkScene::ready().await;
        let offer = scene.confirmed_offer().await;
        scene
            .handle
            .link_send(offer, LinkScene::password())
            .await
            .unwrap();
        let key = permanent_key();
        scene.hold_the_reply_of(&key).await;
        scene
            .handle
            .link_confirm_account_number(offer)
            .await
            .unwrap();
        // The list served now already holds the key of the reply: the reply is refused, and the
        // linking is over (every refusal of step four except a list that cannot be fetched or
        // verified ends it).
        let mut devices = scene.existing.verified_list.devices().clone();
        devices.add(device_id(2), key).unwrap();
        scene
            .script
            .serve_list(scene.existing.signed_list(2, &devices));

        let refused = scene.handle.link_apply_reply(offer, &roles()).await;

        assert!(
            matches!(
                refused,
                Err(HandleError::StepFour(StepFourError::Reply(
                    LinkingError::ReplyKeyKnown
                )))
            ),
            "{refused:?}"
        );
        assert!(
            scene.handle.linking_status().await.unwrap().is_none(),
            "the linking ended"
        );
        let again = scene.handle.link_apply_reply(offer, &roles()).await;
        assert!(
            matches!(again, Err(HandleError::UnknownOffer)),
            "the offer of a dead linking is no longer named: {again:?}"
        );
        scene.offer_another().await;
    }))
    .await;
}
