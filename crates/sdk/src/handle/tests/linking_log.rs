// SPDX-License-Identifier: AGPL-3.0-only
//! The log-secret test of the linking flow through the handle: whatever the flow logs, on the owner
//! thread or on the caller's, the capture holds neither the text of the code, nor its nonce, nor
//! the password of the gate, the right one or the refused one. What a capture may print is decided
//! by `pigeon_crypto::log_forms`.

use pigeon_crypto::log_forms::{self, Watched};

use super::{
    fixture::{roles, within},
    link_scene::{LinkScene, NONCE},
};
use crate::{
    handle::LinkConfirmation, linking::test_support::PROFILE_PASSWORD,
    profile::tests::log_capture::Capture, test_seed::permanent_key,
};

#[tokio::test]
async fn no_line_of_the_whole_flow_prints_the_code_the_nonce_or_the_password() {
    let capture = Capture::install();
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        let started = scene.handle.link_offer(scene.code_text()).await.unwrap();
        scene
            .handle
            .link_confirm(started.offer(), LinkConfirmation::DisplayedMatch)
            .await
            .unwrap();
        // A refused gate, then the accepted one on a new offer, then step four.
        scene
            .handle
            .link_send(started.offer(), LinkScene::wrong_password())
            .await
            .unwrap_err();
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
        scene
            .handle
            .link_apply_reply(offer, &roles())
            .await
            .unwrap()
            .expect("listed");
        let code = scene.code.to_string();
        let watched = [
            Watched::text("the code text", &code),
            Watched::bytes("the nonce", &NONCE),
            Watched::text("the gate password", PROFILE_PASSWORD),
            Watched::text("the refused password", LinkScene::WRONG_PASSWORD),
        ];

        log_forms::assert_no_leaks(&capture.text(), &watched);
    }))
    .await;
}
