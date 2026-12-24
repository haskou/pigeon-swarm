// SPDX-License-Identifier: AGPL-3.0-only
//! A close while the gate runs (ADR 0028 section 2.9, "Linking"): the key derivation of the gate
//! runs on the owner thread itself, so nothing cuts it, and the close returns after it. The account
//! leaves only if the send began before the close was seen: either it left whole, or nothing was
//! put and the answer is `Closed`.

use std::time::Duration;

use pigeon_crypto::clock::Timer as _;
use pigeon_platform::timer::TokioTimer;

use super::{fixture::within, link_scene::LinkScene};
use crate::{
    handle::HandleError,
    linking::{LinkingError, SendError},
};

/// Long enough for the owner thread to take the command and be inside the gate.
const INSIDE_THE_GATE: Duration = Duration::from_millis(100);

#[tokio::test]
async fn close_during_the_gate_returns_after_the_kdf_run() {
    Box::pin(within(async {
        let scene = LinkScene::ready().await;
        let offer = scene.confirmed_offer().await;
        let sending = scene.handle.link_send(offer, LinkScene::password());
        TokioTimer.sleep(INSIDE_THE_GATE).await;

        let (sent, closed) = tokio::join!(sending, scene.handle.close());

        // The close returned with the profile released. Where it fell decides the answer, never
        // a half: the send began and the account left whole, or nothing was put, because the send
        // did not begin or because the close ended its first request.
        closed.unwrap();
        let puts = scene.node.put_blobs().len();
        match sent {
            Ok(_) => assert_eq!(puts, 1, "the send began before the close was seen"),
            Err(HandleError::Closed) => assert_eq!(puts, 0, "nothing left after the close"),
            Err(HandleError::Send(SendError::Linking(LinkingError::Transport(_)))) => {
                assert_eq!(puts, 0, "its request ended at the close");
            }
            Err(other) => panic!("neither sent nor closed: {other:?}"),
        }
    }))
    .await;
}
