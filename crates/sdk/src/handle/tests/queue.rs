// SPDX-License-Identifier: AGPL-3.0-only
//! The bounded command queue and the caller who stops waiting: ADR 0028 section 2.9, "Values" and
//! "Caller cancels".

use super::{
    fixture::{Home, network, roles, start, start_with, until, within},
    net::Script,
};
use crate::{
    handle::{HandleError, HandleLimits},
    messenger::MIN_RECEIVE_POLL_INTERVAL,
};

/// The longest wait a receive may ask for, which is longer than any of these tests lasts.
const LONG_WAIT: std::time::Duration = crate::handle::MAX_RECEIVE_WAIT;

#[tokio::test]
async fn a_full_queue_answers_busy_and_queues_nothing() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start_with(HandleLimits::new(2).unwrap(), &home, &script).await;
        script.hold_connects();
        let running = handle.publish_inbox(&network(b"public"), &roles());
        until(|| Script::count(&script.own_connects) == 1).await;
        let (first, second) = (handle.rotation_status(), handle.rotation_status());

        let refused = handle.rotation_status().await;

        assert!(
            matches!(refused, Err(HandleError::Busy)),
            "the third waits for no one"
        );
        script.connect_gate.open();
        assert!(running.await.is_ok());
        assert!(
            first.await.is_ok() && second.await.is_ok(),
            "the two queued ones ran"
        );
        assert!(
            handle.rotation_status().await.is_ok(),
            "the refused call left nothing behind"
        );
    })
    .await;
}

#[tokio::test]
async fn a_dropped_receive_leaves_the_owner_usable() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let receiver = handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        script.hold_fetches();
        let receive = handle.receive(receiver, LONG_WAIT, MIN_RECEIVE_POLL_INTERVAL);
        until(|| Script::count(&script.fetches) == 1).await;

        drop(receive);

        assert!(
            within(handle.rotation_status()).await.is_ok(),
            "the read was dropped: the owner serves the next command with the gate still closed"
        );
    })
    .await;
}

#[tokio::test]
async fn a_dropped_publish_completes_and_leaves_no_receiver_that_nobody_can_name() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        script.hold_connects();
        let publish = handle.publish_inbox(&network(b"public"), &roles());
        until(|| Script::count(&script.own_connects) == 1).await;

        drop(publish);
        script.connect_gate.open();

        let again = handle.publish_inbox(&network(b"public"), &roles()).await;
        assert!(
            again.is_ok(),
            "the network is free: the first publish ran to its end and kept no receiver: {:?}",
            again.err()
        );
    })
    .await;
}
