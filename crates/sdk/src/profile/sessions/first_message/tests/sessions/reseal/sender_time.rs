// SPDX-License-Identifier: AGPL-3.0-only
//! The sender time of a new seal (ADR 0021 section 2.6.2, "Re-seal"): the seal made after the wait
//! carries the time of the history row of the first send, never the time of the new seal.

use pigeon_core::payload::BlobSource;

use super::*;
use crate::profile::sessions::first_message::received::seen_times;

/// The time the scene's clock shows at the first send (`start`), in milliseconds since 1970.
const FIRST_SEND_MS: u64 = 500_000 * 3_600_000;

/// `bob` opens `sealed` from his intro queue and returns the sender time it carried.
fn time_of(bob: &Party, sealed: &[u8]) -> Option<u64> {
    let (_armed, seen) = seen_times::collect();
    bob.profile
        .inbox(crate::profile::sessions::first_message::tests::clock())
        .open_handing(&bob.account, sealed, BlobSource::IntroQueue)
        .unwrap();
    let seen = seen.borrow();
    assert_eq!(seen.len(), 1, "one opened message, one time");
    seen[0]
}

#[tokio::test]
async fn a_new_seal_carries_the_time_of_the_history_row_and_not_the_time_of_the_new_seal() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    let row_time = alice
        .profile
        .history_page(&bob.account_id(), None, 10)
        .unwrap()
        .messages()[0]
        .time_ms();
    assert_eq!(
        row_time, FIRST_SEND_MS,
        "the row is stamped by the clock at the first send"
    );
    run.pass(WAIT);

    let report = run.resend().await;

    assert_eq!(counts(&report), (1, 0, 0, 0));
    let intros = run.mesh.stored_intros();
    assert_eq!(intros.len(), 2, "the original and the new seal");
    // The new seal is opened first: a message is shown once by its id, so the seal opened
    // second is a duplicate and hands out nothing whose time could be read.
    assert_eq!(time_of(&bob, &intros[1].blob), Some(row_time));
    let original = bob
        .profile
        .inbox(crate::profile::sessions::first_message::tests::clock())
        .open_handing(&bob.account, &intros[0].blob, BlobSource::IntroQueue);
    assert!(
        matches!(original, Err(ReceiveError::AlreadyShown)),
        "the original seal of the shown message is a duplicate"
    );
}
