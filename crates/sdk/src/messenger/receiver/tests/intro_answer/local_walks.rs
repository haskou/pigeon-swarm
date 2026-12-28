// SPDX-License-Identifier: AGPL-3.0-only
//! The sweep of the seen message ids and the prune of the history, which a poll runs after it read
//! both sources dry: the close of the handle reaches both.

use std::time::Duration;

use pigeon_core::history::retention::{PRUNE_PERIOD, RetentionSetting};

use super::*;
use crate::closing::{Closing, tests::already_requested};

#[tokio::test]
async fn a_poll_of_a_closing_handle_sweeps_and_prunes_nothing_and_a_later_one_does_both() {
    const SENT_MS: u64 = 5;
    const KEPT: u32 = 100;
    const TEXTS: u32 = 150;
    let fixture = Fixture::new();
    let profile = &fixture.scene.profile;
    let peer = held_peer(&fixture, mothers::provisioning_b(), &[b"public"]);
    let account = *peer.account_id();
    let kept = RetentionSetting::new(KEPT).unwrap();
    assert_eq!(profile.write_history_retention(Some(kept)), Ok(true));
    for number in 0..TEXTS {
        let refused = profile.record_sent_text(&account, format!("m{number}").as_bytes());
        assert_eq!(refused, None);
    }
    // First seen in 1970: expired. A swept entry leaves its sender time in the floor.
    profile.plant_shown_ids_for_a_test(&account, TEXTS, (0, SENT_MS));
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);
    let mut state_after_a_poll = async |closing| {
        fixture
            .scene
            .clock
            .advance(PRUNE_PERIOD + Duration::from_secs(1));
        receiver.closing = closing;
        receiver.poll().await.unwrap();
        let oldest = profile.sent_message(&account, 0).unwrap();
        (profile.marks_for_a_test(&account).floor(), oldest.is_some())
    };

    assert_eq!(state_after_a_poll(already_requested()).await, (None, true));
    assert_eq!(
        state_after_a_poll(Closing::never()).await,
        (Some(SENT_MS), false)
    );
}
