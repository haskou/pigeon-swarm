// SPDX-License-Identifier: AGPL-3.0-only
//! A refill in a network whose use ends while the refill is under way (ADR 0021 section 2.6.2, "The
//! end of the use of a network"): the batch that is out is the last one, and no other is signed.

use super::{
    Answer, Device, PEER, PUBLIC, PoolNode, RefillError, refill, set_before_answer,
    set_between_read_and_replace,
};
use crate::error::SdkError;

/// What ends the use of the network of `device` once, as another command of the program does.
fn ending(device: &Device) -> impl FnMut() + use<> {
    let used = device.profile.use_for_tests(PUBLIC);
    let mut rival = Some(device.restarted());
    move || {
        if let Some(rival) = rival.take() {
            rival.end_network(used.network(), false).unwrap();
        }
    }
}

#[tokio::test]
async fn a_use_that_ends_at_the_answer_to_a_batch_is_followed_by_no_new_batch() {
    // With a batch kept from before, the answer is the one to the batch that is sent again.
    for (resent, answer) in [
        (true, Answer::Store),
        (true, Answer::Stale(7)),
        (false, Answer::Stale(7)),
    ] {
        let device = Device::published(60);
        let sent_before = if resent {
            let silent = PoolNode::answering(60, Answer::TimedOut);
            let (outcome, _) = refill(&device.profile, silent).await;
            assert!(outcome.is_err());
            2
        } else {
            1
        };
        let hook = set_before_answer(ending(&device));

        let (outcome, node) = refill(&device.profile, PoolNode::answering(60, answer)).await;
        drop(hook);

        assert_eq!(node.batches.len(), 1, "sent again: {resent}");
        assert!(
            matches!(outcome, Err(RefillError::Sdk(SdkError::NetworkNotInUse))),
            "sent again: {resent}: {outcome:?}"
        );
        let signed = sent_before + u64::from(!resent);
        assert_eq!(device.highest_sent(PEER), Some(signed), "none was signed");
    }
}

#[tokio::test]
async fn a_use_that_ends_before_a_batch_leaves_a_second_time_keeps_it_here() {
    let device = Device::published(60);
    let silent = PoolNode::answering(60, Answer::TimedOut);
    let (outcome, first) = refill(&device.profile, silent).await;
    assert!(outcome.is_err());
    let hook = set_between_read_and_replace(ending(&device));

    let (outcome, node) = refill(&device.profile, PoolNode::holding(60)).await;
    drop(hook);

    assert!(matches!(
        outcome,
        Err(RefillError::Sdk(SdkError::NetworkNotInUse))
    ));
    assert_eq!(node.batches.len(), 0);
    assert_eq!(device.kept_unconfirmed().as_ref(), first.batches.first());
}
