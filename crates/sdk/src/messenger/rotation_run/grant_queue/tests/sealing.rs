// SPDX-License-Identifier: AGPL-3.0-only
//! Step 3 of a round, the collecting of the grant-only messages
//! (`rotation_run/grant_seal.rs`) and their sealing at delivery (`grant_queue.rs`;
//! rows W8 and W10 of spec section 3.2.1),
//! told apart by the answer of the node: a refusal is an answer, a node that
//! does not answer is not. On the learning `DeviceList` fetch, a refusal leaves
//! the held list and the round completes, while silence leaves the round
//! waiting for its messages (it is not an unreadable contact passed over). On
//! the bundle fetch of one device, a refusal skips that device and the others
//! still get their message, while silence leaves the round waiting.

use super::{
    delivery::{MESSAGES_WAIT, due_with_correspondent, run_delivering},
    people::outcomes,
};
use crate::{
    messenger::RoundOutcome,
    test_support::mesh::{Fetch, FetchAnswer},
};

#[tokio::test]
async fn a_device_list_fetch_no_node_answers_leaves_the_round_waiting_for_its_messages() {
    let (rotating, correspondent) = due_with_correspondent(1);
    let peer = *correspondent.id().as_bytes();
    rotating
        .nodes
        .answer_fetch(peer, Fetch::DeviceList, FetchAnswer::Silence);

    let report = run_delivering(&rotating).await;

    assert_eq!(
        outcomes(&report),
        vec![MESSAGES_WAIT],
        "not a refusal, and not an unreadable contact: the round waits"
    );
    assert_eq!(rotating.links(), vec![Some(2)], "the round stays due");
    assert_eq!(rotating.nodes.intro_recipients(), Vec::new());

    let report = run_delivering(&rotating).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(rotating.nodes.intro_recipients(), vec![(peer, 1)]);
}

#[tokio::test]
async fn a_device_list_fetch_the_node_refuses_seals_for_the_held_list_and_completes() {
    let (rotating, correspondent) = due_with_correspondent(1);
    let peer = *correspondent.id().as_bytes();
    rotating
        .nodes
        .answer_fetch(peer, Fetch::DeviceList, FetchAnswer::NotFound);

    let report = run_delivering(&rotating).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(
        rotating.nodes.intro_recipients(),
        vec![(peer, 1)],
        "device 1 of the held list got its message"
    );
}

#[tokio::test]
async fn a_bundle_fetch_no_node_answers_leaves_the_round_waiting_for_its_messages() {
    let (rotating, correspondent) = due_with_correspondent(1);
    let peer = *correspondent.id().as_bytes();
    rotating
        .nodes
        .answer_fetch(peer, Fetch::Bundle(1), FetchAnswer::Silence);

    let report = run_delivering(&rotating).await;

    assert_eq!(outcomes(&report), vec![MESSAGES_WAIT]);
    assert_eq!(rotating.links(), vec![Some(2)], "the round stays due");
    assert_eq!(rotating.nodes.intro_recipients(), Vec::new());
}

#[tokio::test]
async fn a_bundle_the_node_refuses_skips_that_device_and_the_others_get_their_message() {
    let (rotating, correspondent) = due_with_correspondent(2);
    let peer = *correspondent.id().as_bytes();
    rotating
        .nodes
        .answer_fetch(peer, Fetch::Bundle(2), FetchAnswer::NotFound);

    let report = run_delivering(&rotating).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(
        rotating.nodes.intro_recipients(),
        vec![(peer, 1)],
        "device 2 was passed over at sealing, device 1 got its message"
    );
}
