// SPDX-License-Identifier: AGPL-3.0-only
//! The typed results of spec 3.6.4 and 3.6.5 on the runner and the reads: one test
//! per node outcome, per rename stop and per read result.

use pigeon_crypto::error::CryptoError;
use pigeon_crypto::handle::index_key::HandleSuffix;
use pigeon_proto::directory::HandleRefusedStep;

use super::*;

const STATE_2: PublicationState = PublicationState::FullHandleOnly;
const STATE_3: PublicationState = PublicationState::FindableByName;
const CAP: HandlePublishOutcome = HandlePublishOutcome::AccountCapReached;

fn answer(kind: IndexKind, outcome: HandlePublishOutcome) -> KeyOutcome {
    KeyOutcome { kind, outcome }
}

/// A node that answers `answers` in order.
fn node_answering(answers: &[HandlePublishOutcome]) -> Node {
    Node {
        answers: answers.iter().copied().collect(),
        ..Node::default()
    }
}

/// Publishes `alice` in state 2 to a node that answers `outcome`, and returns the
/// error: the plain-publish refusals share this shape.
fn refused_with(outcome: HandlePublishOutcome) -> (Scene, UsernameError) {
    let scene = Scene::new();
    let mut node = node_answering(&[outcome]);
    let error = block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap_err();
    (scene, error)
}

fn assert_node_refused(outcome: HandlePublishOutcome) {
    let (scene, error) = refused_with(outcome);
    let UsernameError::NodeRefused { held, refused, .. } = error else {
        panic!("not a node refusal: {error:?}");
    };
    assert_eq!(held, IndexKeys::NONE);
    assert_eq!(refused, vec![answer(IndexKind::FullHandle, outcome)]);
    // Nothing is left to send and the refused entry holds no state.
    let kept = scene.own().unwrap();
    assert!(kept.pending().is_none());
    assert_eq!(
        kept.current().unwrap().found(),
        PublicationState::NotPublished
    );
    assert_eq!(kept.name_published_at(), None);
}

#[test]
fn the_node_holding_the_record_already_is_a_hold() {
    let scene = Scene::new();
    let held = HandlePublishOutcome::AlreadyHeld { version: 1 };
    let mut node = node_answering(&[held]);
    let outcome = block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    assert_eq!(
        outcome,
        UsernameOutcome::Published {
            results: vec![answer(IndexKind::FullHandle, held)]
        }
    );
}

#[test]
fn a_stale_answer_is_a_refusal() {
    assert_node_refused(HandlePublishOutcome::Stale { current: 9 });
}

#[test]
fn a_full_key_is_a_refusal() {
    assert_node_refused(HandlePublishOutcome::KeyFull);
}

#[test]
fn the_account_cap_is_a_refusal() {
    assert_node_refused(HandlePublishOutcome::AccountCapReached);
}

#[test]
fn a_full_share_is_a_refusal() {
    assert_node_refused(HandlePublishOutcome::ShareFull);
}

#[test]
fn the_identity_limit_is_a_refusal() {
    assert_node_refused(HandlePublishOutcome::IdentityLimitReached);
}

#[test]
fn a_check_of_the_refusal_order_is_a_refusal_with_its_step() {
    assert_node_refused(HandlePublishOutcome::Refused(HandleRefusedStep::Signature));
}

/// Alice in state 3, a day later: a rename to `alicia` whose answers are
/// `answers` after the two withdrawals.
fn rename_answered(
    answers: &[HandlePublishOutcome],
) -> (Scene, Node, Result<UsernameOutcome, UsernameError>) {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    scene.move_clock(DAY);
    let stored = HandlePublishOutcome::Stored { version: 2 };
    node.answers = [stored, stored]
        .into_iter()
        .chain(answers.iter().copied())
        .collect();
    let outcome = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3)));
    (scene, node, outcome)
}

#[test]
fn a_new_entry_refused_under_the_name_key_ends_the_rename_with_the_full_handle_held() {
    let (scene, _node, outcome) = rename_answered(&[
        HandlePublishOutcome::Stored { version: 3 },
        HandlePublishOutcome::KeyFull,
    ]);
    let Err(UsernameError::RenameIncomplete { held, refused }) = outcome else {
        panic!("not an incomplete rename: {outcome:?}");
    };
    assert_eq!(held, FULL);
    assert_eq!(
        refused,
        vec![answer(IndexKind::Name, HandlePublishOutcome::KeyFull)]
    );
    let kept = scene.own().unwrap();
    assert_eq!(*kept.current().unwrap().name(), name("alicia"));
    assert_eq!(
        kept.current().unwrap().found(),
        PublicationState::FullHandleOnly
    );
    // An entry that a key holds started the clock.
    assert_eq!(kept.name_published_at(), Some(NOW + DAY));
}

#[test]
fn a_new_entry_that_no_key_holds_does_not_start_the_rename_clock() {
    let (scene, mut node, outcome) = rename_answered(&[CAP, CAP]);
    let Err(UsernameError::RenameIncomplete { held, refused }) = outcome else {
        panic!("not an incomplete rename: {outcome:?}");
    };
    assert_eq!(held, IndexKeys::NONE);
    assert_eq!(refused.len(), 2);
    assert_eq!(scene.own().unwrap().name_published_at(), None);
    // The user picks another name at once: no rename limit applies.
    let again = block_on(scene.publish(&mut node, &wanted("alicia_b", STATE_3)));
    assert!(again.is_ok(), "{again:?}");
}

/// Publishes `text` in `state` at `node`, which takes it at `now`, and asserts that the 24 hours
/// start there: another name is refused until they are over.
#[track_caller]
fn assert_taking_starts_the_clock(
    scene: &Scene,
    node: &mut Node,
    (text, state): (&str, PublicationState),
    now: u64,
) {
    block_on(scene.publish(node, &wanted(text, state))).unwrap();

    assert_eq!(scene.own().unwrap().name_published_at(), Some(now));
    scene.move_clock(DAY - 1);
    let too_soon = block_on(scene.publish(node, &wanted("bobby", STATE_2)));
    assert!(
        matches!(
            too_soon,
            Err(UsernameError::Refused(PublicationRefusal::RenameTooSoon { available_at }))
                if available_at == now + DAY
        ),
        "{too_soon:?}"
    );
}

#[test]
fn a_name_refused_and_then_taken_starts_the_rename_clock() {
    let (scene, _) = refused_with(CAP);
    scene.move_clock(60);

    assert_taking_starts_the_clock(&scene, &mut Node::default(), ("alice", STATE_2), NOW + 60);
}

#[test]
fn a_new_name_refused_in_a_rename_and_then_taken_starts_the_rename_clock() {
    let (scene, mut node, _) = rename_answered(&[CAP, CAP]);
    scene.move_clock(60);

    assert_taking_starts_the_clock(&scene, &mut node, ("alicia", STATE_3), NOW + DAY + 60);
}

/// The name was published before, so an entry that no key takes changes nothing about its time.
#[test]
fn a_name_withdrawn_and_published_again_keeps_its_time_also_when_no_key_takes_it() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_2))).unwrap();
    block_on(scene.publish(&mut node, &wanted("alice", PublicationState::NotPublished))).unwrap();
    scene.move_clock(60);

    let error = refused_name(&scene, &mut node, "alice", false);

    assert_plain_refusal(&error, "alice");
    assert_eq!(scene.own().unwrap().name_published_at(), Some(NOW));
    block_on(scene.publish(&mut node, &wanted("alice", STATE_2))).unwrap();
    assert_eq!(scene.own().unwrap().name_published_at(), Some(NOW));
}

/// Publishes `text` in state 2 at a node that refuses the entry: in this call, or when `resumed`
/// in the next one, which sends the entry again after its first request was lost.
fn refused_name(scene: &Scene, node: &mut Node, text: &str, resumed: bool) -> UsernameError {
    let wish = wanted(text, STATE_2);
    if resumed {
        node.fail_on = Some(node.calls + 1);
        let lost = block_on(scene.publish(node, &wish));
        assert!(matches!(lost, Err(UsernameError::Transport(_))), "{lost:?}");
        node.fail_on = None;
    }
    node.answers.push_back(CAP);
    block_on(scene.publish(node, &wish)).unwrap_err()
}

/// Asserts that `error` is a refusal of `text` under its one key, with nothing withdrawn before.
#[track_caller]
fn assert_plain_refusal(error: &UsernameError, text: &str) {
    let UsernameError::NodeRefused {
        name: refused_name,
        held,
        refused,
    } = error
    else {
        panic!("not a plain refusal: {error:?}");
    };
    assert_eq!(*refused_name, name(text));
    assert_eq!(*held, IndexKeys::NONE);
    assert_eq!(*refused, [answer(IndexKind::FullHandle, CAP)]);
}

#[test]
fn a_second_name_after_a_first_that_no_node_took_is_a_plain_refusal() {
    let (scene, _) = refused_with(CAP);

    let error = refused_name(&scene, &mut Node::default(), "bobby", false);

    assert_plain_refusal(&error, "bobby");
}

#[test]
fn a_second_name_after_a_first_that_no_node_took_is_a_plain_refusal_in_a_later_call() {
    let (scene, _) = refused_with(CAP);

    let error = refused_name(&scene, &mut Node::default(), "bobby", true);

    assert_plain_refusal(&error, "bobby");
}

#[test]
fn a_third_name_after_a_failed_rename_is_a_plain_refusal() {
    let (scene, mut node, _) = rename_answered(&[CAP, CAP]);

    let error = refused_name(&scene, &mut node, "bobby", false);

    assert_plain_refusal(&error, "bobby");
}

#[test]
fn a_third_name_after_a_failed_rename_is_a_plain_refusal_in_a_later_call() {
    let (scene, mut node, _) = rename_answered(&[CAP, CAP]);

    let error = refused_name(&scene, &mut node, "bobby", true);

    assert_plain_refusal(&error, "bobby");
}

#[test]
fn an_entry_whose_result_is_lost_on_the_wire_does_start_the_rename_clock() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    scene.move_clock(DAY);
    // Calls 3 and 4 are the withdrawals; call 5 is the new entry.
    node.fail_on = Some(5);
    let lost = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3)));
    assert!(matches!(lost, Err(UsernameError::Transport(_))));
    assert_eq!(scene.own().unwrap().name_published_at(), Some(NOW + DAY));
    node.fail_on = None;
    let too_soon = block_on(scene.publish(&mut node, &wanted("alicia_b", STATE_3)));
    assert!(matches!(
        too_soon,
        Err(UsernameError::Refused(
            PublicationRefusal::RenameTooSoon { .. }
        ))
    ));
}

#[test]
fn the_new_entry_waits_for_every_withdrawal_and_a_retry_sends_the_same_bytes() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    scene.move_clock(DAY);
    // Call 3 is the first withdrawal, call 4 (the name key) fails.
    node.fail_on = Some(4);
    let failed = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3)));
    assert!(matches!(failed, Err(UsernameError::Transport(_))));
    assert_eq!(node.sent.len(), 3);
    let kept = scene.own().unwrap();
    let (left, withdrawal) = kept.pending().unwrap().next_unsent().unwrap();
    assert_eq!(left, IndexKind::Name);
    node.fail_on = None;
    block_on(scene.publish(&mut node, &wanted("alicia", STATE_3))).unwrap();
    // The name key got the withdrawal that was signed for it at first, then the entry went.
    assert_eq!(node.sent[3].2, withdrawal);
    assert_ne!(node.sent[2].2, withdrawal);
    assert_eq!(scene.read(&node, 3).kind(), HandleKind::Withdrawal);
    assert_eq!(scene.read(&node, 4).name().as_str(), "alicia");
    assert_eq!(scene.own().unwrap().last_version(), 3);
}

#[test]
fn a_new_entry_refused_when_a_later_call_resumes_it_still_ends_the_rename() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    scene.move_clock(DAY);
    // Calls 3 and 4 are the withdrawals; call 5, the new entry, is lost.
    node.fail_on = Some(5);
    let lost = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3)));
    assert!(matches!(lost, Err(UsernameError::Transport(_))));
    node.fail_on = None;
    node.answers = [
        HandlePublishOutcome::Stored { version: 3 },
        HandlePublishOutcome::KeyFull,
    ]
    .into();
    let resumed = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3)));
    let Err(UsernameError::RenameIncomplete { held, refused }) = resumed else {
        panic!("not an incomplete rename: {resumed:?}");
    };
    assert_eq!(held, FULL);
    assert_eq!(
        refused,
        vec![answer(IndexKind::Name, HandlePublishOutcome::KeyFull)]
    );
}

#[test]
fn a_rename_refused_after_its_first_key_was_stored_earlier_names_that_key() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    scene.move_clock(DAY);
    // Calls 3 and 4 are the withdrawals and call 5 stores the full handle; call 6, the name key,
    // is lost.
    node.fail_on = Some(6);
    let lost = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3)));
    assert!(matches!(lost, Err(UsernameError::Transport(_))));
    node.fail_on = None;
    node.answers = [HandlePublishOutcome::KeyFull].into();

    let resumed = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3)));

    let Err(UsernameError::RenameIncomplete { held, refused }) = resumed else {
        panic!("not an incomplete rename: {resumed:?}");
    };
    assert_eq!(held, FULL, "an earlier call stored it");
    assert_eq!(
        refused,
        [answer(IndexKind::Name, HandlePublishOutcome::KeyFull)]
    );
    assert_eq!(scene.own().unwrap().name_published_at(), Some(NOW + DAY));
}

#[test]
fn a_resumed_entry_that_is_no_rename_is_a_plain_refusal() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    node.fail_on = Some(2);
    let lost = block_on(scene.publish(&mut node, &wanted("alice", STATE_3)));
    assert!(matches!(lost, Err(UsernameError::Transport(_))));
    node.fail_on = None;
    node.answers = [HandlePublishOutcome::KeyFull].into();
    let resumed = block_on(scene.publish(&mut node, &wanted("alice", STATE_3)));
    assert!(
        matches!(resumed, Err(UsernameError::NodeRefused { .. })),
        "{resumed:?}"
    );
}

#[test]
fn a_withdrawal_the_node_refuses_stops_the_rename_before_the_new_entry() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    serve(&mut node, 0);
    scene.move_clock(DAY);
    node.answers = [HandlePublishOutcome::Stale { current: 7 }; 2].into();
    let outcome = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3)));
    assert!(
        matches!(outcome, Err(UsernameError::NodeRefused { .. })),
        "{outcome:?}"
    );
    for (_, _, record) in &node.sent[2..] {
        assert_ne!(
            verify_served(
                std::slice::from_ref(record),
                &network(),
                IndexKind::FullHandle,
                scene.keys_of("alicia").0,
                &scene.config,
                NOW + DAY
            )
            .len(),
            1,
            "no entry of the new name was sent"
        );
    }
}

/// `count` records no verifier would take, under `key`.
fn junk(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|at| vec![u8::try_from(at).unwrap(); 8])
        .collect()
}

#[test]
fn a_full_new_name_key_stops_a_rename_before_the_first_withdrawal() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    scene.move_clock(DAY);
    node.served.insert(scene.keys_of("alicia").1, junk(32));
    let sent = node.sent.len();
    let outcome = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3)));
    let Err(UsernameError::NodeRefused { held, refused, .. }) = outcome else {
        panic!("not a refusal: {outcome:?}");
    };
    assert_eq!(held, IndexKeys::NONE);
    assert_eq!(
        refused,
        vec![answer(IndexKind::Name, HandlePublishOutcome::KeyFull)]
    );
    assert_eq!(node.sent.len(), sent, "nothing was sent");
    assert_eq!(scene.own().unwrap().last_version(), 1, "nothing was signed");
}

#[test]
fn a_full_new_name_key_also_stops_a_rename_after_the_old_name_was_unpublished() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    block_on(scene.publish(&mut node, &wanted("alice", PublicationState::NotPublished))).unwrap();
    scene.move_clock(DAY);
    node.served.insert(scene.keys_of("alicia").1, junk(32));
    let sent = node.sent.len();
    let outcome = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3)));
    assert!(
        matches!(outcome, Err(UsernameError::NodeRefused { .. })),
        "{outcome:?}"
    );
    assert_eq!(node.sent.len(), sent, "nothing was sent");
}

#[test]
fn a_refused_entry_under_the_same_name_is_a_plain_refusal_not_a_half_done_rename() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    node.answers = [HandlePublishOutcome::KeyFull].into_iter().collect();
    let outcome = block_on(scene.publish(&mut node, &wanted("alice", STATE_3)));
    let Err(UsernameError::NodeRefused { refused, .. }) = outcome else {
        panic!("not a plain refusal: {outcome:?}");
    };
    assert_eq!(
        refused,
        vec![answer(IndexKind::Name, HandlePublishOutcome::KeyFull)]
    );
}

/// Alice in state 3 on a node that serves her entry, then `to`, with the node answering `answers`
/// to the withdrawal: the choice and the held keys the device keeps, and how many keys the
/// withdrawal was sent under.
fn after_refused_withdrawals(
    to: PublicationState,
    answers: &[HandlePublishOutcome],
) -> (PublicationState, IndexKeys, usize) {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    serve(&mut node, 0);
    let sent = node.sent.len();
    node.answers = answers.iter().copied().collect();
    let refused = block_on(scene.publish(&mut node, &wanted("alice", to)));
    assert!(
        matches!(refused, Err(UsernameError::NodeRefused { .. })),
        "{refused:?}"
    );
    let own = scene.own().unwrap();
    let current = own.current().unwrap();
    (current.choice(), current.held(), node.sent.len() - sent)
}

#[test]
fn a_withdrawal_the_node_refuses_leaves_its_key_in_the_state() {
    let refused = HandlePublishOutcome::Refused(HandleRefusedStep::Signature);
    let stored = HandlePublishOutcome::Stored { version: 2 };
    assert_eq!(
        after_refused_withdrawals(PublicationState::FullHandleOnly, &[refused]),
        (PublicationState::FullHandleOnly, BOTH, 1),
        "the name key is still held, and it is not wanted"
    );
    assert_eq!(
        after_refused_withdrawals(PublicationState::NotPublished, &[stored, refused]),
        (PublicationState::NotPublished, NAME, 2),
        "only the name key is still held"
    );
    assert_eq!(
        after_refused_withdrawals(PublicationState::NotPublished, &[refused, stored]),
        (PublicationState::NotPublished, BOTH, 1),
        "it stops at the first refusal"
    );
}

#[test]
fn a_change_of_state_under_the_same_name_keeps_the_time_the_name_was_introduced() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    let introduced = scene.own().unwrap().name_published_at();
    scene.move_clock(60);
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    assert_eq!(scene.own().unwrap().name_published_at(), introduced);
}

#[test]
fn a_clock_that_went_back_within_the_skew_signs_the_next_record_with_the_held_published_at() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    scene.clock.set_back(Duration::from_secs(200));
    let sent = node.sent.len();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    assert_eq!(scene.read(&node, sent).published_at(), NOW);
    assert_eq!(scene.own().unwrap().last_published_at(), NOW);
    // The clock stands before the held time: the next step does not lower it.
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    assert_eq!(scene.read(&node, sent + 1).published_at(), NOW);
}

#[test]
fn a_clock_ahead_of_the_held_published_at_moves_it_forward() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    scene.move_clock(60);
    let sent = node.sent.len();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    assert_eq!(scene.read(&node, sent).published_at(), NOW + 60);
    assert_eq!(scene.own().unwrap().last_published_at(), NOW + 60);
}

#[test]
fn a_record_every_node_refused_does_not_raise_the_floor_and_a_later_publish_works() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    assert_eq!(scene.own().unwrap().last_published_at(), NOW);
    // A clock pushed years ahead signs the next step, and the node refuses its time.
    let years = 3 * 365 * DAY;
    scene.move_clock(years);
    node.answers
        .push_back(HandlePublishOutcome::Refused(HandleRefusedStep::Time));
    let outcome = block_on(scene.publish(&mut node, &wanted("alice", STATE_3)));
    assert!(
        matches!(outcome, Err(UsernameError::NodeRefused { .. })),
        "{outcome:?}"
    );
    assert_eq!(
        scene.own().unwrap().last_published_at(),
        NOW,
        "a refused record supersedes nothing"
    );
    // The clock is right again: the next step is signed at the clock, and held.
    scene.clock.set_back(Duration::from_secs(years));
    let sent = node.sent.len();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    assert_eq!(scene.read(&node, sent).published_at(), NOW);
    assert_eq!(scene.own().unwrap().last_published_at(), NOW);
}

#[test]
fn an_account_id_failure_is_a_core_error_and_never_a_clock_error() {
    // The account id comes from the keys of a seed, so no seed makes it fail without a fake
    // library: this checks the conversion that `index_key` and `check_room` rely on instead.
    let failure = CoreError::from(CryptoError::Internal);
    assert!(matches!(
        UsernameError::from(failure),
        UsernameError::Core(_)
    ));
}

#[test]
fn a_clock_before_1970_is_a_clock_error_and_signs_nothing() {
    let scene = Scene::new();
    let mut node = Node::default();
    scene.clock.set_back(Duration::from_secs(NOW + 1));
    let outcome = block_on(scene.publish(&mut node, &wanted("alice", STATE_3)));
    assert!(
        matches!(outcome, Err(UsernameError::Clock(_))),
        "{outcome:?}"
    );
    assert_eq!(node.sent.len(), 0);
    assert!(scene.own().is_none());
}

#[test]
fn a_rename_stops_before_the_withdrawal_at_the_capacity_the_node_reports() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    scene.move_clock(DAY);
    // The node holds at most 3 accounts under a name key and 3 are there.
    node.key_capacity = Some(3);
    node.served.insert(scene.keys_of("alicia").1, junk(3));
    let sent = node.sent.len();
    let outcome = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3)));
    assert!(
        matches!(outcome, Err(UsernameError::NodeRefused { .. })),
        "{outcome:?}"
    );
    assert_eq!(node.sent.len(), sent, "the old name was not withdrawn");
    assert_eq!(scene.own().unwrap().last_version(), 1, "nothing was signed");
    // One place less taken: the rename goes through.
    node.served.insert(scene.keys_of("alicia").1, junk(2));
    assert!(block_on(scene.publish(&mut node, &wanted("alicia", STATE_3))).is_ok());
}

#[test]
fn a_name_key_with_room_does_not_stop_a_rename() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    scene.move_clock(DAY);
    node.served.insert(scene.keys_of("alicia").1, junk(31));
    assert!(block_on(scene.publish(&mut node, &wanted("alicia", STATE_3))).is_ok());
}

#[test]
fn a_name_key_the_account_itself_holds_has_room_for_the_rename_to_it() {
    let (other_device, scene) = (Scene::new(), Scene::new());
    let mut node = Node::default();
    block_on(other_device.publish(&mut node, &wanted("alicia", STATE_3))).unwrap();
    serve(&mut node, 0);
    node.served
        .get_mut(&scene.keys_of("alicia").1)
        .expect("the entry of the first device is served")
        .extend(junk(31));
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    scene.move_clock(DAY);
    assert!(block_on(scene.publish(&mut node, &wanted("alicia", STATE_3))).is_ok());
}

/// A scene whose account comes from `seed`.
fn scene_of(seed: &[u8; 64]) -> Scene {
    Scene {
        account: Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap(),
        ..Scene::new()
    }
}

/// Makes the node serve what it was sent since `from`, under the key it came
/// under.
fn serve(node: &mut Node, from: usize) {
    let sent: Vec<_> = node.sent[from..]
        .iter()
        .map(|(_, key, record)| (*key, record.clone()))
        .collect();
    for (key, record) in sent {
        node.served.entry(key).or_default().push(record);
    }
}

async fn lookup(scene: &Scene, node: &mut Node, text: &str) -> HandleLookup {
    let suffix = HandleSuffix::of(&scene.account.account_id().unwrap());
    scene
        .profile
        .lookup_handle(&network(), &name(text), &suffix, &scene.config, node)
        .await
        .unwrap()
}

async fn search(scene: &Scene, node: &mut Node, text: &str) -> Vec<AccountHandle> {
    scene
        .profile
        .search_handles(&network(), &name(text), &scene.config, node)
        .await
        .unwrap()
}

#[test]
fn a_lookup_of_an_empty_key_is_not_found() {
    let scene = Scene::new();
    let mut node = Node::default();
    assert_eq!(
        block_on(lookup(&scene, &mut node, "alice")),
        HandleLookup::NotFound
    );
}

#[test]
fn a_lookup_names_the_account_that_holds_the_key() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    serve(&mut node, 0);
    let HandleLookup::Accounts(found) = block_on(lookup(&scene, &mut node, "alice")) else {
        panic!("nothing found");
    };
    let [LookedUp::Found(hit)] = found.as_slice() else {
        panic!("not one found account: {found:?}");
    };
    assert_eq!(
        hit.account_id,
        *scene.account.account_id().unwrap().as_bytes()
    );
    assert_eq!((hit.name.as_str(), hit.version), ("alice", 1));
}

#[test]
fn a_lookup_says_withdrawn_when_the_newest_record_of_an_account_is_a_withdrawal() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    block_on(scene.publish(&mut node, &wanted("alice", PublicationState::NotPublished))).unwrap();
    serve(&mut node, 0);
    let HandleLookup::Accounts(found) = block_on(lookup(&scene, &mut node, "alice")) else {
        panic!("nothing found");
    };
    assert!(matches!(found.as_slice(), [LookedUp::Withdrawn(hit)] if hit.version == 2));
}

#[test]
fn a_lookup_of_a_key_two_accounts_hold_lists_both() {
    let (first, second) = (Scene::new(), scene_of(mothers::provisioning_b()));
    let mut node = Node::default();
    block_on(first.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    // The second account's record is put under the first's key, as a grinder
    // would: it fails the key check and is dropped, so only one is listed.
    serve(&mut node, 0);
    block_on(second.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    let key = first.keys_of("alice").0;
    node.served
        .entry(key)
        .or_default()
        .push(node.sent.last().unwrap().2.clone());
    let HandleLookup::Accounts(found) = block_on(lookup(&first, &mut node, "alice")) else {
        panic!("nothing found");
    };
    assert_eq!(found.len(), 1);
}

#[test]
fn a_search_lists_found_accounts_only_and_an_empty_list_is_a_result() {
    let scene = Scene::new();
    let mut node = Node::default();
    assert_eq!(
        block_on(search(&scene, &mut node, "alice")),
        Vec::<AccountHandle>::new()
    );
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    serve(&mut node, 0);
    let listed = block_on(search(&scene, &mut node, "alice"));
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].version, 1);
}

#[test]
fn a_search_does_not_list_an_account_that_withdrew_from_the_name_key() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    serve(&mut node, 0);
    assert_eq!(
        block_on(search(&scene, &mut node, "alice")),
        Vec::<AccountHandle>::new()
    );
}

#[test]
fn a_search_reads_every_page_of_the_name_key() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    // Eight records that no verifier takes come first, so the real one is on the
    // second page.
    let name_key = scene.keys_of("alice").1;
    let mut records = junk(8);
    records.extend(node.sent[1..].iter().map(|(_, _, record)| record.clone()));
    node.served.insert(name_key, records);
    assert_eq!(block_on(search(&scene, &mut node, "alice")).len(), 1);
}

/// Asserts that `error` gives `expected` as the username of the refused step to the program, and
/// that its two texts, which end in logs, hold no username.
#[track_caller]
fn assert_names_only_in_its_field(error: &UsernameError, expected: &str) {
    let UsernameError::NodeRefused { name, .. } = error else {
        panic!("not a node refusal: {error:?}");
    };
    assert_eq!(name.as_str(), expected);
    for text in [error.to_string(), format!("{error:?}")] {
        for username in ["alice", "alicia"] {
            assert!(!text.to_lowercase().contains(username), "{text}");
        }
    }
}

/// The withdrawal of `alice` waited, and the call that sends it goes on to `alicia`, whose name
/// key is full: the refusal is about `alicia`.
#[test]
fn a_refusal_for_no_room_names_the_new_name_when_a_kept_withdrawal_went_first() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    node.fail_on = Some(3);
    let lost = block_on(scene.publish(&mut node, &wanted("alice", PublicationState::NotPublished)));
    assert!(matches!(lost, Err(UsernameError::Transport(_))));
    node.fail_on = None;
    scene.move_clock(DAY);
    node.served.insert(scene.keys_of("alicia").1, junk(32));

    let error = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3))).unwrap_err();

    assert!(
        matches!(&error, UsernameError::NodeRefused { refused, .. }
            if *refused == [answer(IndexKind::Name, HandlePublishOutcome::KeyFull)]),
        "{error:?}"
    );
    assert_eq!(node.sent.len(), 4, "the withdrawal of alice was sent");
    assert_names_only_in_its_field(&error, "alicia");
}

#[test]
fn a_refusal_of_the_withdrawal_in_a_rename_names_the_old_name() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    serve(&mut node, 0);
    scene.move_clock(DAY);
    node.answers = [HandlePublishOutcome::KeyFull].into();

    let error = block_on(scene.publish(&mut node, &wanted("alicia", STATE_3))).unwrap_err();

    assert_names_only_in_its_field(&error, "alice");
}

/// The `Debug` text says what happened and at which key, and marks that the username is left out.
#[test]
fn the_debug_text_of_an_error_names_the_failure_and_leaves_out_the_username_of_the_step() {
    let (_, error) = refused_with(HandlePublishOutcome::KeyFull);
    assert_eq!(
        format!("{error:?}"),
        "NodeRefused { held: IndexKeys { full_handle: false, name: false }, \
         refused: [KeyOutcome { kind: FullHandle, outcome: KeyFull }], .. }"
    );
    let stopped = UsernameError::RenameIncomplete {
        held: IndexKeys::NONE,
        refused: vec![answer(IndexKind::Name, HandlePublishOutcome::ShareFull)],
    };
    assert_eq!(
        format!("{stopped:?}"),
        "RenameIncomplete { held: IndexKeys { full_handle: false, name: false }, \
         refused: [KeyOutcome { kind: Name, outcome: ShareFull }] }"
    );
    let clock = UsernameError::Clock(CryptoError::ClockBeforeEpoch);
    assert_eq!(format!("{clock:?}"), "Clock(ClockBeforeEpoch)");
    let used_up = UsernameError::VersionExhausted;
    assert_eq!(format!("{used_up:?}"), "VersionExhausted");
}
