// SPDX-License-Identifier: AGPL-3.0-only
//! A username the person took back is never published again by a renewal or by a step an earlier
//! call left kept, and it counts as withdrawn only when a node holds no entry for it any more
//! (ADR 0030 section 3). The node is the honest double of `far_future`, which refuses an expired
//! record and serves what it holds, or the scripted one where a test fixes the answer.

use pigeon_core::handle_publication::held_entries_from;
use pigeon_proto::directory::HandleRefusedStep;
use pigeon_proto::handle_entry::{HANDLE_ENTRY_LIFETIME_SECONDS, SignedHandleEntry};
use pigeon_store::own_handles::PendingStep;

use super::far_future::HonestNode;
use super::served::{ServedEntry, served_entry_of};
use super::*;

const STATE_1: PublicationState = PublicationState::NotPublished;
const STATE_2: PublicationState = PublicationState::FullHandleOnly;
const STATE_3: PublicationState = PublicationState::FindableByName;
const TIME: HandlePublishOutcome = HandlePublishOutcome::Refused(HandleRefusedStep::Time);
const STALE: HandlePublishOutcome = HandlePublishOutcome::Stale { current: 7 };

type Sent = (IndexKind, [u8; 32], Vec<u8>);

/// The kind, the index and the version of each record of `sent`, in order.
fn steps(sent: &[Sent]) -> Vec<(HandleKind, IndexKind, u64)> {
    sent.iter()
        .map(|(index, _, record)| {
            let fields = SignedHandleEntry::decode(record).unwrap().fields;
            (fields.kind, *index, fields.version)
        })
        .collect()
}

/// The indexes under which an entry is among `sent`.
fn entries(sent: &[Sent]) -> Vec<IndexKind> {
    steps(sent)
        .into_iter()
        .filter(|(kind, ..)| *kind == HandleKind::Entry)
        .map(|(_, index, _)| index)
        .collect()
}

impl Scene {
    async fn renew_now<N: UsernameNode>(
        &self,
        node: &mut N,
    ) -> Result<UsernameOutcome, UsernameError> {
        self.profile
            .renew_username_if_due(&self.account, &network(), &self.config, node)
            .await
    }

    /// What people may find, by the own record.
    fn found(&self) -> PublicationState {
        self.own().unwrap().current().unwrap().found()
    }

    /// The keys a node may still hold, by the own record.
    fn held(&self) -> IndexKeys {
        self.own().unwrap().current().unwrap().held()
    }

    /// A record of `alice` for the key of `index` that another device of the account signed as
    /// `version` at `NOW`.
    fn of_another_device(&self, kind: HandleKind, index: IndexKind, version: u64) -> Vec<u8> {
        self.signed_for(kind, index, version, NOW)
    }
}

/// `alice` published as `state` on an honest node, at `NOW`.
fn published(state: PublicationState) -> (Scene, HonestNode) {
    let scene = Scene::new();
    let mut node = HonestNode::at(NOW);
    block_on(scene.publish(&mut node, &wanted("alice", state))).unwrap();
    (scene, node)
}

/// The clock of the device and the clock of the node move `seconds` forward.
fn pass(scene: &Scene, node: &mut HonestNode, seconds: u64) {
    scene.move_clock(seconds);
    node.clock += seconds;
}

#[track_caller]
fn assert_lost(outcome: &Result<UsernameOutcome, UsernameError>) {
    assert!(
        matches!(outcome, Err(UsernameError::Transport(_))),
        "{outcome:?}"
    );
}

#[track_caller]
fn assert_refused(outcome: &Result<UsernameOutcome, UsernameError>) {
    assert!(
        matches!(outcome, Err(UsernameError::NodeRefused { .. })),
        "{outcome:?}"
    );
}

/// Three daily calls of the renewal, whatever each comes to.
fn renew_for_three_days(scene: &Scene, node: &mut HonestNode) {
    for _ in 0..3 {
        let _ = block_on(scene.renew_now(node));
        pass(scene, node, DAY);
    }
}

#[test]
fn a_kept_withdrawal_older_than_90_days_never_publishes_the_name_again() {
    let (scene, mut node) = published(STATE_3);
    node.script.push_back(None);
    assert_lost(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_1)),
    ));
    let asked = node.sent.len();
    pass(&scene, &mut node, 91 * DAY);

    renew_for_three_days(&scene, &mut node);

    assert_eq!(entries(&node.sent[asked..]), []);
    assert_eq!((scene.held(), scene.found()), (IndexKeys::NONE, STATE_1));
    assert!(scene.own().unwrap().pending().is_none());
}

#[test]
fn a_rename_stopped_at_its_withdrawal_for_over_90_days_publishes_neither_name() {
    let (scene, mut node) = published(STATE_3);
    pass(&scene, &mut node, DAY);
    node.script.push_back(None);
    assert_lost(&block_on(
        scene.publish(&mut node, &wanted("alicia", STATE_3)),
    ));
    let asked = node.sent.len();
    pass(&scene, &mut node, 91 * DAY);

    renew_for_three_days(&scene, &mut node);

    assert_eq!(entries(&node.sent[asked..]), []);
    assert_eq!((scene.held(), scene.found()), (IndexKeys::NONE, STATE_1));
}

#[test]
fn leaving_by_name_unanswered_for_over_90_days_renews_the_full_key_only() {
    let (scene, mut node) = published(STATE_3);
    node.script.push_back(None);
    assert_lost(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_2)),
    ));
    let asked = node.sent.len();
    pass(&scene, &mut node, 91 * DAY);

    renew_for_three_days(&scene, &mut node);

    assert_eq!(entries(&node.sent[asked..]), [IndexKind::FullHandle]);
    assert_eq!((scene.held(), scene.found()), (FULL, STATE_2));
}

#[test]
fn a_withdrawal_replaces_an_entry_that_was_never_confirmed() {
    let scene = Scene::new();
    let mut node = HonestNode::at(NOW);
    node.script.push_back(None);
    assert_lost(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_3)),
    ));

    block_on(scene.publish(&mut node, &wanted("alice", STATE_1))).unwrap();

    assert_eq!(
        steps(&node.sent),
        [
            (HandleKind::Withdrawal, IndexKind::FullHandle, 2),
            (HandleKind::Withdrawal, IndexKind::Name, 2)
        ]
    );
    assert_eq!(scene.held(), IndexKeys::NONE);
}

#[test]
fn narrowing_over_a_kept_entry_never_sends_it_under_the_name_key() {
    let scene = Scene::new();
    let mut node = HonestNode::at(NOW);
    node.script.push_back(None);
    assert_lost(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_3)),
    ));

    block_on(scene.publish(&mut node, &wanted("alice", STATE_2))).unwrap();
    block_on(scene.renew_now(&mut node)).unwrap();

    assert_eq!(
        steps(&node.sent),
        [
            (HandleKind::Withdrawal, IndexKind::Name, 2),
            (HandleKind::Entry, IndexKind::FullHandle, 3)
        ],
        "the entry that never arrived is signed again, for the full handle alone"
    );
    assert_eq!((scene.held(), scene.found()), (FULL, STATE_2));
    assert_eq!(scene.own().unwrap().entries_from(), Some(NOW));
}

#[test]
fn a_withdrawal_answered_stale_is_followed_by_no_entry() {
    let (scene, mut node) = published(STATE_3);
    let (full, by_name) = scene.keys_of("alice");
    for (index, key) in [(IndexKind::FullHandle, full), (IndexKind::Name, by_name)] {
        node.plant(
            index,
            key,
            scene.of_another_device(HandleKind::Entry, index, 7),
        );
    }

    let refused = block_on(scene.publish(&mut node, &wanted("alice", STATE_1)));

    let Err(UsernameError::NodeRefused { held, refused, .. }) = refused else {
        panic!("not a refusal: {refused:?}");
    };
    assert_eq!((held, refused.len()), (IndexKeys::NONE, 2));
    assert!(refused.iter().all(|answer| answer.outcome == STALE));
    let sent = node.sent.len();
    for _ in 0..2 {
        assert_eq!(
            block_on(scene.renew_now(&mut node)).unwrap(),
            UsernameOutcome::Unchanged
        );
    }
    assert_eq!(node.sent.len(), sent, "nothing more was sent");
    assert_eq!((scene.held(), scene.found()), (BOTH, STATE_3));
    assert!(scene.own().unwrap().pending().is_none());

    assert_refused(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_1)),
    ));
    assert_eq!(
        steps(&node.sent[sent..]),
        [
            (HandleKind::Withdrawal, IndexKind::FullHandle, 3),
            (HandleKind::Withdrawal, IndexKind::Name, 3)
        ],
        "the person asked again"
    );
}

#[test]
fn a_withdrawal_dated_by_a_clock_left_behind_is_signed_again_once_the_clock_is_right() {
    let (scene, mut node) = published(STATE_3);
    scene.clock.set_back(Duration::from_secs(100 * DAY));
    assert_refused(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_1)),
    ));
    assert_eq!((scene.held(), scene.found()), (BOTH, STATE_3));
    assert_eq!(scene.own().unwrap().last_version(), 2);
    scene.move_clock(100 * DAY);
    let asked = node.sent.len();

    let renewed = block_on(scene.renew_now(&mut node));

    assert_eq!(
        steps(&node.sent[asked..]),
        [
            (HandleKind::Withdrawal, IndexKind::FullHandle, 2),
            (HandleKind::Withdrawal, IndexKind::FullHandle, 3),
            (HandleKind::Withdrawal, IndexKind::Name, 3)
        ],
        "the kept bytes once, then one new withdrawal"
    );
    assert!(
        matches!(&renewed, Ok(UsernameOutcome::Published { results }) if results.len() == 2),
        "{renewed:?}"
    );
    assert_eq!((scene.held(), scene.found()), (IndexKeys::NONE, STATE_1));
}

/// `alice` held under her bare name only: the node took the entry under the name key, and held a
/// newer record of the account under the full handle.
fn lone_name_key() -> (Scene, Node) {
    let scene = Scene::new();
    let mut node = Node {
        answers: [STALE, HandlePublishOutcome::Stored { version: 1 }].into(),
        ..Node::default()
    };
    assert_refused(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_3)),
    ));
    (scene, node)
}

#[test]
fn a_lone_name_key_is_withdrawn_under_the_name_key_only() {
    let (scene, mut node) = lone_name_key();
    assert_eq!(scene.found(), STATE_3);
    let asked = node.sent.len();

    block_on(scene.publish(&mut node, &wanted("alice", STATE_1))).unwrap();

    assert_eq!(
        steps(&node.sent[asked..]),
        [(HandleKind::Withdrawal, IndexKind::Name, 2)]
    );
    assert_eq!((scene.held(), scene.found()), (IndexKeys::NONE, STATE_1));
}

/// The node serves nothing under the key after any refusal, and after `Stale` the withdrawal
/// that another device of the account signed.
#[test]
fn a_withdrawal_is_done_when_the_node_serves_no_entry_whatever_it_answered() {
    for answer in [
        HandlePublishOutcome::KeyFull,
        HandlePublishOutcome::AccountCapReached,
        HandlePublishOutcome::ShareFull,
        HandlePublishOutcome::IdentityLimitReached,
        HandlePublishOutcome::Refused(HandleRefusedStep::NotAdmitted),
        TIME,
        STALE,
    ] {
        let scene = Scene::new();
        let mut node = Node::default();
        block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
        scene.move_clock(60);
        if answer == STALE {
            let (full, by_name) = scene.keys_of("alice");
            for (index, key) in [(IndexKind::FullHandle, full), (IndexKind::Name, by_name)] {
                let withdrawn = scene.of_another_device(HandleKind::Withdrawal, index, 7);
                node.served.insert(key, vec![withdrawn]);
            }
        }
        node.answers = [answer; 2].into();

        let outcome = block_on(scene.publish(&mut node, &wanted("alice", STATE_1)));

        assert_eq!(
            outcome.ok(),
            Some(UsernameOutcome::Published { results: vec![] }),
            "{answer:?}"
        );
        assert_eq!(scene.held(), IndexKeys::NONE, "{answer:?}");
        let own = scene.own().unwrap();
        assert!(own.pending().is_none(), "{answer:?}");
        assert_eq!(
            own.last_published_at(),
            NOW,
            "{answer:?}: no node held the withdrawal"
        );
    }
}

/// Every refusal that does not say that another device signed a newer record.
const NOT_TAKEN: [HandlePublishOutcome; 6] = [
    HandlePublishOutcome::KeyFull,
    HandlePublishOutcome::AccountCapReached,
    HandlePublishOutcome::ShareFull,
    HandlePublishOutcome::IdentityLimitReached,
    HandlePublishOutcome::Refused(HandleRefusedStep::Signature),
    TIME,
];

#[test]
fn a_withdrawal_refused_over_a_served_entry_stays_as_signed_and_is_sent_again() {
    for answer in NOT_TAKEN {
        let (scene, mut node) = published(STATE_3);
        let asked = node.sent.len();
        node.script = [Some(answer); 2].into();

        let refused = block_on(scene.publish(&mut node, &wanted("alice", STATE_1)));

        assert!(
            matches!(&refused, Err(UsernameError::NodeRefused { refused, .. })
                if *refused == [KeyOutcome { kind: IndexKind::FullHandle, outcome: answer }]),
            "{refused:?}"
        );
        let kept = scene.own().unwrap();
        assert_eq!(kept.pending().unwrap().unsent(), BOTH, "{answer:?}");
        assert_eq!((scene.held(), scene.found()), (BOTH, STATE_3), "{answer:?}");
        assert_refused(&block_on(scene.renew_now(&mut node)));
        assert_eq!(
            scene.own().unwrap(),
            kept,
            "{answer:?}: nothing was written"
        );
        block_on(scene.renew_now(&mut node)).unwrap();

        let step = kept.pending().unwrap();
        let full = step.next_unsent().unwrap();
        let rest = step.without(FULL).unwrap();
        let by_name = rest.next_unsent().unwrap();
        let sent: Vec<(IndexKind, &[u8])> = node.sent[asked..]
            .iter()
            .map(|(kind, _, record)| (*kind, record.as_slice()))
            .collect();
        assert!(
            sent == [full, full, full, by_name],
            "{answer:?}: each key gets its own kept bytes"
        );
        assert_eq!(scene.own().unwrap().last_version(), 2, "{answer:?}");
        assert_eq!(scene.held(), IndexKeys::NONE, "{answer:?}");
    }
}

#[test]
fn a_withdrawal_the_node_holds_already_is_settled() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_2))).unwrap();
    node.answers = [HandlePublishOutcome::AlreadyHeld { version: 2 }].into();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_1))).unwrap();
    assert_eq!(scene.held(), IndexKeys::NONE);
}

#[test]
fn a_failed_read_after_a_refusal_keeps_the_withdrawal() {
    let (scene, mut node) = published(STATE_3);
    node.script = [Some(HandlePublishOutcome::KeyFull)].into();
    node.reads_fail = true;

    assert_lost(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_1)),
    ));

    let kept = scene.own().unwrap();
    assert_eq!(kept.pending().unwrap().kind(), HandleKind::Withdrawal);
    assert_eq!(kept.pending().unwrap().unsent(), BOTH);
    assert_eq!((scene.held(), scene.found()), (BOTH, STATE_3));
}

#[test]
fn a_withdrawal_dated_ahead_is_sent_again_as_signed_and_spends_no_version_while_it_can_pass() {
    let (scene, mut node) = published(STATE_2);
    scene.move_clock(DAY);
    assert_refused(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_1)),
    ));
    let signed = node.sent.last().unwrap().2.clone();

    assert_refused(&block_on(scene.renew_now(&mut node)));
    assert_eq!(scene.own().unwrap().last_version(), 2);
    node.clock = NOW + DAY;
    block_on(scene.renew_now(&mut node)).unwrap();

    assert!(node.sent[1..].iter().all(|(.., record)| *record == signed));
    assert_eq!(node.sent.len(), 4);
    assert_eq!(scene.own().unwrap().last_version(), 2);
    assert_eq!(scene.held(), IndexKeys::NONE);
}

/// The kept withdrawal was signed at `NOW`; the clock of the device then stands at `later` or
/// `earlier` from there. The node refuses every time it is sent and serves the entry.
#[test]
fn a_new_withdrawal_is_signed_only_outside_the_skew_and_the_lifetime_and_once_a_call() {
    let skew = UsernameConfig::standard().unwrap().max_clock_skew_seconds();
    let lifetime = HANDLE_ENTRY_LIFETIME_SECONDS;
    for (later, earlier, signs) in [
        (lifetime, 0, false),
        (lifetime + 1, 0, true),
        (0, skew, false),
        (0, skew + 1, true),
    ] {
        let scene = Scene::new();
        let mut node = Node::default();
        block_on(scene.publish(&mut node, &wanted("alice", STATE_2))).unwrap();
        let key = scene.keys_of("alice").0;
        node.served.insert(key, vec![node.sent[0].2.clone()]);
        node.answers = [TIME; 8].into();
        assert_refused(&block_on(
            scene.publish(&mut node, &wanted("alice", STATE_1)),
        ));
        scene.move_clock(later);
        scene.clock.set_back(Duration::from_secs(earlier));
        let asked = node.sent.len();

        assert_refused(&block_on(scene.renew_now(&mut node)));

        let mut versions = vec![2];
        versions.extend(signs.then_some(3));
        let sent = |from: usize, node: &Node| -> Vec<u64> {
            steps(&node.sent[from..])
                .iter()
                .map(|step| step.2)
                .collect()
        };
        assert_eq!(sent(asked, &node), versions, "{later} {earlier}");
        // The new one can pass, so the next call signs no other.
        let again = node.sent.len();
        assert_refused(&block_on(scene.renew_now(&mut node)));
        assert_eq!(sent(again, &node), [2 + u64::from(signs)]);
        assert_eq!(entries(&node.sent[asked..]), []);
        assert_eq!((scene.held(), scene.found()), (FULL, STATE_2));
    }
}

#[test]
fn a_kept_withdrawal_whose_time_is_over_is_signed_again_only_when_the_time_is_what_was_refused() {
    let (scene, mut node) = published(STATE_2);
    node.script = [Some(HandlePublishOutcome::KeyFull); 2].into();
    assert_refused(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_1)),
    ));
    // By the clock of the device alone the record can no longer pass.
    scene.move_clock(HANDLE_ENTRY_LIFETIME_SECONDS + 1);
    let asked = node.sent.len();

    assert_refused(&block_on(scene.renew_now(&mut node)));

    assert_eq!(
        steps(&node.sent[asked..]),
        [(HandleKind::Withdrawal, IndexKind::FullHandle, 2)]
    );
    assert_eq!(scene.own().unwrap().last_version(), 2);
}

#[test]
fn the_newest_record_of_the_own_account_for_the_read_key_decides_whether_an_entry_is_served() {
    use IndexKind::{FullHandle, Name};
    let scene = Scene::new();
    let own = *scene.account.account_id().unwrap().as_bytes();
    for (index, other) in [(FullHandle, Name), (Name, FullHandle)] {
        let entry = |version| scene.of_another_device(HandleKind::Entry, index, version);
        let withdrawal = |version| scene.of_another_device(HandleKind::Withdrawal, index, version);
        let copied = |kind, version| scene.of_another_device(kind, other, version);
        let junk = b"no record".to_vec();
        for (case, (served, version)) in [
            (vec![], None),
            (vec![junk.clone()], None),
            (vec![junk, entry(1)], Some(1)),
            (vec![entry(1), withdrawal(2)], None),
            (vec![withdrawal(2), entry(1)], None),
            (vec![withdrawal(2), entry(3)], Some(3)),
            (vec![withdrawal(2), entry(2)], Some(2)),
            (vec![entry(2), withdrawal(2)], Some(2)),
            // A record that is signed for the other key counts for nothing here.
            (vec![copied(HandleKind::Entry, 9)], None),
            (vec![withdrawal(2), copied(HandleKind::Entry, 9)], None),
            (vec![entry(1), copied(HandleKind::Withdrawal, 9)], Some(1)),
        ]
        .into_iter()
        .enumerate()
        {
            let expected = version.map(|version| ServedEntry {
                version,
                published_at: NOW,
            });
            assert_eq!(
                served_entry_of(&served, index, &own),
                expected,
                "case {case} under {index:?}"
            );
            assert_eq!(
                served_entry_of(&served, index, &[7; 32]),
                None,
                "another account"
            );
        }
    }
}

/// A node that does not take the withdrawal of a key and serves there only what is signed for the
/// other key: nobody finds the account by that, so nothing is left to withdraw.
#[test]
fn a_refused_withdrawal_is_settled_when_only_a_copy_of_the_other_key_is_served() {
    use IndexKind::{FullHandle, Name};
    for (published_as, wanted_as, index, other) in [
        (STATE_2, STATE_1, FullHandle, Name),
        (STATE_3, STATE_2, Name, FullHandle),
    ] {
        for answer in NOT_TAKEN {
            let scene = Scene::new();
            let mut node = Node::default();
            block_on(scene.publish(&mut node, &wanted("alice", published_as))).unwrap();
            let (full, by_name) = scene.keys_of("alice");
            let key = if index == Name { by_name } else { full };
            let copy = scene.of_another_device(HandleKind::Entry, other, 1);
            node.served.insert(key, vec![copy]);
            node.answers = [answer].into();

            let outcome = block_on(scene.publish(&mut node, &wanted("alice", wanted_as)));

            assert_eq!(
                outcome.ok(),
                Some(UsernameOutcome::Published { results: vec![] }),
                "{index:?} {answer:?}"
            );
            assert!(scene.own().unwrap().pending().is_none());
            assert_eq!(scene.found(), wanted_as, "{index:?} {answer:?}");
        }
    }
}

/// Taking a name back under both keys is one version: one withdrawal for each key.
#[test]
fn a_withdrawal_of_both_keys_signs_one_record_for_each_key_as_one_version() {
    let (scene, mut node) = published(STATE_3);
    let asked = node.sent.len();

    block_on(scene.publish(&mut node, &wanted("alice", STATE_1))).unwrap();

    assert_eq!(
        scene.signed_per_key(&node.sent[asked..], NOW),
        [(HandleKind::Withdrawal, 2, NOW); 2]
    );
}

#[test]
fn a_lone_name_key_is_not_renewed() {
    let (scene, mut node) = lone_name_key();
    scene.move_clock(61 * DAY);
    let sent = node.sent.len();
    assert!(
        !scene
            .profile
            .username_renewal_waits(&network(), &scene.config)
            .unwrap()
    );
    assert_eq!(
        block_on(scene.renew_now(&mut node)).unwrap(),
        UsernameOutcome::Unchanged
    );
    assert_eq!(node.sent.len(), sent);
    assert_eq!((scene.held(), scene.found()), (NAME, STATE_3));
}

#[test]
fn publishing_again_from_a_lone_name_key_sends_the_full_key_only() {
    let (scene, mut node) = lone_name_key();
    let asked = node.sent.len();

    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();

    assert_eq!(
        steps(&node.sent[asked..]),
        [(HandleKind::Entry, IndexKind::FullHandle, 2)]
    );
    assert_eq!((scene.held(), scene.found()), (BOTH, STATE_3));
    assert_eq!(
        scene.own().unwrap().entries_from(),
        Some(NOW),
        "the name-key entry is the oldest"
    );
}

#[test]
fn a_rename_from_a_lone_name_key_withdraws_it_first() {
    let (scene, mut node) = lone_name_key();
    scene.move_clock(DAY);
    let asked = node.sent.len();

    block_on(scene.publish(&mut node, &wanted("bobby", STATE_2))).unwrap();

    assert_eq!(
        steps(&node.sent[asked..]),
        [
            (HandleKind::Withdrawal, IndexKind::Name, 2),
            (HandleKind::Entry, IndexKind::FullHandle, 3)
        ]
    );
    assert_eq!(
        *scene.own().unwrap().current().unwrap(),
        settled("bobby", STATE_2)
    );
}

/// What was sent, one word each: `-` a withdrawal or `+` an entry, the first letter of the name,
/// and `f` for the full-handle key or `n` for the name key.
fn words(sent: &[Sent]) -> String {
    sent.iter()
        .map(|(index, _, record)| {
            let fields = SignedHandleEntry::decode(record).unwrap().fields;
            let sign = match fields.kind {
                HandleKind::Entry => '+',
                HandleKind::Withdrawal => '-',
            };
            let key = match index {
                IndexKind::FullHandle => 'f',
                IndexKind::Name => 'n',
            };
            format!("{sign}{}{key}", char::from(fields.name.as_bytes()[0]))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A scene whose own record holds `alice` in the row (`choice`, `held`), named at `NOW`, with
/// the withdrawal of what is not wanted still kept when `kept` says so.
fn scene_in_row(choice: PublicationState, held: IndexKeys, kept: bool) -> Scene {
    let scene = Scene::new();
    let row = HeldName::new(name("alice"), choice, held).unwrap();
    let pending = kept.then(|| {
        let records = row
            .unwanted()
            .kinds()
            .into_iter()
            .map(|index| scene.of_another_device(HandleKind::Withdrawal, index, 2))
            .collect();
        PendingStep::new(records, StepRole::Plain).unwrap()
    });
    let entries_from = held_entries_from(&row, Some(NOW));
    let own = OwnHandle::new(Some(row), Some(NOW), 2, pending)
        .with_last_published_at(NOW)
        .with_entries_from(entries_from);
    own_handles::replace(&scene.profile.database, &network(), None, &own).unwrap();
    scene
}

/// The choice, the held keys and whether the withdrawal is still kept; what is then sent for
/// alice in state 2, alice in state 3, alice withdrawn and bobby in state 2 a day later.
type FromRow = (PublicationState, IndexKeys, bool, [&'static str; 4]);

const FROM_EACH_ROW: [FromRow; 12] = [
    (
        STATE_1,
        IndexKeys::NONE,
        false,
        ["+af", "+af +an", "", "+bf"],
    ),
    (STATE_2, FULL, false, ["", "+an", "-af", "-af +bf"]),
    (STATE_3, BOTH, false, ["-an", "", "-af -an", "-af -an +bf"]),
    (STATE_3, NAME, false, ["-an +af", "+af", "-an", "-an +bf"]),
    (STATE_1, FULL, false, ["+af", "+af +an", "-af", "-af +bf"]),
    (
        STATE_1,
        NAME,
        false,
        ["-an +af", "+af +an", "-an", "-an +bf"],
    ),
    (
        STATE_1,
        BOTH,
        false,
        ["-an +af", "+af +an", "-af -an", "-af -an +bf"],
    ),
    (
        STATE_2,
        BOTH,
        false,
        ["-an", "+af +an", "-af -an", "-af -an +bf"],
    ),
    (
        STATE_1,
        FULL,
        true,
        ["-af +af", "-af +af +an", "-af", "-af +bf"],
    ),
    (
        STATE_1,
        NAME,
        true,
        ["-an +af", "-an +af +an", "-an", "-an +bf"],
    ),
    (
        STATE_1,
        BOTH,
        true,
        ["-af -an +af", "-af -an +af +an", "-af -an", "-af -an +bf"],
    ),
    (
        STATE_2,
        BOTH,
        true,
        ["-an", "-an +an", "-af -an", "-an -af +bf"],
    ),
];

#[test]
fn the_next_choice_from_each_row_sends_what_is_missing_and_keeps_the_24_hours() {
    let wishes = [
        ("alice", STATE_2, 0),
        ("alice", STATE_3, 0),
        ("alice", STATE_1, 0),
        ("bobby", STATE_2, DAY),
    ];
    for (choice, held, kept, sends) in FROM_EACH_ROW {
        for ((text, state, wait), sends) in wishes.into_iter().zip(sends) {
            let case = format!("{choice:?} {held:?} kept {kept} to {text} {state:?}");
            let scene = scene_in_row(choice, held, kept);
            scene.move_clock(wait);
            let mut node = Node::default();

            let outcome = block_on(scene.publish(&mut node, &wanted(text, state)));

            assert!(outcome.is_ok(), "{case}: {outcome:?}");
            assert_eq!(words(&node.sent), sends, "{case}");
            let own = scene.own().unwrap();
            assert_eq!(*own.current().unwrap(), settled(text, state), "{case}");
            assert!(own.pending().is_none(), "{case}");
        }
        assert_renamed_too_soon(choice, held, kept);
    }
}

/// Another name one second before the 24 hours are over is refused, and only a kept withdrawal
/// is sent.
fn assert_renamed_too_soon(choice: PublicationState, held: IndexKeys, kept: bool) {
    let scene = scene_in_row(choice, held, kept);
    scene.move_clock(DAY - 1);
    let mut node = Node::default();

    let too_soon = block_on(scene.publish(&mut node, &wanted("bobby", STATE_2)));

    assert!(
        matches!(
            too_soon,
            Err(UsernameError::Refused(
                PublicationRefusal::RenameTooSoon { available_at }
            )) if available_at == NOW + DAY
        ),
        "{choice:?} {held:?}: {too_soon:?}"
    );
    let only_kept = if kept {
        held.without(choice.keys())
    } else {
        IndexKeys::NONE
    };
    assert_eq!(
        steps(&node.sent),
        only_kept
            .kinds()
            .into_iter()
            .map(|kind| (HandleKind::Withdrawal, kind, 2))
            .collect::<Vec<_>>(),
        "{choice:?} {held:?}"
    );
}

#[test]
fn a_reserved_name_is_refused_before_a_withdrawal_is_signed() {
    let mut scene = scene_in_row(STATE_3, BOTH, false);
    scene.config = UsernameConfig::new(["alice"], 300).unwrap();
    let mut node = Node::default();
    let before = scene.own();

    let refused = block_on(scene.publish(&mut node, &wanted("alice", STATE_2)));

    assert!(matches!(
        refused,
        Err(UsernameError::Refused(PublicationRefusal::ReservedName))
    ));
    assert_eq!((node.sent.len(), scene.own()), (0, before));
    // The person can still take it back.
    block_on(scene.publish(&mut node, &wanted("alice", STATE_1))).unwrap();
    assert_eq!(scene.held(), IndexKeys::NONE);
}

#[test]
fn a_renewal_answered_stale_over_a_served_entry_stays_found_and_can_be_withdrawn() {
    let (scene, mut node) = published(STATE_2);
    let (full, _) = scene.keys_of("alice");
    let newer = scene.of_another_device(HandleKind::Entry, IndexKind::FullHandle, 2);
    node.plant(IndexKind::FullHandle, full, newer);
    pass(&scene, &mut node, 61 * DAY);

    assert_refused(&block_on(scene.renew_now(&mut node)));

    assert_eq!((scene.held(), scene.found()), (FULL, STATE_2));
    assert!(scene.own().unwrap().pending().is_none());
    let asked = node.sent.len();
    assert_eq!(
        block_on(scene.renew_now(&mut node)).unwrap(),
        UsernameOutcome::Unchanged,
        "it is not renewed over the other device"
    );
    block_on(scene.publish(&mut node, &wanted("alice", STATE_1))).unwrap();
    assert_eq!(
        steps(&node.sent[asked..]),
        [(HandleKind::Withdrawal, IndexKind::FullHandle, 3)]
    );
    assert_eq!((scene.held(), scene.found()), (IndexKeys::NONE, STATE_1));
}

#[test]
fn publishing_again_answered_stale_keeps_the_key_held() {
    let (scene, mut node) = published(STATE_2);
    let (full, _) = scene.keys_of("alice");
    let newer = scene.of_another_device(HandleKind::Entry, IndexKind::FullHandle, 7);
    node.plant(IndexKind::FullHandle, full, newer);
    assert_refused(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_1)),
    ));

    assert_refused(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_2)),
    ));

    assert_eq!((scene.held(), scene.found()), (FULL, STATE_2));
    assert!(scene.own().unwrap().pending().is_none());
    let asked = node.sent.len();
    assert_refused(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_1)),
    ));
    assert_eq!(
        steps(&node.sent[asked..]),
        [(HandleKind::Withdrawal, IndexKind::FullHandle, 4)]
    );
}

#[test]
fn a_full_handle_answered_stale_ends_the_step_and_both_keys_can_be_withdrawn() {
    let (scene, mut node) = published(STATE_3);
    let (full, _) = scene.keys_of("alice");
    let newer = scene.of_another_device(HandleKind::Entry, IndexKind::FullHandle, 2);
    node.plant(IndexKind::FullHandle, full, newer);
    pass(&scene, &mut node, 61 * DAY);
    let asked = node.sent.len();

    assert_refused(&block_on(scene.renew_now(&mut node)));

    assert_eq!(
        steps(&node.sent[asked..]),
        [(HandleKind::Entry, IndexKind::FullHandle, 2)],
        "the name key is not sent"
    );
    assert!(scene.own().unwrap().pending().is_none());
    assert_eq!((scene.held(), scene.found()), (BOTH, STATE_3));
    assert_eq!(
        block_on(scene.renew_now(&mut node)).unwrap(),
        UsernameOutcome::Unchanged
    );
    block_on(scene.publish(&mut node, &wanted("alice", STATE_1))).unwrap();
    assert_eq!((scene.held(), scene.found()), (IndexKeys::NONE, STATE_1));
}

#[test]
fn a_name_key_answered_stale_stays_held_and_only_the_full_handle_is_renewed() {
    let (scene, mut node) = published(STATE_2);
    let (_, by_name) = scene.keys_of("alice");
    let newer = scene.of_another_device(HandleKind::Entry, IndexKind::Name, 7);
    node.plant(IndexKind::Name, by_name, newer);

    assert_refused(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_3)),
    ));

    assert!(scene.own().unwrap().pending().is_none());
    assert_eq!((scene.held(), scene.found()), (BOTH, STATE_3));
    pass(&scene, &mut node, 61 * DAY);
    let asked = node.sent.len();
    block_on(scene.renew_now(&mut node)).unwrap();
    assert_eq!(entries(&node.sent[asked..]), [IndexKind::FullHandle]);
}

#[test]
fn an_entry_answered_stale_stays_kept_while_the_key_cannot_be_read() {
    let (scene, mut node) = published(STATE_2);
    let (full, _) = scene.keys_of("alice");
    let newer = scene.of_another_device(HandleKind::Entry, IndexKind::FullHandle, 7);
    node.plant(IndexKind::FullHandle, full, newer);
    pass(&scene, &mut node, 61 * DAY);
    node.reads_fail = true;

    assert_lost(&block_on(scene.renew_now(&mut node)));

    let own = scene.own().unwrap();
    assert_eq!(own.pending().unwrap().kind(), HandleKind::Entry);
    assert_eq!((scene.held(), scene.found()), (FULL, STATE_2));
}

/// The entry was signed 240 seconds ahead, inside the skew, and the node holds it; its answer was
/// lost and the clock of the device was put right after it.
#[test]
fn a_withdrawal_over_an_entry_whose_answer_was_lost_is_not_dated_before_it() {
    let scene = Scene::new();
    let mut node = HonestNode::at(NOW);
    scene.move_clock(240);
    node.script.push_back(None);
    assert_lost(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_2)),
    ));
    let kept = scene.own().unwrap();
    let (_, arrived) = kept.pending().unwrap().next_unsent().unwrap();
    let arrived = arrived.to_vec();
    let (full, _) = scene.keys_of("alice");
    node.plant(IndexKind::FullHandle, full, arrived);
    scene.clock.set_back(Duration::from_secs(230));

    block_on(scene.publish(&mut node, &wanted("alice", STATE_1))).unwrap();

    let sent = SignedHandleEntry::decode(&node.sent.last().unwrap().2).unwrap();
    assert_eq!(sent.fields.published_at, NOW + 240);
    assert_eq!((scene.held(), scene.found()), (IndexKeys::NONE, STATE_1));
}

#[test]
fn a_withdrawal_signed_by_a_clock_an_hour_behind_stays_kept_and_is_done_once_the_clock_is_right() {
    let (scene, mut node) = published(STATE_2);
    scene.clock.set_back(Duration::from_secs(3600));
    assert_refused(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_1)),
    ));
    let kept = scene.own().unwrap();
    assert_eq!(
        kept.pending().map(PendingStep::kind),
        Some(HandleKind::Withdrawal)
    );
    assert_eq!((scene.held(), scene.found()), (FULL, STATE_2));

    // One second before the time of the served entry a new withdrawal could not pass either.
    scene.move_clock(3599);
    assert_refused(&block_on(scene.renew_now(&mut node)));
    assert_eq!(scene.own().unwrap(), kept, "no version is spent");
    scene.move_clock(1);
    let asked = node.sent.len();
    block_on(scene.renew_now(&mut node)).unwrap();

    assert_eq!(
        steps(&node.sent[asked..]),
        [
            (HandleKind::Withdrawal, IndexKind::FullHandle, 2),
            (HandleKind::Withdrawal, IndexKind::FullHandle, 3)
        ]
    );
    assert_eq!((scene.held(), scene.found()), (IndexKeys::NONE, STATE_1));
}

/// The kept bytes are not dated before the served entry, so the answer is not true and a new
/// record would fare no better.
#[test]
fn stale_over_an_older_entry_keeps_the_withdrawal_and_signs_no_other() {
    for later in [0, 60] {
        let (scene, mut node) = published(STATE_2);
        pass(&scene, &mut node, later);
        node.script = [Some(STALE); 2].into();
        assert_refused(&block_on(
            scene.publish(&mut node, &wanted("alice", STATE_1)),
        ));
        let kept = scene.own().unwrap();
        assert!(kept.pending().is_some(), "{later}");

        assert_refused(&block_on(scene.renew_now(&mut node)));

        assert_eq!(scene.own().unwrap(), kept, "{later}");
        block_on(scene.renew_now(&mut node)).unwrap();
        assert_eq!(scene.held(), IndexKeys::NONE, "{later}");
    }
}

#[test]
fn stale_over_an_entry_of_the_same_version_ends_the_withdrawal() {
    let (scene, mut node) = published(STATE_2);
    let (full, _) = scene.keys_of("alice");
    let same_version = scene.of_another_device(HandleKind::Entry, IndexKind::FullHandle, 2);
    node.plant(IndexKind::FullHandle, full, same_version);

    assert_refused(&block_on(
        scene.publish(&mut node, &wanted("alice", STATE_1)),
    ));

    assert!(scene.own().unwrap().pending().is_none());
    assert_eq!((scene.held(), scene.found()), (FULL, STATE_2));
}

/// A clock an hour behind reads the time of the last entry as not usable, so the renewal is due at
/// once, and the node holds the own older entry over it.
#[test]
fn a_renewal_signed_by_a_clock_an_hour_behind_stays_wanted_and_is_done_once_the_clock_is_right() {
    let (scene, mut node) = published(STATE_3);
    scene.clock.set_back(Duration::from_secs(3600));
    let asked = node.sent.len();

    assert_refused(&block_on(scene.renew_now(&mut node)));

    assert_eq!(
        steps(&node.sent[asked..]),
        [
            (HandleKind::Entry, IndexKind::FullHandle, 2),
            (HandleKind::Entry, IndexKind::Name, 2)
        ]
    );
    let own = scene.own().unwrap();
    assert_eq!(*own.current().unwrap(), settled("alice", STATE_3));
    assert!(own.pending().is_none());
    scene.move_clock(3600);
    let asked = node.sent.len();
    block_on(scene.renew_now(&mut node)).unwrap();
    assert_eq!(
        steps(&node.sent[asked..]),
        [
            (HandleKind::Entry, IndexKind::FullHandle, 3),
            (HandleKind::Entry, IndexKind::Name, 3)
        ]
    );
    assert_eq!(scene.own().unwrap().entries_from(), Some(NOW));
    assert_eq!(
        block_on(scene.renew_now(&mut node)).unwrap(),
        UsernameOutcome::Unchanged
    );
}

#[test]
fn a_renewal_answered_stale_over_a_withdrawal_of_another_device_is_never_sent_again() {
    let (scene, mut node) = published(STATE_2);
    let (full, _) = scene.keys_of("alice");
    let withdrawn = scene.of_another_device(HandleKind::Withdrawal, IndexKind::FullHandle, 2);
    node.plant(IndexKind::FullHandle, full, withdrawn);
    pass(&scene, &mut node, 61 * DAY);

    assert_refused(&block_on(scene.renew_now(&mut node)));

    assert_eq!((scene.held(), scene.found()), (IndexKeys::NONE, STATE_1));
    let asked = node.sent.len();
    assert_eq!(
        block_on(scene.renew_now(&mut node)).unwrap(),
        UsernameOutcome::Unchanged
    );
    assert_eq!(node.sent.len(), asked);
}

/// The configuration of a client that reserves `alice` besides the default names.
fn reserving_alice() -> UsernameConfig {
    let names = DEFAULT_RESERVED_HANDLE_NAMES.into_iter().chain(["alice"]);
    UsernameConfig::new(names, 300).unwrap()
}

#[test]
fn a_withdrawal_under_a_name_the_client_reserves_is_shown_and_an_entry_is_dropped() {
    let mut scene = Scene::new();
    scene.config = reserving_alice();
    let served = |kind| {
        let record = |index| vec![scene.signed_for(kind, index, 1, NOW)];
        serving(
            &scene,
            record(IndexKind::FullHandle),
            record(IndexKind::Name),
        )
    };

    let mut entry = served(HandleKind::Entry);
    assert_eq!(lookup(&scene, &mut entry), HandleLookup::NotFound);
    assert_eq!(search(&scene, &mut entry), []);

    let mut withdrawal = served(HandleKind::Withdrawal);
    assert_eq!(search(&scene, &mut withdrawal), []);
    let found = lookup(&scene, &mut withdrawal);
    assert!(
        matches!(&found, HandleLookup::Accounts(accounts)
            if matches!(accounts.as_slice(), [LookedUp::Withdrawn(_)])),
        "{found:?}"
    );
}

#[test]
fn a_person_withdraws_a_name_that_the_client_reserved_later() {
    let (mut scene, mut node) = published(STATE_3);
    scene.config = reserving_alice();
    scene.move_clock(1);

    let withdrawn = block_on(scene.publish(&mut node, &wanted("alice", STATE_1)));

    assert!(
        matches!(&withdrawn, Ok(UsernameOutcome::Published { results }) if results.len() == 2),
        "{withdrawn:?}"
    );
    assert_eq!((scene.held(), scene.found()), (IndexKeys::NONE, STATE_1));
    assert!(scene.own().unwrap().pending().is_none());
}
