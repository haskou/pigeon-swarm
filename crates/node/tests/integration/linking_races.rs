// SPDX-License-Identifier: AGPL-3.0-only
//! Step 13 of `PublishLinkingBundle` under real threads, tests first (card
//! PS-617, ADR 0025 §2.6.1 step 13; SL-T610 case A34, planted bug D6).
//!
//! Steps 9 to 11 read the registry and step 13 reads it again under the lock: a
//! publish that passed the reads while another one committed must not store a
//! second entry, a second binding or a place past a cap. Two threads are held
//! at the stored-account lookup of step 10, which both reach after the reads of
//! step 9 and before any commit, and released together by a [`Barrier`], so no
//! sleep decides the interleaving. What each outcome must be does not depend on
//! which thread wins; the winner is read from the answers.
//!
//! The service is built by hand over the real intro queues of an [`IntroNode`];
//! every bundle is signed by a real `TemporaryIdentity`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use common::{
    intro_node::{IntroNode, denied},
    linking::{Invitation, advance_ms, deliver_from, linking_service, now_ms, read},
};
use pigeon_node::{
    connection_gate::SourcePrefix,
    linking::{
        LinkingLimits, LinkingService, PublishOutcome, PublishRate, StoredAccounts,
        StoredAccountsError,
    },
};
use pigeon_proto::mailbox_v1::{LinkingBundleBytes, Response, limits::ACCOUNT_ID_BYTES};

/// The stored-account lookup of step 10 that holds the first caller until the
/// second one arrives, while it is armed.
struct MeetAtStepTen {
    armed: AtomicBool,
    barrier: Barrier,
}

impl MeetAtStepTen {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            armed: AtomicBool::new(false),
            barrier: Barrier::new(2),
        })
    }
}

impl StoredAccounts for MeetAtStepTen {
    fn has_identity_doc(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<bool, StoredAccountsError> {
        if self.armed.load(Ordering::SeqCst) {
            self.barrier.wait();
        }
        Ok(false)
    }
}

/// A node, a service over its intro queues and the meeting point of step 10.
/// The rate is lifted to its ceiling so that no race is refused for a token.
struct Rig {
    node: IntroNode,
    service: LinkingService,
    meeting: Arc<MeetAtStepTen>,
}

impl Rig {
    fn new(linking_reserve_bytes: u64) -> Self {
        // The intro queues get the same reserve, which the earmark reads.
        let node = IntroNode::new(&[
            "--intro-linking-reserve-bytes",
            &linking_reserve_bytes.to_string(),
        ]);
        let meeting = MeetAtStepTen::new();
        let service = linking_service(
            &node,
            meeting.clone(),
            LinkingLimits {
                publish_rate: PublishRate::new(60, 20).unwrap(),
                linking_reserve_bytes,
                max_tracked_prefixes: 512,
            },
        );
        Self {
            node,
            service,
            meeting,
        }
    }

    fn publish(&self, bytes: &[u8], prefix: u32) -> PublishOutcome {
        let bundle = LinkingBundleBytes::new(bytes.try_into().unwrap());
        self.service
            .publish(&bundle, Some(SourcePrefix::V4(prefix)))
    }

    /// Two publishes that both pass steps 9 to 11 before either commits.
    fn race(&self, first: (&[u8], u32), second: (&[u8], u32)) -> [PublishOutcome; 2] {
        self.meeting.armed.store(true, Ordering::SeqCst);
        let answers = thread::scope(|scope| {
            let one = scope.spawn(|| self.publish(first.0, first.1));
            let two = scope.spawn(|| self.publish(second.0, second.1));
            [one.join().unwrap(), two.join().unwrap()]
        });
        self.meeting.armed.store(false, Ordering::SeqCst);
        answers
    }

    /// How many more live bundles `prefix` can take, up to `most`.
    fn free_slots(&self, prefix: u32, most: usize) -> usize {
        (0..most)
            .take_while(|_| {
                let invitation = Invitation::now(&self.node);
                self.publish(invitation.bytes(), prefix) == PublishOutcome::Applied
            })
            .count()
    }

    fn fetched(&self, invitation: &Invitation) -> Option<Vec<u8>> {
        self.service
            .fetch(&invitation.temporary_id())
            .map(|bundle| bundle.as_bytes().to_vec())
    }
}

const ONE: u32 = 101;
const TWO: u32 = 102;

fn count(answers: &[PublishOutcome; 2], wanted: PublishOutcome) -> usize {
    answers.iter().filter(|answer| **answer == wanted).count()
}

#[test]
fn two_threads_publishing_the_same_id_with_other_bytes_give_one_binding_and_one_denied() {
    let rig = Rig::new(4 * 1024 * 1024);
    let invitation = Invitation::now(&rig.node);
    let other = invitation.resigned_at(now_ms(&rig.node) + 1);
    assert_ne!(&other, invitation.bytes());

    let answers = rig.race((invitation.bytes(), ONE), (&other, TWO));

    assert_eq!(count(&answers, PublishOutcome::Applied), 1, "{answers:?}");
    assert_eq!(count(&answers, PublishOutcome::Denied), 1, "{answers:?}");
    // The bytes that stay are the winner's, whole.
    let winner_bytes: &[u8] = if answers[0] == PublishOutcome::Applied {
        invitation.bytes()
    } else {
        &other
    };
    assert_eq!(rig.fetched(&invitation).as_deref(), Some(winner_bytes));
    // One binding: the queue answers its temporary key.
    assert_eq!(common::linking::blobs_of(&read(&rig.node, &invitation)), 0);
    // One count: the winner's prefix holds one bundle and the loser's none.
    let (winner, loser) = if answers[0] == PublishOutcome::Applied {
        (ONE, TWO)
    } else {
        (TWO, ONE)
    };
    assert_eq!(rig.free_slots(winner, 5), 1, "the winner's prefix holds 1");
    assert_eq!(rig.free_slots(loser, 5), 2, "the loser's prefix holds 0");
}

#[test]
fn two_threads_publishing_the_same_bytes_give_one_entry_and_a_count_of_one() {
    let rig = Rig::new(4 * 1024 * 1024);
    let invitation = Invitation::now(&rig.node);

    let answers = rig.race((invitation.bytes(), ONE), (invitation.bytes(), ONE));

    assert_eq!(count(&answers, PublishOutcome::Applied), 2, "{answers:?}");
    assert_eq!(
        rig.fetched(&invitation).as_deref(),
        Some(invitation.bytes().as_slice())
    );
    assert_eq!(
        rig.free_slots(ONE, 5),
        1,
        "one entry holds one place of the prefix, not two"
    );
}

#[test]
fn the_last_slot_of_a_prefix_raced_gives_one_stored_and_one_quota_exceeded() {
    let rig = Rig::new(4 * 1024 * 1024);
    let held = Invitation::now(&rig.node);
    assert_eq!(rig.publish(held.bytes(), ONE), PublishOutcome::Applied);
    let (left, right) = (Invitation::now(&rig.node), Invitation::now(&rig.node));

    let answers = rig.race((left.bytes(), ONE), (right.bytes(), ONE));

    assert_eq!(count(&answers, PublishOutcome::Applied), 1, "{answers:?}");
    assert_eq!(
        count(&answers, PublishOutcome::QuotaExceeded),
        1,
        "{answers:?}"
    );
    let (stored, refused) = if answers[0] == PublishOutcome::Applied {
        (&left, &right)
    } else {
        (&right, &left)
    };
    assert!(rig.fetched(stored).is_some(), "the stored one is served");
    assert_eq!(rig.fetched(refused), None, "the refused one is not");
    assert_eq!(read(&rig.node, refused), denied(), "and binds nothing");
    assert_eq!(rig.free_slots(ONE, 5), 0, "the prefix holds exactly two");
}

#[test]
fn the_last_global_place_raced_gives_one_stored_and_one_quota_exceeded() {
    // The 1 MiB reserve floor admits four live bundles.
    let rig = Rig::new(1024 * 1024);
    for prefix in 200..203 {
        let invitation = Invitation::now(&rig.node);
        assert_eq!(
            rig.publish(invitation.bytes(), prefix),
            PublishOutcome::Applied
        );
    }
    let (left, right) = (Invitation::now(&rig.node), Invitation::now(&rig.node));

    let answers = rig.race((left.bytes(), ONE), (right.bytes(), TWO));

    assert_eq!(count(&answers, PublishOutcome::Applied), 1, "{answers:?}");
    assert_eq!(
        count(&answers, PublishOutcome::QuotaExceeded),
        1,
        "{answers:?}"
    );
    let refused = if answers[0] == PublishOutcome::Applied {
        &right
    } else {
        &left
    };
    assert_eq!(rig.fetched(refused), None);
    assert_eq!(read(&rig.node, refused), denied());
    // The node holds four and no fifth is admitted, whichever prefix asks.
    let fifth = Invitation::now(&rig.node);
    assert_eq!(
        rig.publish(fifth.bytes(), 300),
        PublishOutcome::QuotaExceeded
    );
}

#[test]
fn a_race_that_ends_in_a_refusal_frees_nothing_a_grace_end_would_free_twice() {
    // After the race the winner expires like any invitation: one place back,
    // not two (a count that was raised twice would be lowered once).
    let rig = Rig::new(4 * 1024 * 1024);
    let invitation = Invitation::now(&rig.node);
    let other = invitation.resigned_at(now_ms(&rig.node) + 1);
    let _ = rig.race((invitation.bytes(), ONE), (&other, ONE));
    advance_ms(&rig.node, common::linking::LIFETIME_MS);
    assert_eq!(rig.free_slots(ONE, 5), 2);
}

#[test]
fn the_last_earmark_of_the_reserve_raced_gives_one_stored_and_one_quota_exceeded() {
    // Reserve 1 MiB: two live invitations earmark 512 KiB and a second blob in
    // the first queue takes 256 KiB more, so room for exactly one earmark is
    // left while the count (2 of 4) refuses nothing. Both publishes pass step
    // 11; the earmark of step 13 admits one. The refused entry is taken back
    // whole: no binding, no place of its prefix.
    let rig = Rig::new(1024 * 1024);
    let first = Invitation::now(&rig.node);
    let second = Invitation::now(&rig.node);
    assert_eq!(rig.publish(first.bytes(), 200), PublishOutcome::Applied);
    assert_eq!(rig.publish(second.bytes(), 201), PublishOutcome::Applied);
    for writer in [210, 211] {
        let blob = vec![0xA5; 256 * 1024];
        assert_eq!(
            deliver_from(&rig.node, &first.temporary_id(), writer, blob),
            Response::PutIntro
        );
    }
    let (left, right) = (Invitation::now(&rig.node), Invitation::now(&rig.node));

    let answers = rig.race((left.bytes(), ONE), (right.bytes(), TWO));

    assert_eq!(count(&answers, PublishOutcome::Applied), 1, "{answers:?}");
    assert_eq!(
        count(&answers, PublishOutcome::QuotaExceeded),
        1,
        "{answers:?}"
    );
    let (stored, refused, refused_prefix) = if answers[0] == PublishOutcome::Applied {
        (&left, &right, TWO)
    } else {
        (&right, &left, ONE)
    };
    assert!(rig.fetched(stored).is_some());
    assert_eq!(rig.fetched(refused), None);
    assert_eq!(read(&rig.node, refused), denied(), "and binds nothing");
    assert_eq!(rig.service.live_invitations(), 3);
    assert_eq!(
        rig.free_slots(refused_prefix, 5),
        0,
        "the reserve is full, and the refused prefix holds no place"
    );
    // The refused invitation left no earmark behind: when every invitation has
    // ended, the whole reserve is free and the prefix publishes again.
    advance_ms(&rig.node, common::linking::LIFETIME_MS);
    assert_eq!(rig.free_slots(refused_prefix, 5), 2);
}
