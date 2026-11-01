// SPDX-License-Identifier: AGPL-3.0-only
//! The earmark of the linking reserve (ADR 0021 section 2.7, ADR 0025 R8): a
//! live temporary queue holds 256 KiB of the reserve, and an invitation the
//! reserve cannot hold is refused.

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::{
    EARMARK_BYTES,
    ledger::{Ledger, QueueKind, Refusal},
    limits::{IntroLimits, IntroSettings},
    store::IntroBlobId,
};
use crate::connection_gate::SourcePrefix;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

/// Budget 64 MiB, reserve 4 MiB: caps of 1 MiB, so 16 earmarks fit.
fn ledger() -> Ledger {
    Ledger::new(
        IntroLimits::new(IntroSettings {
            budget_bytes: 64 * MIB,
            linking_reserve_bytes: 4 * MIB,
            max_blobs_per_queue: 100,
            prefix_queue_divisor: 4,
            expiry_days: 30,
            requester_per_hour: 10,
            requester_burst: 5,
            target_per_hour: 200,
            prefix_per_hour: 100,
            prefix_burst: 20,
        })
        .unwrap(),
    )
}

fn queue(n: u8) -> IntroQueueKey {
    IntroQueueKey::new([n; 32])
}

const fn prefix(n: u32) -> SourcePrefix {
    SourcePrefix::V4(n)
}

const fn id(n: i64) -> IntroBlobId {
    IntroBlobId::new(n)
}

/// Writes blobs of 256 KiB from `writer` into the linking `queues`, one blob
/// per queue and round (a prefix holds at most one blob of 256 KiB in a queue,
/// the sub-cap of 1/4), until the ledger refuses every queue; returns how many
/// blobs it admitted.
fn write_until_refused(ledger: &mut Ledger, queues: &[IntroQueueKey], writer: u32) -> u64 {
    let mut written = 0;
    for queue_key in queues {
        if ledger
            .admit(queue_key, QueueKind::Linking, prefix(writer), EARMARK_BYTES)
            .is_err()
        {
            continue;
        }
        written += 1;
        let blob = i64::from(writer) * 100 + i64::try_from(written).unwrap();
        ledger.record(
            id(blob),
            queue_key,
            QueueKind::Linking,
            prefix(writer),
            EARMARK_BYTES,
        );
    }
    written
}

/// The four queues attacker `attacker` writes into: its 1 MiB share does not
/// fit in one queue any more.
fn attacker_queues(attacker: u8) -> Vec<IntroQueueKey> {
    (0..4).map(|n| queue(10 + attacker * 4 + n)).collect()
}

#[test]
fn the_earmark_is_one_largest_blob() {
    assert_eq!(EARMARK_BYTES, 256 * KIB);
}

#[test]
fn four_prefixes_filling_their_share_cannot_take_the_earmark_of_an_admitted_invitation() {
    let mut ledger = ledger();
    let user = queue(1);
    ledger.earmark(&user).unwrap();
    // Four attackers, each with an earmarked queue (and three more) of its
    // own, write their 1 MiB share into them.
    let mut written = 0;
    for attacker in 0..4_u8 {
        let queues = attacker_queues(attacker);
        ledger.earmark(&queues[0]).unwrap();
        written += write_until_refused(&mut ledger, &queues, 100 + u32::from(attacker));
    }
    // The reserve minus the user's earmark: 15 of the 16 blobs of 256 KiB.
    assert_eq!(written, 15);
    // The provisioning of the user still fits, from a prefix of its own.
    assert_eq!(
        ledger.admit(&user, QueueKind::Linking, prefix(7), EARMARK_BYTES),
        Ok(())
    );
    ledger.record(id(1), &user, QueueKind::Linking, prefix(7), EARMARK_BYTES);
    assert_eq!(ledger.linking_committed_bytes(), 4 * MIB);
    // Nothing else fits any more.
    assert_eq!(
        ledger.admit(&queue(40), QueueKind::Linking, prefix(8), KIB),
        Err(Refusal::BudgetFull)
    );
}

#[test]
fn without_an_earmark_the_same_attack_leaves_the_user_no_room() {
    // The control of the test above: the user's queue is not earmarked, so the
    // four attackers take the whole reserve (R8 as it stood before the earmark).
    let mut ledger = ledger();
    let mut written = 0;
    for attacker in 0..4_u8 {
        written += write_until_refused(
            &mut ledger,
            &attacker_queues(attacker),
            100 + u32::from(attacker),
        );
    }
    assert_eq!(written, 16);
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Linking, prefix(7), EARMARK_BYTES),
        Err(Refusal::BudgetFull)
    );
}

#[test]
fn an_invitation_is_refused_when_256_kib_of_the_reserve_is_not_free() {
    let mut ledger = ledger();
    // 3 MiB 769 KiB stored in one queue (not earmarked): 255 KiB are free.
    for blob in 0..3_i64 {
        ledger.record(
            id(blob),
            &queue(1),
            QueueKind::Linking,
            prefix(u32::try_from(blob).unwrap()),
            MIB,
        );
    }
    ledger.record(id(9), &queue(1), QueueKind::Linking, prefix(9), 769 * KIB);
    assert!(!ledger.has_room_for_earmark());
    assert_eq!(ledger.earmark(&queue(2)), Err(Refusal::BudgetFull));
    // One more KiB free: the earmark fits exactly.
    ledger.release(id(9), &queue(1), QueueKind::Linking, 769 * KIB);
    ledger.record(id(9), &queue(1), QueueKind::Linking, prefix(9), 768 * KIB);
    assert!(ledger.has_room_for_earmark());
    assert_eq!(ledger.earmark(&queue(2)), Ok(()));
    assert_eq!(ledger.linking_committed_bytes(), 4 * MIB);
}

#[test]
fn the_reserve_holds_as_many_earmarks_as_provisionings_and_no_more() {
    let mut ledger = ledger();
    for n in 0..16_u8 {
        assert_eq!(ledger.earmark(&queue(n)), Ok(()), "earmark {n}");
    }
    assert_eq!(ledger.earmark(&queue(16)), Err(Refusal::BudgetFull));
    assert_eq!(ledger.linking_committed_bytes(), 4 * MIB);
}

#[test]
fn earmarking_a_queue_twice_holds_one_earmark() {
    let mut ledger = ledger();
    ledger.earmark(&queue(1)).unwrap();
    ledger.earmark(&queue(1)).unwrap();
    assert_eq!(ledger.linking_committed_bytes(), EARMARK_BYTES);
}

#[test]
fn an_unearmark_gives_the_room_back() {
    let mut ledger = ledger();
    for n in 0..16_u8 {
        ledger.earmark(&queue(n)).unwrap();
    }
    ledger.unearmark(&queue(3));
    assert_eq!(ledger.linking_committed_bytes(), 15 * EARMARK_BYTES);
    assert_eq!(ledger.earmark(&queue(40)), Ok(()));
    // Unearmarking a queue that holds none changes nothing.
    ledger.unearmark(&queue(99));
    assert_eq!(ledger.linking_committed_bytes(), 16 * EARMARK_BYTES);
}

#[test]
fn a_blob_in_an_earmarked_queue_fills_its_earmark_before_it_takes_more() {
    let mut ledger = ledger();
    let user = queue(1);
    ledger.earmark(&user).unwrap();
    ledger.record(id(1), &user, QueueKind::Linking, prefix(1), 100 * KIB);
    assert_eq!(ledger.linking_committed_bytes(), EARMARK_BYTES);
    ledger.record(id(2), &user, QueueKind::Linking, prefix(2), 156 * KIB);
    assert_eq!(ledger.linking_committed_bytes(), EARMARK_BYTES);
    ledger.record(id(3), &user, QueueKind::Linking, prefix(3), 100 * KIB);
    assert_eq!(ledger.linking_committed_bytes(), 356 * KIB);
    // A release gives bytes back to the earmark first, then to the reserve.
    ledger.release(id(3), &user, QueueKind::Linking, 100 * KIB);
    ledger.release(id(2), &user, QueueKind::Linking, 156 * KIB);
    assert_eq!(ledger.linking_committed_bytes(), EARMARK_BYTES);
    ledger.release(id(1), &user, QueueKind::Linking, 100 * KIB);
    assert_eq!(ledger.linking_committed_bytes(), EARMARK_BYTES);
}

#[test]
fn closing_a_queue_with_blobs_returns_the_blobs_and_the_earmark() {
    let mut ledger = ledger();
    let user = queue(1);
    ledger.earmark(&user).unwrap();
    ledger.record(id(1), &user, QueueKind::Linking, prefix(1), EARMARK_BYTES);
    ledger.record(id(2), &user, QueueKind::Linking, prefix(2), EARMARK_BYTES);
    // The close releases the blobs, then the earmark.
    ledger.release(id(1), &user, QueueKind::Linking, EARMARK_BYTES);
    ledger.release(id(2), &user, QueueKind::Linking, EARMARK_BYTES);
    ledger.unearmark(&user);
    assert_eq!(ledger.linking_committed_bytes(), 0);
    assert_eq!(ledger.slice_bytes(QueueKind::Linking), 0);
}

#[test]
fn the_earmark_does_not_touch_the_strangers_slice() {
    let mut ledger = ledger();
    for n in 0..16_u8 {
        ledger.earmark(&queue(n)).unwrap();
    }
    assert_eq!(
        ledger.admit(&queue(100), QueueKind::Stranger, prefix(1), EARMARK_BYTES),
        Ok(())
    );
    assert_eq!(ledger.slice_bytes(QueueKind::Stranger), 0);
}
