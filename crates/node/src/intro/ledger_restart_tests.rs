// SPDX-License-Identifier: AGPL-3.0-only
//! What a restart does to the allowances of the intro ledger (ADR 0021
//! section 2.7, Q11; user decisions 2026-10-30 and 2026-10-31): the restored
//! bytes are one unknown-source share, and every allowance shrinks by it, by
//! `cap - min(U, cap - 256 KiB)`.

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::{
    ledger::{Ledger, QueueKind, Refusal},
    ledger_tests::{KIB, MIB, id, ledger, ledger_with_divisor, prefix, queue},
    store::IntroBlobId,
};

/// The identifier of the blob in queue `n` is this plus `n`, so that a blob
/// written before a restart keeps its identifier after it, as a row does.
const BLOB_ID_BASE: i64 = 10_000;

/// A stored blob as the disk keeps it: no writer.
struct Stored {
    id: IntroBlobId,
    queue: IntroQueueKey,
    size: u64,
}

/// What the ledger holds as the node starts: `fresh` restored with the blobs
/// of `stored`, exactly as `IntroService::new` does.
fn restart(mut fresh: Ledger, stored: &[Stored]) -> Ledger {
    for blob in stored {
        fresh.restore(blob.id, &blob.queue, QueueKind::Stranger, blob.size);
    }
    fresh
}

/// `count` blobs of `size` bytes, one in each of the queues `first..`.
fn blobs(first: u8, count: u8, size: u64) -> Vec<Stored> {
    (0..count)
        .map(|n| Stored {
            id: id(BLOB_ID_BASE + i64::from(first) + i64::from(n)),
            queue: queue(first + n),
            size,
        })
        .collect()
}

/// How many bytes `who` can still write in 256 KiB blobs, each into a queue of
/// its own that nothing else uses (so only the prefix share binds).
fn writable_through_fresh_queues(ledger: &mut Ledger, who: u32, first_queue: u8) -> u64 {
    let mut written = 0;
    for n in 0..100_u8 {
        let target = queue(first_queue + n);
        if ledger
            .admit(&target, QueueKind::Stranger, prefix(who), 256 * KIB)
            .is_err()
        {
            break;
        }
        ledger.record(
            id(BLOB_ID_BASE + i64::from(first_queue) + i64::from(n)),
            &target,
            QueueKind::Stranger,
            prefix(who),
            256 * KIB,
        );
        written += 256 * KIB;
    }
    written
}

#[test]
fn a_node_without_restored_blobs_gives_a_prefix_its_whole_share() {
    // The planted control of the tests below: the same writer, no restart.
    let mut ledger = ledger(100);
    assert_eq!(writable_through_fresh_queues(&mut ledger, 1, 100), MIB);
}

#[test]
fn a_restart_counts_the_restored_bytes_as_one_unknown_share() {
    let ledger = restart(ledger(100), &blobs(1, 4, 256 * KIB));
    assert_eq!(ledger.unknown_source_bytes(), MIB);
    assert_eq!(ledger.prefix_bytes(prefix(1)), 0);
}

#[test]
fn a_restart_scales_every_prefix_allowance_down_by_the_unknown_share() {
    // 512 KiB restored: a share of 1 MiB leaves 512 KiB.
    let mut ledger = restart(ledger(100), &blobs(1, 2, 256 * KIB));
    assert_eq!(
        writable_through_fresh_queues(&mut ledger, 1, 100),
        512 * KIB
    );
    // Another prefix is scaled down alike.
    assert_eq!(
        writable_through_fresh_queues(&mut ledger, 2, 150),
        512 * KIB
    );
}

#[test]
fn the_allowance_never_falls_below_one_largest_blob() {
    // The restored bytes exceed the whole share: the clamp keeps 256 KiB.
    for restored in [3, 4, 10] {
        let mut ledger = restart(ledger(100), &blobs(1, restored, 256 * KIB));
        assert_eq!(
            writable_through_fresh_queues(&mut ledger, 1, 100),
            256 * KIB,
            "{restored} blobs restored"
        );
    }
}

#[test]
fn a_restored_share_that_is_huge_still_admits_one_largest_blob_and_refuses_a_second() {
    let mut ledger = restart(ledger(1000), &blobs(1, 100, 256 * KIB));
    assert_eq!(
        ledger.admit(&queue(200), QueueKind::Stranger, prefix(1), 256 * KIB),
        Ok(())
    );
    ledger.record(
        id(9_999),
        &queue(200),
        QueueKind::Stranger,
        prefix(1),
        256 * KIB,
    );
    assert_eq!(
        ledger.admit(&queue(201), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::PrefixShareFull)
    );
}

#[test]
fn linking_writes_use_the_same_scaled_allowance() {
    // Divisor 2, so that the sub-cap (512 KiB) is above the allowance and the
    // share is what refuses.
    let ledger = restart(ledger_with_divisor(100, 2), &blobs(1, 4, 256 * KIB));
    // Allowance 256 KiB: a linking write of 256 KiB fits, one of 256 KiB + 1 not.
    assert_eq!(
        ledger.admit(&queue(100), QueueKind::Linking, prefix(1), 256 * KIB),
        Ok(())
    );
    assert_eq!(
        ledger.admit(&queue(100), QueueKind::Linking, prefix(1), 256 * KIB + 1),
        Err(Refusal::PrefixShareFull)
    );
}

#[test]
fn a_confirm_expiry_or_purge_of_a_restored_blob_drains_the_unknown_share() {
    let stored = blobs(1, 4, 256 * KIB);
    let mut ledger = restart(ledger(100), &stored);
    // Release is what the confirm, the expiry and every purge call.
    for blob in &stored[..2] {
        ledger.release(blob.id, &blob.queue, QueueKind::Stranger, blob.size);
    }
    assert_eq!(ledger.unknown_source_bytes(), 512 * KIB);
    assert_eq!(
        writable_through_fresh_queues(&mut ledger, 1, 100),
        512 * KIB
    );
    for blob in &stored[2..] {
        ledger.release(blob.id, &blob.queue, QueueKind::Stranger, blob.size);
    }
    assert_eq!(ledger.unknown_source_bytes(), 0);
    // The prefix already holds 512 KiB; the other half of the share is open.
    assert_eq!(
        writable_through_fresh_queues(&mut ledger, 1, 150),
        512 * KIB
    );
}

#[test]
fn a_release_of_a_blob_that_was_not_restored_does_not_drain_the_unknown_share() {
    let mut ledger = restart(ledger(100), &blobs(1, 4, 256 * KIB));
    ledger.release(id(500), &queue(1), QueueKind::Stranger, 256 * KIB);
    assert_eq!(ledger.unknown_source_bytes(), MIB);
}

#[test]
fn a_released_blob_is_drained_once() {
    let stored = blobs(1, 2, 256 * KIB);
    let mut ledger = restart(ledger(100), &stored);
    ledger.release(
        stored[0].id,
        &stored[0].queue,
        QueueKind::Stranger,
        256 * KIB,
    );
    ledger.release(
        stored[0].id,
        &stored[0].queue,
        QueueKind::Stranger,
        256 * KIB,
    );
    assert_eq!(ledger.unknown_source_bytes(), 256 * KIB);
}

#[test]
fn a_known_blob_released_does_not_drain_the_unknown_share() {
    let mut ledger = restart(ledger(100), &blobs(1, 4, 256 * KIB));
    ledger.record(
        id(900),
        &queue(50),
        QueueKind::Stranger,
        prefix(1),
        256 * KIB,
    );
    ledger.release(id(900), &queue(50), QueueKind::Stranger, 256 * KIB);
    assert_eq!(ledger.unknown_source_bytes(), MIB);
}

#[test]
fn the_sub_cap_of_one_queue_is_scaled_by_the_bytes_restored_in_that_queue() {
    // Divisor 2: the sub-cap is 512 KiB. 256 KiB restored in queue 1.
    let mut ledger = restart(ledger_with_divisor(100, 2), &blobs(1, 1, 256 * KIB));
    // Allowance in queue 1: 512 KiB - min(256 KiB, 256 KiB) = 256 KiB.
    ledger
        .admit(&queue(1), QueueKind::Stranger, prefix(1), 256 * KIB)
        .unwrap();
    ledger.record(
        id(900),
        &queue(1),
        QueueKind::Stranger,
        prefix(1),
        256 * KIB,
    );
    assert_eq!(
        ledger.admit(&queue(1), QueueKind::Stranger, prefix(1), 16 * KIB),
        Err(Refusal::PrefixQueueFull)
    );
    // Queue 2 has nothing restored: the whole 512 KiB sub-cap is open to the
    // same prefix.
    assert_eq!(
        ledger.admit(&queue(2), QueueKind::Stranger, prefix(1), 512 * KIB),
        Ok(())
    );
}

#[test]
fn the_sub_cap_of_a_queue_is_not_scaled_by_bytes_restored_in_another_queue() {
    let ledger = restart(ledger_with_divisor(100, 2), &blobs(1, 1, 256 * KIB));
    // Queue 5 holds nothing restored; the node-wide share (1 MiB - 256 KiB)
    // does not bind a single 512 KiB write either.
    assert_eq!(
        ledger.admit(&queue(5), QueueKind::Stranger, prefix(1), 512 * KIB),
        Ok(())
    );
}

#[test]
fn a_prefix_holds_at_most_the_cap_plus_256_kib_per_restart() {
    const SHARE: u64 = MIB;
    let mut stored: Vec<Stored> = Vec::new();
    for restarts in 0..=6_u64 {
        let mut ledger = restart(ledger(100), &stored);
        // The attacker writes as much as the node lets it, into queues no one
        // used before; then the node restarts and forgets who wrote it.
        let first_queue = u8::try_from(stored.len()).unwrap() + 1;
        let written = writable_through_fresh_queues(&mut ledger, 1, first_queue);
        let blobs_written = u8::try_from(written / (256 * KIB)).unwrap();
        stored.extend(blobs(first_queue, blobs_written, 256 * KIB));
        let held: u64 = stored.iter().map(|blob| blob.size).sum();
        assert_eq!(
            held,
            SHARE + restarts * 256 * KIB,
            "after {restarts} restarts"
        );
    }
}
