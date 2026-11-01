// SPDX-License-Identifier: AGPL-3.0-only
//! The scaling of an allowance by the unknown-source share (ADR 0021 section
//! 2.7, Q11; user decision 2026-10-31, Q2 option F).

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::{
    ledger_tests::{KIB, MIB},
    unknown_share::{UnknownShare, scaled_allowance},
};

fn queue(n: u8) -> IntroQueueKey {
    IntroQueueKey::new([n; 32])
}

#[test]
fn an_allowance_is_the_cap_minus_the_unknown_bytes_down_to_one_largest_blob() {
    // cap, unknown, allowance
    let table = [
        (MIB, 0, MIB),
        (MIB, 1, MIB - 1),
        (MIB, 512 * KIB, 512 * KIB),
        (MIB, 768 * KIB, 256 * KIB),
        (MIB, 768 * KIB + 1, 256 * KIB),
        (MIB, MIB, 256 * KIB),
        (MIB, u64::MAX, 256 * KIB),
        (256 * KIB, 0, 256 * KIB),
        (256 * KIB, 1, 256 * KIB),
        (256 * KIB, u64::MAX, 256 * KIB),
    ];
    for (cap, unknown, allowance) in table {
        assert_eq!(
            scaled_allowance(cap, unknown),
            allowance,
            "cap {cap}, unknown {unknown}"
        );
    }
}

#[test]
fn the_share_adds_and_drains_per_queue_and_in_total() {
    let mut share = UnknownShare::default();
    share.add(&queue(1), 256 * KIB);
    share.add(&queue(1), 256 * KIB);
    share.add(&queue(2), 256 * KIB);
    assert_eq!(share.total(), 768 * KIB);
    assert_eq!(share.queue_allowance(&queue(1), MIB), 512 * KIB);
    assert_eq!(share.queue_allowance(&queue(2), MIB), 768 * KIB);
    assert_eq!(share.queue_allowance(&queue(3), MIB), MIB);
    assert_eq!(share.prefix_allowance(MIB), 256 * KIB);
    share.drain(&queue(1), 256 * KIB);
    assert_eq!(share.total(), 512 * KIB);
    assert_eq!(share.queue_allowance(&queue(1), MIB), 768 * KIB);
}

#[test]
fn a_drain_beyond_what_was_added_saturates_at_zero() {
    let mut share = UnknownShare::default();
    share.add(&queue(1), 256 * KIB);
    share.drain(&queue(1), MIB);
    assert_eq!(share.total(), 0);
    assert_eq!(share.queue_allowance(&queue(1), MIB), MIB);
}
