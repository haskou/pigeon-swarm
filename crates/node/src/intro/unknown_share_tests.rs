// SPDX-License-Identifier: AGPL-3.0-only
//! The scaling of an allowance by the unknown-source share (ADR 0021 section
//! 2.7, Q11;).

use pigeon_proto::mailbox_v1::IntroQueueKey;

use super::{
    ledger_tests::{KIB, MIB},
    limits::LARGEST_BUCKET_BYTES,
    unknown_share::{UnknownShare, allowance_at},
};
use crate::connection_gate::Level;

fn queue(n: u8) -> IntroQueueKey {
    IntroQueueKey::new([n; 32])
}

#[test]
fn an_allowance_is_the_cap_minus_the_unknown_bytes_down_to_one_largest_blob() {
    // level, cap, unknown, allowance
    let table = [
        (Level::Base, MIB, 0, MIB),
        (Level::Base, MIB, 1, MIB - 1),
        (Level::Base, MIB, 512 * KIB, 512 * KIB),
        (Level::Base, MIB, 768 * KIB, 256 * KIB),
        (Level::Base, MIB, 768 * KIB + 1, 256 * KIB),
        (Level::Base, MIB, MIB, 256 * KIB),
        (Level::Base, MIB, u64::MAX, 256 * KIB),
        (Level::Base, 256 * KIB, 0, 256 * KIB),
        (Level::Base, 256 * KIB, 1, 256 * KIB),
        (Level::Base, 256 * KIB, u64::MAX, 256 * KIB),
        // The /48 has the floor of the base prefix.
        (Level::Site, MIB, 1, MIB - 1),
        (Level::Site, MIB, u64::MAX, 256 * KIB),
        (Level::Site, 256 * KIB, u64::MAX, 256 * KIB),
    ];
    for (level, cap, unknown, allowance) in table {
        assert_eq!(
            allowance_at(level, cap, LARGEST_BUCKET_BYTES, unknown),
            allowance,
            "{level:?}, cap {cap}, unknown {unknown}"
        );
    }
}

#[test]
fn the_allocation_floor_is_four_times_the_base_floor_and_never_above_the_cap() {
    // cap, unknown, allowance at the /32, with a base floor of 256 KiB
    let table = [
        (4 * MIB, 0, 4 * MIB),
        (4 * MIB, MIB, 3 * MIB),
        (4 * MIB, 3 * MIB, MIB),
        (4 * MIB, 3 * MIB + 1, MIB),
        (4 * MIB, u64::MAX, MIB),
        // A cap of 1 MiB is its own floor, and so is one below it.
        (MIB, u64::MAX, MIB),
        (512 * KIB, 1, 512 * KIB),
        (512 * KIB, u64::MAX, 512 * KIB),
    ];
    for (cap, unknown, allowance) in table {
        assert_eq!(
            allowance_at(Level::Allocation, cap, LARGEST_BUCKET_BYTES, unknown),
            allowance,
            "cap {cap}, unknown {unknown}"
        );
    }
}

#[test]
fn the_allowance_of_the_mailbox_slots_follows_the_same_rule_from_a_floor_of_eight() {
    // level, cap, unknown, allowance (S 16 and F 8 at the base prefix and the /48, 64 and 32
    // at the /32; a share below its floor is its own floor)
    let table = [
        (Level::Base, 16, 0, 16),
        (Level::Base, 16, 4, 12),
        (Level::Base, 16, 20, 8),
        (Level::Site, 16, 20, 8),
        (Level::Allocation, 64, 20, 44),
        (Level::Allocation, 64, 32, 32),
        (Level::Allocation, 64, 1_000, 32),
        (Level::Base, 4, 1_000, 4),
        (Level::Allocation, 4, 1_000, 4),
    ];
    for (level, cap, unknown, allowance) in table {
        assert_eq!(
            allowance_at(level, cap, 8, unknown),
            allowance,
            "{level:?}, cap {cap}, unknown {unknown}"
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
    assert_eq!(
        share.queue_allowance(&queue(1), Level::Base, MIB),
        512 * KIB
    );
    assert_eq!(
        share.queue_allowance(&queue(2), Level::Base, MIB),
        768 * KIB
    );
    assert_eq!(share.queue_allowance(&queue(3), Level::Base, MIB), MIB);
    assert_eq!(share.prefix_allowance(Level::Base, MIB), 256 * KIB);
    share.drain(&queue(1), 256 * KIB);
    assert_eq!(share.total(), 512 * KIB);
    assert_eq!(
        share.queue_allowance(&queue(1), Level::Base, MIB),
        768 * KIB
    );
}

#[test]
fn a_drain_beyond_what_was_added_saturates_at_zero() {
    let mut share = UnknownShare::default();
    share.add(&queue(1), 256 * KIB);
    share.drain(&queue(1), MIB);
    assert_eq!(share.total(), 0);
    assert_eq!(share.queue_allowance(&queue(1), Level::Base, MIB), MIB);
}
