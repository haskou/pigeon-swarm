// SPDX-License-Identifier: AGPL-3.0-only
//! The two value rules of the checkpoint of a `DeviceList` (spec §3.10.4
//! point 7, row D22): whether a floor covers an `added_at`, and whether a
//! floor and a compacted count are paired. They live here, the lowest crate
//! that the wire check, the device-list state of `pigeon-crypto` and the
//! contact store all depend on (ADR 0028 section 2.2 rule 1), and every one of
//! those calls them.

/// Whether `floor` covers a key first listed at `added_at`: its `added_at` is
/// below the floor, so a list that lacks the key revokes it and a tombstone of
/// it is dropped (spec §3.10.4 points 7.2 and 7.3). A floor of 0 covers no key.
#[must_use]
pub const fn floor_covers(floor: u64, added_at: u64) -> bool {
    added_at < floor
}

/// Whether `floor` and `compacted_count` are paired: the floor is 0 exactly
/// when the count is 0 (spec §3.10.4 point 7.1), so a checkpoint that no
/// compaction reached has one encoding.
#[must_use]
pub const fn checkpoint_is_paired(floor: u64, compacted_count: u32) -> bool {
    (floor == 0) == (compacted_count == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_floor_covers_exactly_the_added_at_values_below_it() {
        let table = [
            ("floor 0 covers no added_at of 0", 0, 0, false),
            ("floor 0 covers no added_at of 1", 0, 1, false),
            ("an added_at equal to the floor is not covered", 5, 5, false),
            ("an added_at one below the floor is covered", 5, 4, true),
            (
                "an added_at one above the floor is not covered",
                5,
                6,
                false,
            ),
            (
                "the largest floor covers the added_at below it",
                u64::MAX,
                u64::MAX - 1,
                true,
            ),
            (
                "the largest floor does not cover itself",
                u64::MAX,
                u64::MAX,
                false,
            ),
        ];
        for (case, floor, added_at, covered) in table {
            assert_eq!(floor_covers(floor, added_at), covered, "{case}");
        }
    }

    #[test]
    fn a_floor_is_zero_exactly_when_the_compacted_count_is_zero() {
        let table = [
            ("floor 0 with count 0 is paired", 0, 0, true),
            ("floor 0 with count 1 is refused", 0, 1, false),
            ("floor 1 with count 0 is refused", 1, 0, false),
            ("floor 1 with count 1 is paired", 1, 1, true),
            (
                "floor 0 with the largest count is refused",
                0,
                u32::MAX,
                false,
            ),
            (
                "the largest floor with count 0 is refused",
                u64::MAX,
                0,
                false,
            ),
            (
                "the largest floor with the largest count is paired",
                u64::MAX,
                u32::MAX,
                true,
            ),
        ];
        for (case, floor, compacted_count, paired) in table {
            assert_eq!(
                checkpoint_is_paired(floor, compacted_count),
                paired,
                "{case}"
            );
        }
    }
}
