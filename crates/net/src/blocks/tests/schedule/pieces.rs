// SPDX-License-Identifier: AGPL-3.0-only
//! How the wanted blocks become ranges, and which wanted blocks are refused.

use std::{num::NonZeroU64, ops::Range};

use pigeon_proto::object_manifest::{BlockSize, ObjectManifest};

use super::{
    super::super::{DownloadSettings, WantedError, schedule::Schedule},
    End, START, interval, limits, object, replicas, seconds,
    world::{Report, Waiting, World},
};

/// The ranges that one replica on one stream is asked for, all of which it
/// serves.
fn served_by_one(block_size_log2: u8, range_blocks: u8, wanted: &[Range<u64>]) -> Vec<Range<u64>> {
    let settings = DownloadSettings {
        range_blocks,
        ..DownloadSettings::default()
    };
    let object = object(block_size_log2, 200);
    let script = |waiting: Waiting| (START, waiting.comes());
    let world = World::new(&object, wanted, &replicas(1, 1), settings, script);
    let Report { end, asked, .. } = world.run();
    assert_eq!(end, End::Whole, "nothing disturbs this download");
    asked.into_iter().map(|(_, _, blocks)| blocks).collect()
}

#[test]
fn pieces_cover_the_wanted_blocks_once() {
    // Holes on both sides, an interval of one block, two that touch, and a
    // short piece at each end of an interval.
    let wanted = [3..23, 40..41, 50..66, 66..70, 183..200];
    let expected = [3..19, 19..23, 40..41, 50..66, 66..70, 183..199, 199..200];
    assert_eq!(served_by_one(16, 16, &wanted), expected);

    // A range is never longer than 4 MiB, at every block size.
    for (block_size_log2, most) in [(16, 64), (17, 32), (18, 16), (19, 8), (20, 4)] {
        let pieces = served_by_one(block_size_log2, 64, &interval(0..200));
        let expected: Vec<_> = (0..200)
            .step_by(most)
            .map(|start| start..200.min(start + most as u64))
            .collect();
        assert_eq!(pieces, expected, "blocks of 2^{block_size_log2} bytes");
    }

    // The largest object has 2^48 blocks. Its pieces are cut one by one, so it
    // costs no more than a small one, and no stream waits for another.
    let blocks = 1 << 48;
    let object = ObjectManifest::new(BlockSize::MIN, NonZeroU64::MAX, *object(16, 1).tree_root());
    let script = |waiting: Waiting| (seconds(1), waiting.comes());
    let mut world = World::new(
        &object,
        &interval(0..blocks),
        &replicas(13, 4),
        DownloadSettings::default(),
        script,
    );
    assert_eq!(world.steps(2000), None, "the largest object ended early");
    let starts: Vec<u64> = world
        .asked()
        .iter()
        .map(|(_, _, part)| part.start)
        .collect();
    let expected: Vec<u64> = (0..).step_by(16).take(starts.len()).collect();
    assert_eq!(starts, expected, "the pieces in their order");
    assert!(starts.len() > 12, "every stream has a piece");
}

#[test]
fn wanted_blocks_that_overlap_are_empty_or_leave_the_object_are_refused() {
    let object = object(16, 10);
    let check = |wanted: &[Range<u64>]| {
        let schedule = Schedule::new(&limits(DownloadSettings::default()), &object, wanted, &[]);
        schedule.err()
    };
    let reversed = Range { start: 5, end: 4 };
    for (wanted, error) in [
        (vec![], Some(WantedError::Empty)),
        (interval(3..3), Some(WantedError::Empty)),
        (vec![reversed], Some(WantedError::Empty)),
        (vec![0..2, 5..5], Some(WantedError::Empty)),
        (vec![0..4, 3..5], Some(WantedError::Order)),
        (vec![0..4, 0..4], Some(WantedError::Order)),
        (vec![4..6, 0..2], Some(WantedError::Order)),
        (interval(0..11), Some(WantedError::PastObject)),
        (vec![0..2, 10..11], Some(WantedError::PastObject)),
        (
            interval(u64::MAX - 1..u64::MAX),
            Some(WantedError::PastObject),
        ),
        (interval(0..10), None),
        (vec![0..3, 3..5, 9..10], None),
    ] {
        assert_eq!(check(&wanted), error, "{wanted:?}");
    }
}
