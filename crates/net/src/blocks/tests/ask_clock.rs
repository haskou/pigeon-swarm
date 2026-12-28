// SPDX-License-Identifier: AGPL-3.0-only
//! The two timeouts of an answer, to the millisecond.

use std::{future::Future, pin::pin, time::Duration};

use libp2p::futures::FutureExt as _;
use tokio::time::advance;

use super::{
    super::{AnswerTimeouts, AskError, ask_manifest, ask_range},
    BLOCK, FIRST_BYTE, just_before,
    memory_stream::{Then, stream},
    range,
    stand_in::Object,
    timeouts,
};

const SECOND: Duration = Duration::from_secs(1);

/// Moves the clock by `time` and checks that `asking` ends with a timeout at its
/// very end, and not before.
async fn assert_times_out_after<T: std::fmt::Debug>(
    mut asking: impl Future<Output = Result<T, AskError>> + Unpin,
    time: Duration,
) {
    advance(just_before(time)).await;
    let early = (&mut asking).now_or_never();
    assert!(early.is_none(), "{early:?} before {time:?}");
    advance(Duration::from_millis(1)).await;
    let end = asking.now_or_never();
    assert!(
        matches!(end, Some(Err(AskError::TimedOut))),
        "{end:?} after {time:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_first_byte_has_10_seconds_and_every_block_30() {
    let object = Object::new(4, 16, 3 * 65_536 + 5);
    let shortest = AnswerTimeouts::new(Duration::from_secs(5), Duration::from_secs(10)).unwrap();

    // No byte at all, at two settings.
    for timeouts in [timeouts(), shortest] {
        let (mut silent, _other) = stream(Vec::new(), Then::Wait);
        let mut asking = pin!(async {
            let asked = ask_range(&mut silent, object.root(), range(0, 2), &object, &timeouts);
            asked.await?.next().await
        });
        let start = asking.as_mut().now_or_never();
        assert!(start.is_none(), "{start:?} from a silent stream");
        assert_times_out_after(asking, timeouts.first_byte()).await;

        let (mut silent, _other) = stream(Vec::new(), Then::Wait);
        let mut asking = pin!(ask_manifest(&mut silent, object.root(), &timeouts));
        let start = asking.as_mut().now_or_never();
        assert!(start.is_none(), "{start:?} from a silent stream");
        assert_times_out_after(asking, timeouts.first_byte()).await;
    }

    // A request that the stream does not take has the same end.
    let (mut full, other) = stream(Vec::new(), Then::Wait);
    other.set_room(0);
    let timeouts = timeouts();
    let mut asking = pin!(ask_manifest(&mut full, object.root(), &timeouts));
    let start = asking.as_mut().now_or_never();
    assert!(start.is_none(), "{start:?} without room");
    assert_times_out_after(asking, FIRST_BYTE).await;
}

#[tokio::test(start_paused = true)]
async fn a_byte_every_second_moves_no_end() {
    let object = Object::new(4, 16, 3 * 65_536 + 5);
    let timeouts = timeouts();
    let block = object.answer(0, 1);
    let (mut slow, other) = stream(Vec::new(), Then::Wait);
    let mut asking = pin!(async {
        let asked = ask_range(&mut slow, object.root(), range(0, 2), &object, &timeouts);
        asked.await?.next().await
    });
    let start = asking.as_mut().now_or_never();
    assert!(start.is_none(), "{start:?} from a silent stream");

    // The first byte comes at the last moment, and the block has its own time.
    advance(just_before(FIRST_BYTE)).await;
    other.send(&block[..1]);
    let first = asking.as_mut().now_or_never();
    assert!(first.is_none(), "{first:?} after one byte");
    for sent in 1..30 {
        advance(SECOND).await;
        other.send(&block[sent..=sent]);
        let more = asking.as_mut().now_or_never();
        assert!(more.is_none(), "{more:?} after {sent} seconds");
    }
    assert_times_out_after(asking, SECOND).await;

    // The same for a manifest.
    let manifest = object.manifest_answer();
    let (mut slow, other) = stream(Vec::new(), Then::Wait);
    let mut asking = pin!(ask_manifest(&mut slow, object.root(), &timeouts));
    assert!(asking.as_mut().now_or_never().is_none());
    advance(just_before(FIRST_BYTE)).await;
    other.send(&manifest[..1]);
    assert!(asking.as_mut().now_or_never().is_none());
    advance(BLOCK.checked_sub(SECOND).expect("29 seconds")).await;
    other.send(&manifest[1..43]);
    assert!(asking.as_mut().now_or_never().is_none());
    assert_times_out_after(asking, SECOND).await;
}

#[tokio::test(start_paused = true)]
async fn every_block_has_its_own_30_seconds() {
    let object = Object::new(4, 16, 3 * 65_536 + 5);
    let timeouts = timeouts();
    let (mut slow, other) = stream(vec![0x00], Then::Wait);
    let asked = ask_range(&mut slow, object.root(), range(0, 4), &object, &timeouts);
    let mut answer = asked.now_or_never().expect("a sent request").unwrap();
    let mut rest = object.answer(0, 1).split_off(1);
    for index in 0..3 {
        let mut next = pin!(answer.next());
        let start = next.as_mut().now_or_never();
        assert!(start.is_none(), "{start:?} without block {index}");
        advance(just_before(BLOCK)).await;
        other.send(&rest);
        let block = next.now_or_never().map(|block| block.ok().flatten());
        let block = block.flatten().map(|block| block.index());
        assert_eq!(block, Some(index), "at the last moment");
        rest = object.answer(index + 1, 1);
    }
    // Time that the caller takes for itself is not the time of the node.
    advance(BLOCK * 2).await;
    let mut next = pin!(answer.next());
    let start = next.as_mut().now_or_never();
    assert!(start.is_none(), "{start:?} without the last block");
    assert_times_out_after(next, BLOCK).await;
}
