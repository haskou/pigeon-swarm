// SPDX-License-Identifier: AGPL-3.0-only
//! An answer whose read did not end: the reader no longer knows where it stands
//! in the stream, so it takes nothing more from it.

use libp2p::futures::FutureExt as _;
use tokio::time::advance;

use super::{
    super::{AskError, ask_range},
    BLOCK, FIRST_BYTE, four_blocks,
    memory_stream::{OtherEnd, Then, stream},
    range, timeouts,
};

/// Whether `after` is the error of an answer that is over.
fn is_over<T>(after: Option<&Result<T, AskError>>) -> bool {
    matches!(after, Some(Err(AskError::Interrupted(error))) if error.to_string().contains("before"))
}

/// Sends the rest of an answer and says how many bytes were read before it.
fn send_rest(other: &OtherEnd, rest: &[u8]) -> usize {
    let read = other.read();
    other.send(rest);
    read
}

#[tokio::test(start_paused = true)]
async fn a_read_that_was_dropped_ends_the_answer() {
    let object = four_blocks();
    let whole = object.answer(0, 3);
    let first = object.answer(0, 1).len();
    // Inside the first block, in front of the second code, inside the second block.
    for (sent, good) in [(100, 0), (first, 1), (first + 1, 1)] {
        let (mut slow, other) = stream(whole[..sent].to_vec(), Then::Wait);
        let timeouts = timeouts();
        let asked = ask_range(&mut slow, object.root(), range(0, 3), &object, &timeouts);
        let mut answer = asked.now_or_never().expect("a sent request").unwrap();
        for index in 0..good {
            let block = answer.next().now_or_never().expect("a whole block");
            assert_eq!(block.unwrap().map(|block| block.index()), Some(index));
        }
        let dropped = answer.next().now_or_never();
        assert!(dropped.is_none(), "{dropped:?} after {sent} bytes");

        let read = send_rest(&other, &whole[sent..]);
        let after = answer.next().now_or_never();
        assert!(is_over(after.as_ref()), "{after:?} after {sent} bytes");
        assert_eq!(other.read(), read, "bytes read after {sent} bytes");
    }
}

#[tokio::test(start_paused = true)]
async fn bytes_after_a_timeout_are_not_read() {
    let object = four_blocks();
    let whole = object.answer(0, 2);
    // No first byte in its time, then no whole block in its time.
    for (sent, time) in [(0, FIRST_BYTE), (100, BLOCK)] {
        let (mut slow, other) = stream(whole[..sent].to_vec(), Then::Wait);
        let timeouts = timeouts();
        let asked = ask_range(&mut slow, object.root(), range(0, 2), &object, &timeouts);
        let mut answer = asked.now_or_never().expect("a sent request").unwrap();
        {
            let mut next = std::pin::pin!(answer.next());
            assert!(next.as_mut().now_or_never().is_none(), "{sent} bytes");
            advance(time).await;
            let end = next.now_or_never();
            assert!(matches!(end, Some(Err(AskError::TimedOut))), "{end:?}");
        }
        let read = send_rest(&other, &whole[sent..]);
        let after = answer.next().now_or_never();
        assert!(is_over(after.as_ref()), "{after:?} after {sent} bytes");
        assert_eq!(other.read(), read, "bytes read after {sent} bytes");
    }
}
