// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of the block protocol on a stream (ADR 0009 section 2.9): both
//! ends alone over a stream in memory, then together over a bulk stream. Then the
//! download from several replicas: its limits, its schedule alone, and the whole
//! over bulk streams.
//!
//! No test waits: a future that cannot go on is seen as such at once, and the
//! clock is paused and moved by the test.

mod ask;
mod ask_clock;
mod copy;
mod download;
mod download_limits;
mod errors;
mod lost_answer;
mod memory_stream;
mod over_tls;
mod place;
mod schedule;
mod serve;
mod serve_clock;
mod stand_in;

use std::{iter, ops::Range, time::Duration};

use super::{AnswerTimeouts, AskError, BlockStream, ReceivedBlock, ask_range};
use crate::bulk::tests::{MILLISECOND, just_before};
use pigeon_proto::block_protocol::BlockRange;
use stand_in::Object;

/// The wait for the first byte in the tests.
const FIRST_BYTE: Duration = Duration::from_secs(10);

/// The wait for a block in the tests.
const BLOCK: Duration = Duration::from_secs(30);

fn timeouts() -> AnswerTimeouts {
    AnswerTimeouts::new(FIRST_BYTE, BLOCK).expect("timeouts in their ranges")
}

/// Three blocks of 64 KiB and one of 5 bytes.
fn four_blocks() -> Object {
    Object::new(4, 16, 3 * 65_536 + 5)
}

fn range(first: u64, count: u8) -> BlockRange {
    BlockRange::new(first, count).expect("a range")
}

/// One interval of wanted blocks.
fn interval(blocks: Range<u64>) -> Vec<Range<u64>> {
    iter::once(blocks).collect()
}

/// Compares long byte strings without printing them.
fn assert_same(got: &[u8], expected: &[u8]) {
    let different = got.iter().zip(expected).position(|(got, want)| got != want);
    assert!(
        got == expected,
        "{} bytes in place of {}, the first different one at {different:?}",
        got.len(),
        expected.len()
    );
}

/// What one range gave until its end.
#[derive(Debug)]
struct Received {
    blocks: Vec<ReceivedBlock>,
    /// `None` for a whole range.
    error: Option<AskError>,
}

impl Received {
    fn indices(&self) -> Vec<u64> {
        self.blocks.iter().map(ReceivedBlock::index).collect()
    }
}

/// Asks for one range and takes its blocks until the end. After an error it asks
/// for one more block, which has to be an error again.
async fn receive<S: BlockStream>(stream: &mut S, object: &Object, range: BlockRange) -> Received {
    let mut blocks = Vec::new();
    let mut answer = match ask_range(stream, object.root(), range, object, &timeouts()).await {
        Ok(answer) => answer,
        Err(error) => {
            let error = Some(error);
            return Received { blocks, error };
        }
    };
    loop {
        match answer.next().await {
            Ok(Some(block)) => blocks.push(block),
            Ok(None) => {
                let error = None;
                return Received { blocks, error };
            }
            Err(error) => {
                let after = answer.next().await;
                assert!(after.is_err(), "{after:?} after {error:?}");
                let error = Some(error);
                return Received { blocks, error };
            }
        }
    }
}
